//! Periodic background maintenance (expiry of envelopes, codes, challenges, attachments,
//! inactive devices, inactive accounts).

use std::collections::HashSet;
use std::time::Duration;

use tracing::{debug, info, warn};

use crate::api::attachments::{ATTACHMENT_UPLOADED, KIND_AVATAR, KIND_MESSAGE, SUPERSEDED_AVATAR_KEEP_MS};
use crate::db::RowExt;
use crate::state::AppState;

/// Attachments never (successfully) uploaded are removed after this.
pub const STALE_UPLOAD_AGE_MS: i64 = 24 * 3600 * 1000;
/// The video of a notice is uploaded right before the notice: one nobody attached within this
/// time is removed.
const STALE_NOTICE_MEDIA_MS: i64 = 3600 * 1000;
const CLEANUP_BATCH: i64 = 5000;
const DAY_MS: i64 = 86_400_000;
/// Inactive accounts deleted per run at most (each one is a transaction of its own).
const INACTIVE_ACCOUNT_BATCH: i64 = 200;
/// Replaced avatars removed per run at most.
const SUPERSEDED_AVATAR_BATCH: i64 = 500;

pub async fn run(st: AppState, interval: Duration) {
    let mut t = tokio::time::interval(interval);
    loop {
        t.tick().await;
        if tokio::time::timeout(Duration::from_secs(300), run_once(&st))
            .await
            .is_err()
        {
            warn!("maintenance jobs timed out");
        }
        st.limiter.cleanup();
        if let Some(a) = &st.admin {
            a.cleanup();
        }
    }
}

pub async fn run_once(st: &AppState) {
    st.prov.cleanup();
    let now = crate::now_millis();

    match delete_batched(
        st,
        "DELETE FROM envelopes WHERE server_timestamp < ? LIMIT ?",
        now - st.settings.get().message_ttl_days * DAY_MS,
    )
    .await
    {
        Ok(n) if n > 0 => info!(count = n, "expired envelopes"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "expire envelopes failed"),
    }
    match crate::api::bots::cleanup(st).await {
        Ok(n) if n > 0 => debug!(count = n, "expired bot updates"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "expire bot updates failed"),
    }
    match delete_batched(
        st,
        "DELETE FROM recovery_challenges WHERE expires_at < ? LIMIT ?",
        now,
    )
    .await
    {
        Ok(n) if n > 0 => debug!(count = n, "expired recovery challenges"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "expire recovery challenges failed"),
    }
    match delete_batched(
        st,
        "DELETE FROM phone_codes WHERE expires_at < ? LIMIT ?",
        now,
    )
    .await
    {
        Ok(n) if n > 0 => debug!(count = n, "expired phone codes"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "expire phone codes failed"),
    }

    for (query, what) in [
        ("DELETE FROM login_requests WHERE expires_at < ? LIMIT ?", "login requests"),
        ("DELETE FROM registration_challenges WHERE expires_at < ? LIMIT ?", "registration challenges"),
        ("DELETE FROM username_reservations WHERE expires_at < ? LIMIT ?", "username reservations"),
        ("DELETE FROM account_restore_challenges WHERE expires_at < ? LIMIT ?", "restore challenges"),
        ("DELETE FROM phone_confirmations WHERE expires_at < ? LIMIT ?", "phone confirmations"),
        ("DELETE FROM envelopes WHERE expires_at < ? LIMIT ?", "short-lived envelopes"),
        ("DELETE FROM public_stories WHERE expires_at < ? LIMIT ?", "public stories"),
    ] {
        match delete_batched(st, query, now).await {
            Ok(n) if n > 0 => debug!(count = n, what, "expired"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, what, "expire failed"),
        }
    }
    match delete_batched(st, "DELETE FROM story_posts WHERE created_at < ? LIMIT ?", now - crate::api::stories::STORY_POSTS_KEEP_MS).await {
        Ok(n) if n > 0 => debug!(count = n, "pruned the notes of story posts"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "prune the notes of story posts failed"),
    }
    let last_day = crate::metrics::day_of(now) - crate::api::deletion_reasons::KEEP_DAYS;
    match delete_batched(st, "DELETE FROM deletion_reasons WHERE day <= ? LIMIT ?", last_day).await {
        Ok(n) if n > 0 => debug!(count = n, "pruned the reasons of account deletions"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "prune the reasons of account deletions failed"),
    }
    let inactive_days = st.settings.get().inactive_device_days;
    if inactive_days > 0 {
        match unlink_inactive_devices(st, now - inactive_days * DAY_MS).await {
            Ok(n) if n > 0 => info!(count = n, "unlinked inactive devices"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "unlink inactive devices failed"),
        }
    }

    if st.cfg.inactive_account_deletion {
        match delete_inactive_accounts(st, now).await {
            Ok(n) if n > 0 => info!(count = n, "deleted inactive accounts"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "delete inactive accounts failed"),
        }
    }

    // Group v2 change log: GET /v2/groups/changes serves a caller changes from its own join
    // (or invitation) revision on, so changes below the oldest member's or invitee's revision
    // are never served again and can go.
    match sqlx::query(
        "DELETE c FROM group_changes_v2 c
         JOIN (SELECT c2.group_id, c2.revision FROM group_changes_v2 c2
               JOIN (SELECT group_id, MIN(r) AS r FROM (
                         SELECT group_id, joined_revision AS r FROM group_members_v2
                         UNION ALL SELECT group_id, added_revision FROM group_pending_v2) x
                     GROUP BY group_id) m ON m.group_id = c2.group_id
               WHERE c2.revision < m.r LIMIT ?) d
         ON d.group_id = c.group_id AND d.revision = c.revision",
    )
    .bind(CLEANUP_BATCH)
    .execute(&st.db)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => debug!(count = r.rows_affected(), "compacted group v2 change logs"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "compact group v2 change logs failed"),
    }

    // Revocation records of removed devices (remote wipe), after a long time.
    if let Err(e) = sqlx::query!(
        "DELETE FROM device_revocations WHERE revoked_at < ? LIMIT ?",
        now - crate::api::devices::REVOCATION_KEEP_MS,
        CLEANUP_BATCH
    )
    .execute(&st.db)
    .await
    {
        warn!(error = %e, "prune device revocations failed");
    }

    // Reports of bad calls: 90 days, and the newest REPORT_MAX_ROWS at most.
    match purge_call_reports(st, now).await {
        Ok(n) if n > 0 => debug!(count = n, "pruned call reports"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "prune call reports failed"),
    }

    // Comments and messages sent with abuse reports: a limited time, then only the row stays.
    match purge_report_details(st, now).await {
        Ok(n) if n > 0 => debug!(count = n, "cleared abuse report details"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "clear abuse report details failed"),
    }

    // Accounts banned with the admin CLI (another process): close their open WebSockets.
    // Their tokens no longer authenticate, so they cannot reconnect.
    match sqlx::query!("SELECT id AS `id: String` FROM accounts WHERE banned_at >= ?", now - DAY_MS)
        .fetch_all(&st.db)
        .await
    {
        Ok(rows) => {
            for r in rows {
                let account = r.id;
                if !st.hub.connected_devices(&account).is_empty() {
                    st.prov.revoke(&account, None);
                    st.hub.close_account(&account, &serde_json::json!({"kind": "account_banned"}), "account banned");
                    crate::api::bots::wake_owner(st, &account).await;
                    info!(account = %account, "closed sockets of banned account");
                }
            }
        }
        Err(e) => warn!(error = %e, "close banned sockets failed"),
    }

    // Files of operator notices that were deleted, and uploads no notice took.
    match purge_notice_media(st, now).await {
        Ok(n) if n > 0 => info!(count = n, "removed files of operator notices"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "remove files of operator notices failed"),
    }

    // Message attachments past their TTL, and uploads that never completed.
    let expired = expire_attachments(
        st,
        "SELECT id FROM attachments WHERE kind = ? AND created_at < ? LIMIT ?",
        Some(KIND_MESSAGE),
        now - st.cfg.attachment_ttl_days * DAY_MS,
    )
    .await
    .unwrap_or_else(|e| {
        warn!(error = %e, "expire attachments failed");
        0
    });
    // Those with a shorter lifetime of their own (stories).
    let expired = expired
        + expire_attachments(st, "SELECT id FROM attachments WHERE kind = ? AND expires_at < ? LIMIT ?", Some(KIND_MESSAGE), now)
            .await
            .unwrap_or_else(|e| {
                warn!(error = %e, "expire short-lived attachments failed");
                0
            });
    let stale = expire_attachments(
        st,
        "SELECT id FROM attachments WHERE state <> ? AND created_at < ? LIMIT ?",
        None,
        now - STALE_UPLOAD_AGE_MS,
    )
    .await
    .unwrap_or_else(|e| {
        warn!(error = %e, "expire stale uploads failed");
        0
    });
    // Pieces of uploads that are complete, given up or gone (after the rows above went).
    match crate::api::attachment_uploads::sweep_pieces(st, now, CLEANUP_BATCH).await {
        Ok(n) if n > 0 => info!(count = n, "removed pieces of attachments"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "remove pieces of attachments failed"),
    }
    match purge_superseded_avatars(st, now).await {
        Ok(n) if n > 0 => info!(count = n, "removed replaced avatars"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "remove replaced avatars failed"),
    }
    if expired + stale > 0 {
        info!(expired, stale_uploads = stale, "expired attachments");
    }
}

/// Removes the avatars whose owner replaced them more than SUPERSEDED_AVATAR_KEEP_MS ago
/// (api/attachments.rs `avatar_replaced`), except those a profile or a group names again. Only
/// avatars in `superseded_avatars` are considered: that nothing the server sees names an avatar
/// does not mean it is unused, since those of private groups are named inside encrypted data.
async fn purge_superseded_avatars(st: &AppState, now: i64) -> Result<usize, sqlx::Error> {
    let cutoff = now - SUPERSEDED_AVATAR_KEEP_MS;
    let ids: Vec<String> = sqlx::query("SELECT id FROM superseded_avatars WHERE superseded_at < ? ORDER BY superseded_at LIMIT ?")
        .bind(cutoff)
        .bind(SUPERSEDED_AVATAR_BATCH)
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|r| r.string("id"))
        .collect();
    if ids.is_empty() {
        return Ok(0);
    }
    // One read of the two tables for the whole batch: avatar_id has no index.
    let marks = crate::db::placeholders(ids.len());
    // nosemgrep: dialog-sql-built-with-format -- only placeholders are joined in
    let sql = format!(
        "SELECT avatar_id AS id FROM profiles WHERE avatar_id IN ({marks})
         UNION SELECT avatar_id FROM chat_groups WHERE avatar_id IN ({marks})"
    );
    let mut q = sqlx::query(&sql);
    for id in ids.iter().chain(ids.iter()) {
        q = q.bind(id);
    }
    let used: HashSet<String> = q.fetch_all(&st.db).await?.iter().map(|r| r.string("id")).collect();
    let mut n = 0;
    for id in ids {
        if used.contains(&id) {
            sqlx::query("DELETE FROM superseded_avatars WHERE id = ?").bind(&id).execute(&st.db).await?;
            continue;
        }
        // The note is locked while the object goes: an avatar its owner uses again since then
        // has no note any more, and using it now waits.
        let mut tx = st.db.begin().await?;
        let noted = sqlx::query("SELECT id FROM superseded_avatars WHERE id = ? AND superseded_at < ? FOR UPDATE")
            .bind(&id)
            .bind(cutoff)
            .fetch_optional(&mut *tx)
            .await?;
        if noted.is_none() {
            continue;
        }
        if let Err(e) = st.store.delete(&id).await {
            // Kept, so the object is retried on the next run.
            warn!(attachment = %id, error = %e, "delete replaced avatar failed");
            continue;
        }
        sqlx::query("DELETE FROM attachments WHERE id = ? AND kind = ?")
            .bind(&id)
            .bind(KIND_AVATAR)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        n += 1;
    }
    Ok(n)
}

/// Unlinks devices not seen since `cutoff`, except the most recently active device of each
/// account (an account is never left without a device by this job; that device can still
/// be unlinked by the user or replaced by recovery).
///
/// A device whose push provider accepted a wake-up since `cutoff` is kept too: a phone that
/// only shows notifications does not talk to the server (iOS shows them without starting the
/// app), and its owner may live on another device for weeks. The provider says when the app
/// is gone, and the token is cleared then, so such a device stops being kept.
async fn unlink_inactive_devices(st: &AppState, cutoff: i64) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT d.account_id, d.device_id FROM devices d
         WHERE d.last_seen_at < ? AND COALESCE(d.push_ok_at, 0) < ? AND EXISTS (
             SELECT 1 FROM devices o WHERE o.account_id = d.account_id AND o.device_id <> d.device_id
               AND (o.last_seen_at > d.last_seen_at
                    OR (o.last_seen_at = d.last_seen_at AND o.device_id < d.device_id)))
         LIMIT ?",
    )
    .bind(cutoff)
    .bind(cutoff)
    .bind(CLEANUP_BATCH)
    .fetch_all(&st.db)
    .await?;
    let mut n = 0;
    for r in rows {
        let (account, device) = (r.string("account_id"), r.i64("device_id"));
        // Re-checked: the device may have come back since the SELECT. Cascades to keys and
        // queued envelopes.
        let res = sqlx::query(
            "DELETE FROM devices WHERE account_id = ? AND device_id = ? AND last_seen_at < ? AND COALESCE(push_ok_at, 0) < ?",
        )
        .bind(&account)
        .bind(device)
        .bind(cutoff)
        .bind(cutoff)
        .execute(&st.db)
        .await?;
        if res.rows_affected() == 0 {
            continue;
        }
        n += 1;
        st.prov.revoke(&account, Some(device));
        st.hub.close_device(&account, device, "device inactive");
        st.hub
            .send_event(&account, device, &serde_json::json!({"kind": "devices_changed"}));
        info!(account = %account, device, "unlinked inactive device");
    }
    Ok(n)
}

/// Deletes the accounts none of whose devices connected for the period their user chose
/// (accounts.inactive_delete_days; 0 = never), the same way DELETE /v1/account does. Banned
/// accounts are kept: deleting one would lift its ban.
async fn delete_inactive_accounts(st: &AppState, now: i64) -> Result<usize, sqlx::Error> {
    let due = crate::api::query_strings(
        &st.db,
        sqlx::query(
            "SELECT id FROM accounts
             WHERE inactive_delete_days > 0 AND banned_at IS NULL
               AND GREATEST(last_active_at, created_at) + inactive_delete_days * 86400000 < ?
             ORDER BY last_active_at LIMIT ?",
        )
        .bind(now)
        .bind(INACTIVE_ACCOUNT_BATCH),
    )
    .await?;
    let mut n = 0;
    for account in due {
        // Activity is recorded when a device authenticates and when its socket closes: an
        // account with a socket that stayed open all this time is active now.
        if !st.hub.connected_devices(&account).is_empty() {
            sqlx::query("UPDATE accounts SET last_active_at = ? WHERE id = ?")
                .bind(now)
                .bind(&account)
                .execute(&st.db)
                .await?;
            continue;
        }
        match crate::api::accounts::delete_account_data(st, &account, crate::api::accounts::Deletion::Inactive { now }).await {
            Ok(true) => n += 1,
            Ok(false) => {}
            Err(e) => warn!(account = %account, error = %e.message, "delete inactive account failed"),
        }
    }
    Ok(n)
}

/// Deletes the reports of bad calls older than REPORT_KEEP_MS, then the oldest beyond
/// REPORT_MAX_ROWS (api/calls.rs).
async fn purge_call_reports(st: &AppState, now: i64) -> Result<u64, sqlx::Error> {
    use crate::api::calls::{REPORT_KEEP_MS, REPORT_MAX_ROWS};
    let mut n = delete_batched(st, "DELETE FROM call_reports WHERE created_at < ? LIMIT ?", now - REPORT_KEEP_MS).await?;
    let rows: i64 = sqlx::query("SELECT COUNT(*) AS v FROM call_reports").fetch_one(&st.db).await?.i64("v");
    if let Some(over) = reports_over_cap(rows, REPORT_MAX_ROWS) {
        n += sqlx::query("DELETE FROM call_reports ORDER BY created_at, id LIMIT ?")
            .bind(over)
            .execute(&st.db)
            .await?
            .rows_affected();
    }
    Ok(n)
}

/// Clears the comment and the messages of abuse reports resolved, or last made, long enough ago
/// (api/security.rs). The rows stay.
async fn purge_report_details(st: &AppState, now: i64) -> Result<u64, sqlx::Error> {
    use crate::api::security::{REPORT_DETAILS_KEEP_MS, REPORT_DETAILS_RESOLVED_KEEP_MS};
    let resolved = delete_batched(
        st,
        "UPDATE spam_reports SET messages = NULL, comment = NULL
         WHERE resolved_at < ? AND (messages IS NOT NULL OR comment IS NOT NULL) LIMIT ?",
        now - REPORT_DETAILS_RESOLVED_KEEP_MS,
    )
    .await?;
    let old = delete_batched(
        st,
        "UPDATE spam_reports SET messages = NULL, comment = NULL
         WHERE updated_at < ? AND (messages IS NOT NULL OR comment IS NOT NULL) LIMIT ?",
        now - REPORT_DETAILS_KEEP_MS,
    )
    .await?;
    Ok(resolved + old)
}

/// Removes the files of notices that no longer exist, those uploaded more than
/// STALE_NOTICE_MEDIA_MS ago that no notice took (admin/operator.rs), and what is left of
/// uploads that never ended (a large one over a slow line takes hours).
async fn purge_notice_media(st: &AppState, now: i64) -> Result<usize, sqlx::Error> {
    use crate::admin::operator::{remove_media, MEDIA_TAKEN, MEDIA_UPLOADING};
    let rows = sqlx::query("SELECT id FROM operator_media WHERE notice_id IS NULL AND (state = ? OR created_at < IF(state = ?, ?, ?)) LIMIT ?")
        .bind(MEDIA_TAKEN)
        .bind(MEDIA_UPLOADING)
        .bind(now - STALE_UPLOAD_AGE_MS)
        .bind(now - STALE_NOTICE_MEDIA_MS)
        .bind(CLEANUP_BATCH)
        .fetch_all(&st.db)
        .await?;
    let mut n = 0;
    for id in rows.iter().map(|r| r.string("id")) {
        // Claimed first, unless a notice took it since the SELECT: from here on none can.
        sqlx::query("UPDATE operator_media SET state = ? WHERE id = ? AND notice_id IS NULL").bind(MEDIA_TAKEN).bind(&id).execute(&st.db).await?;
        let free = sqlx::query("SELECT id FROM operator_media WHERE id = ? AND notice_id IS NULL").bind(&id).fetch_optional(&st.db).await?;
        if free.is_some() && remove_media(st, &id).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// How many rows to delete so that `rows` is at most `max` (None: nothing to delete).
fn reports_over_cap(rows: i64, max: i64) -> Option<i64> {
    (rows > max).then_some(rows - max)
}

/// Runs a "DELETE ... WHERE x < ? LIMIT ?" (or an UPDATE whose rows then no longer match) until
/// it affects fewer rows than the batch.
async fn delete_batched(st: &AppState, query: &str, arg: i64) -> Result<u64, sqlx::Error> {
    let mut total = 0;
    loop {
        let n = sqlx::query(query)
            .bind(arg)
            .bind(CLEANUP_BATCH)
            .execute(&st.db)
            .await?
            .rows_affected();
        total += n;
        if (n as i64) < CLEANUP_BATCH {
            return Ok(total);
        }
    }
}

/// Deletes objects and rows selected by `query` (`kind` or the uploaded state first, then the
/// cutoff, then LIMIT).
async fn expire_attachments(
    st: &AppState,
    query: &str,
    kind: Option<&str>,
    cutoff: i64,
) -> Result<usize, sqlx::Error> {
    let mut total = 0;
    loop {
        let mut q = sqlx::query(query);
        q = match kind {
            Some(k) => q.bind(k),
            None => q.bind(ATTACHMENT_UPLOADED),
        };
        let ids: Vec<String> = q
            .bind(cutoff)
            .bind(CLEANUP_BATCH)
            .fetch_all(&st.db)
            .await?
            .iter()
            .map(|r| r.string("id"))
            .collect();
        let n = ids.len();
        let mut deleted = 0;
        for id in ids {
            if let Err(e) = st.store.delete(&id).await {
                // Keep the row so the object is retried on the next run.
                warn!(attachment = %id, error = %e, "delete attachment object failed");
                continue;
            }
            sqlx::query!("DELETE FROM attachments WHERE id = ?", &id)
                .execute(&st.db)
                .await?;
            deleted += 1;
        }
        total += deleted;
        if (n as i64) < CLEANUP_BATCH || deleted == 0 {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_reports_are_capped() {
        assert_eq!(reports_over_cap(0, 5000), None);
        assert_eq!(reports_over_cap(5000, 5000), None);
        assert_eq!(reports_over_cap(5001, 5000), Some(1));
        assert_eq!(reports_over_cap(12_000, 5000), Some(7000));
    }
}
