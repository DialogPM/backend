//! Periodic background maintenance (expiry of envelopes, codes, challenges, attachments,
//! inactive devices, inactive accounts).

use std::time::Duration;

use tracing::{debug, info, warn};

use crate::api::attachments::{ATTACHMENT_UPLOADED, KIND_MESSAGE};
use crate::db::RowExt;
use crate::state::AppState;

/// Attachments never (successfully) uploaded are removed after this.
pub const STALE_UPLOAD_AGE_MS: i64 = 24 * 3600 * 1000;
const CLEANUP_BATCH: i64 = 5000;
const DAY_MS: i64 = 86_400_000;
/// Inactive accounts deleted per run at most (each one is a transaction of its own).
const INACTIVE_ACCOUNT_BATCH: i64 = 200;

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
    ] {
        match delete_batched(st, query, now).await {
            Ok(n) if n > 0 => debug!(count = n, what, "expired"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, what, "expire failed"),
        }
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
    if expired + stale > 0 {
        info!(expired, stale_uploads = stale, "expired attachments");
    }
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

/// Runs a "DELETE ... WHERE x < ? LIMIT ?" until it affects fewer rows than the batch.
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
