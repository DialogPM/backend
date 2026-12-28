//! What the apps read of the operator statements (crate::operator): notices for the account,
//! and the badge of an account in its directory entry. Everything here carries the signature
//! of an admin key; the apps verify it themselves.

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::warn;

use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::{placeholders, RowExt};
use crate::error::{bad_request, not_found, ApiResult};
use crate::operator::{media_key, EVERYONE};
use crate::state::AppState;
use crate::validate::{b64, parse_json};

/// Notices one request returns; the app asks again from the last id.
const PAGE: i64 = 100;
/// Notices one report of what was read may name.
const MAX_READ_IDS: usize = 100;
/// Largest body of that report.
const MAX_READ_BODY: usize = 16 << 10;

/// The badge of an account for its directory entry (None: not an official account).
pub(crate) async fn badge_of(st: &AppState, account: &str) -> Result<Option<Value>, sqlx::Error> {
    // Not for a banned account: the badge row is kept (lifting the ban brings it back), but
    // nobody is told that a banned account is official.
    let row = sqlx::query(
        "SELECT b.label, b.issued_at, b.signer, b.signature FROM operator_badges b
         JOIN accounts a ON a.id = b.account_id WHERE b.account_id = ? AND a.banned_at IS NULL",
    )
        .bind(account)
        .fetch_optional(&st.db)
        .await?;
    Ok(row.map(|r| {
        json!({"label": r.string("label"), "issued_at": r.i64("issued_at"),
               "key": b64::encode(&r.bytes("signer")), "signature": b64::encode(&r.bytes("signature"))})
    }))
}

/// GET /v1/notices?after=<id>: the operator's notices for this account and for everyone,
/// oldest first, after the given id.
pub async fn notices(State(st): State<AppState>, p: Principal, RawQuery(q): RawQuery) -> ApiResult {
    let after: i64 = q
        .as_deref()
        .and_then(|q| url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "after").map(|(_, v)| v.into_owned()))
        .and_then(|v| v.parse().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(0);
    let rows = sqlx::query(
        "SELECT n.id, n.account_id, n.title, n.body, n.created_at, n.signer, n.signature,
                m.sha256, m.size, m.mime, m.signature AS media_signature
         FROM operator_notices n LEFT JOIN operator_media m ON m.notice_id = n.id
         WHERE n.id > ? AND (n.account_id IS NULL OR n.account_id = ?) ORDER BY n.id LIMIT ?",
    )
    .bind(after)
    .bind(&p.account)
    .bind(PAGE + 1)
    .fetch_all(&st.db)
    .await?;
    let more = rows.len() as i64 > PAGE;
    let ids: Vec<i64> = rows.iter().take(PAGE as usize).map(|r| r.i64("id")).collect();
    if let Err(e) = record_received(&st, &p.account, &ids).await {
        // Only the operator's count misses this account; it gets its notices all the same.
        warn!(error = %e, "recording the received notices failed");
    }
    let items: Vec<Value> = rows
        .iter()
        .take(PAGE as usize)
        .map(|r| {
            let mut item = json!({"id": r.i64("id"), "target": r.opt_string("account_id").unwrap_or_else(|| EVERYONE.into()),
                   "title": r.string("title"), "body": r.string("body"), "created_at": r.i64("created_at"),
                   "key": b64::encode(&r.bytes("signer")), "signature": b64::encode(&r.bytes("signature"))});
            if let (Some(sha256), Some(signature)) = (r.opt_bytes("sha256"), r.opt_bytes("media_signature")) {
                item["media"] = json!({"sha256": hex::encode(sha256), "size": r.i64("size"), "mime": r.string("mime"),
                                       "signature": b64::encode(&signature)});
            }
            item
        })
        .collect();
    Ok(reply(StatusCode::OK, json!({ "notices": items, "more": more })))
}

/// Notes that the account got these notices (once, however many devices it has).
async fn record_received(st: &AppState, account: &str, ids: &[i64]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    // IGNORE: a row that is there keeps its is_read, and a notice deleted meanwhile is skipped.
    let sql = format!("INSERT IGNORE INTO operator_notice_seen (notice_id, account_id) VALUES {}", vec!["(?, ?)"; ids.len()].join(", "));
    let mut q = sqlx::query(&sql);
    for id in ids {
        q = q.bind(id).bind(account);
    }
    q.execute(&st.db).await.map(|_| ())
}

#[derive(Deserialize)]
struct NoticesRead {
    #[serde(default)]
    ids: Vec<i64>,
}

/// POST /v1/notices/read {ids}: the account opened these notices. Only the operator's totals
/// use it (admin/operator.rs). Ids of notices that do not exist or are for another account are
/// passed over, without saying which.
pub async fn notices_read(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: NoticesRead = parse_json(body, MAX_READ_BODY).await?;
    if req.ids.len() > MAX_READ_IDS {
        return Err(bad_request("ids has too many entries"));
    }
    if req.ids.is_empty() {
        return Ok(no_content());
    }
    let sql = format!(
        "INSERT INTO operator_notice_seen (notice_id, account_id, is_read)
         SELECT n.id, ?, 1 FROM operator_notices n WHERE n.id IN ({}) AND (n.account_id IS NULL OR n.account_id = ?)
         ON DUPLICATE KEY UPDATE is_read = 1",
        placeholders(req.ids.len())
    );
    let mut q = sqlx::query(&sql).bind(&p.account);
    for id in &req.ids {
        q = q.bind(id);
    }
    q.bind(&p.account).execute(&st.db).await?;
    Ok(no_content())
}

/// GET /v1/notices/{id}/media: the video of a notice for this account or for everyone, whole or
/// one range of it (a download that broke off goes on from there). Who asked is not recorded
/// anywhere.
pub async fn notice_media(State(st): State<AppState>, p: Principal, Path(id): Path<String>, headers: HeaderMap) -> ApiResult {
    let id: u64 = id.parse().map_err(|_| bad_request("notice id must be a number"))?;
    let row = sqlx::query(
        "SELECT m.id, m.mime, m.size FROM operator_media m JOIN operator_notices n ON n.id = m.notice_id
         WHERE n.id = ? AND (n.account_id IS NULL OR n.account_id = ?)",
    )
    .bind(id)
    .bind(&p.account)
    .fetch_optional(&st.db)
    .await?
    // The same answer for another account's notice: that it exists is not this caller's business.
    .ok_or_else(|| not_found("no such notice or it has no media"))?;
    let (key, mime, size) = (media_key(&row.string("id")), row.string("mime"), row.i64("size").max(0) as u64);
    super::attachments::serve_object(&st, &key, &mime, "no such notice or it has no media", size, None, &headers).await
}
