//! Admin side of the operator statements (crate::operator): granting the badge of an official
//! account and publishing notices. The admin app signs each statement with its key; the
//! request signature (auth.rs) only says who may call the API, the statement signature is
//! what the apps verify.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use axum::body::{Body, HttpBody};
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use futures_util::TryStreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, ReadBuf};
use tracing::{error, info, warn};

use super::{account_id, int_param, json_body, params};
use crate::api::{no_content, reply};
use crate::db::{placeholders, RowExt};
use crate::error::{bad_request, not_found, storage_unavailable, too_large, ApiError, ApiResult};
use crate::operator::{self, EVERYONE};
use crate::state::AppState;
use crate::storage::StorageError;
use crate::validate::b64;

/// Path of the upload of a notice's file, without the sha256 (admin/mod.rs verifies the
/// signature of such a request over that hash).
pub(super) const MEDIA_PATH: &str = "/v1/admin/notices/media/";

// States of a notice's file (operator_media.state).
pub(crate) const MEDIA_UPLOADING: i64 = 0;
const MEDIA_READY: i64 = 1;
pub(crate) const MEDIA_TAKEN: i64 = 2;

/// A statement as the admin app sends it: who signed, and the signature.
#[derive(Deserialize)]
struct Signed {
    #[serde(default)]
    key: String,
    #[serde(default)]
    signature: String,
}

impl Signed {
    /// The signer (one of the configured admin keys) and the signature, when it verifies.
    fn check(&self, st: &AppState, message: &str) -> Result<([u8; 32], Vec<u8>), ApiError> {
        let key: [u8; 32] = b64::decode(&self.key)
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| bad_request("key must be a base64 Ed25519 public key"))?;
        let signature = b64::decode(&self.signature).ok_or_else(|| bad_request("signature must be base64"))?;
        let known = st.admin.as_ref().is_some_and(|a| a.verifier.has_key(&key));
        if !known || !operator::verify(&key, message, &signature) {
            return Err(bad_request("the statement is not signed by an admin key of this server"));
        }
        Ok((key, signature))
    }
}

fn recent(ms: i64, name: &str) -> Result<(), ApiError> {
    if ms.abs_diff(crate::now_millis()) > operator::MAX_SKEW_MS as u64 {
        return Err(bad_request(format!("{name} must be the current time (check the clock of this computer)")));
    }
    Ok(())
}

/// What the admin app needs to sign a badge, and the badge an account has.
pub(super) async fn account_extras(st: &AppState, id: &str) -> Result<Value, sqlx::Error> {
    let key = sqlx::query("SELECT identity_key FROM accounts WHERE id = ?").bind(id).fetch_optional(&st.db).await?;
    let badge = sqlx::query("SELECT label, issued_at FROM operator_badges WHERE account_id = ?").bind(id).fetch_optional(&st.db).await?;
    Ok(json!({
        "identity_key": key.and_then(|r| r.opt_bytes("identity_key")).map(|k| b64::encode(&k)),
        "badge": badge.map(|r| json!({"label": r.string("label"), "issued_at": r.i64("issued_at")})),
    }))
}

#[derive(Deserialize)]
struct BadgeRequest {
    #[serde(default)]
    label: String,
    #[serde(default)]
    issued_at: i64,
    #[serde(flatten)]
    signed: Signed,
}

/// POST /v1/admin/accounts/{id}/badge {label, issued_at, key, signature}
pub async fn set_badge(State(st): State<AppState>, Path(id): Path<String>, body: Body) -> ApiResult {
    let id = account_id(&id)?;
    let req: BadgeRequest = json_body(body).await?;
    let label = operator::clean_line(&req.label, operator::MAX_LABEL)
        .filter(|l| *l == req.label)
        .ok_or_else(|| bad_request("label must be 1-40 characters on one line, without spaces around it"))?;
    recent(req.issued_at, "issued_at")?;
    let identity = sqlx::query("SELECT identity_key FROM accounts WHERE id = ?")
        .bind(&id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| not_found("unknown account"))?
        .opt_bytes("identity_key")
        .ok_or_else(|| bad_request("the account has no identity key"))?;
    // Signed over the key the account has now: the admin app read it a moment ago, and a key
    // replaced in between must not get the badge.
    let (signer, signature) = req.signed.check(&st, &operator::badge_string(&id, &identity, req.issued_at, &label))?;
    sqlx::query(
        "INSERT INTO operator_badges (account_id, label, issued_at, signer, signature) VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE label = VALUES(label), issued_at = VALUES(issued_at), signer = VALUES(signer), signature = VALUES(signature)",
    )
    .bind(&id)
    .bind(&label)
    .bind(req.issued_at)
    .bind(&signer[..])
    .bind(&signature)
    .execute(&st.db)
    .await?;
    info!(account = %id, "admin marked an account as official");
    Ok(no_content())
}

/// POST /v1/admin/accounts/{id}/unbadge
pub async fn remove_badge(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = account_id(&id)?;
    let done = sqlx::query("DELETE FROM operator_badges WHERE account_id = ?").bind(&id).execute(&st.db).await?;
    if done.rows_affected() == 0 {
        return Err(not_found("the account has no badge"));
    }
    info!(account = %id, "admin removed an official badge");
    Ok(no_content())
}

/// GET /v1/admin/badges: the official accounts.
pub async fn list_badges(State(st): State<AppState>) -> ApiResult {
    let rows = sqlx::query(
        "SELECT b.account_id, b.label, b.issued_at, a.number, a.username
         FROM operator_badges b JOIN accounts a ON a.id = b.account_id ORDER BY b.issued_at DESC",
    )
    .fetch_all(&st.db)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({"account_id": r.string("account_id"), "label": r.string("label"), "issued_at": r.i64("issued_at"),
                   "number": r.string("number"), "username": r.opt_string("username")})
        })
        .collect();
    Ok(reply(StatusCode::OK, json!({ "items": items })))
}

#[derive(Deserialize)]
struct NoticeRequest {
    /// `*` or an account id.
    #[serde(default)]
    target: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    created_at: i64,
    #[serde(flatten)]
    signed: Signed,
    /// The file uploaded just before (`upload_media`), with its own signature by the same key.
    #[serde(default)]
    media: Option<NoticeMedia>,
}

#[derive(Deserialize)]
struct NoticeMedia {
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    mime: String,
    #[serde(default)]
    signature: String,
}

/// The body of an upload on its way to the store: hashed as it passes, and cut off when it does
/// not begin like the video it should be.
struct Checked<R> {
    inner: R,
    hash: Sha256,
    head: Vec<u8>,
    /// What the request announced.
    size: u64,
}

/// What `Checked` needs to see before it lets anything through.
const HEAD: usize = 16;

impl<R: AsyncRead + Unpin> AsyncRead for Checked<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let this = &mut *self;
        let new = &buf.filled()[before..];
        this.hash.update(new);
        if this.head.len() < HEAD && !new.is_empty() {
            this.head.extend_from_slice(&new[..new.len().min(HEAD - this.head.len())]);
            if this.head.len() == HEAD && !operator::looks_like_mp4(&this.head, this.size) {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::InvalidData)));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// PUT /v1/admin/notices/media/{sha256}: the video of a notice about to be published (the body
/// is the file, its hash is in the path) → {sha256, size, mime}.
///
/// The request's signature was verified over the hash of the path before this runs. The body
/// goes to the store as it arrives, never whole in memory; it is kept only if it had that hash.
pub async fn upload_media(State(st): State<AppState>, Path(sha256): Path<String>, body: Body) -> ApiResult {
    let hash = operator::parse_sha256(&sha256).ok_or_else(|| bad_request("the path must end in the sha256 of the file (64 lower case hex digits)"))?;
    let size = body.size_hint().exact().ok_or_else(|| bad_request("the upload needs a Content-Length"))?;
    if size > max_media_bytes(&st) {
        return Err(too_large(format!("the file is larger than {} MB", st.cfg.notice_media_max_mb)));
    }
    if size < HEAD as u64 {
        return Err(bad_request(NOT_MP4));
    }
    // In a task of its own, so that an admin app that goes away does not leave a half-done
    // upload behind.
    let st2 = st.clone();
    tokio::spawn(async move { store_media(&st2, &sha256, hash, size, body).await })
        .await
        .map_err(|e| crate::error::internal_from("notice media upload task failed", e))?
}

const NOT_MP4: &str = "the file is not an MP4 video";

fn max_media_bytes(st: &AppState) -> u64 {
    (st.cfg.notice_media_max_mb.max(0) as u64) << 20
}

async fn store_media(st: &AppState, sha256: &str, hash: [u8; 32], size: u64, body: Body) -> ApiResult {
    let id = crate::ids::new_attachment_id();
    // The row first: whatever happens next, the cleanup (jobs.rs) knows of the object.
    sqlx::query("INSERT INTO operator_media (id, sha256, size, mime, state, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(&hash[..])
        .bind(size as i64)
        .bind(operator::MEDIA_MIME_MP4)
        .bind(MEDIA_UPLOADING)
        .bind(crate::now_millis())
        .execute(&st.db)
        .await?;
    let mut reader = Checked {
        inner: tokio_util::io::StreamReader::new(body.into_data_stream().map_err(io::Error::other)),
        hash: Sha256::new(),
        head: Vec::with_capacity(HEAD),
        size,
    };
    let key = operator::media_key(&id);
    let put = st.store.put(&key, Box::pin(&mut reader), size);
    let stored = tokio::time::timeout(crate::api::attachments::transfer_timeout(size as i64), put)
        .await
        .unwrap_or_else(|_| Err(StorageError::Read(io::ErrorKind::TimedOut.into())));
    let failed = match stored {
        Ok(()) if reader.hash.finalize()[..] == hash => None,
        Ok(()) => Some(bad_request("the body does not have the sha256 of the path")),
        Err(StorageError::Read(e)) if e.kind() == io::ErrorKind::InvalidData => Some(bad_request(NOT_MP4)),
        Err(StorageError::Read(_) | StorageError::SizeMismatch) => Some(bad_request("upload interrupted")),
        Err(e) => {
            error!(error = %e, "storing the file of a notice failed");
            Some(storage_unavailable(e))
        }
    };
    if let Some(e) = failed {
        remove_media(st, &id).await?;
        return Err(e);
    }
    // From now on it waits for its notice (the cleanup counts from here).
    sqlx::query("UPDATE operator_media SET state = ?, created_at = ? WHERE id = ? AND state = ?")
        .bind(MEDIA_READY)
        .bind(crate::now_millis())
        .bind(&id)
        .bind(MEDIA_UPLOADING)
        .execute(&st.db)
        .await?;
    info!(size, "admin uploaded the file of a notice");
    Ok(reply(StatusCode::OK, json!({"sha256": sha256, "size": size, "mime": operator::MEDIA_MIME_MP4})))
}

/// Removes the object and the row of a file that has no notice (any more). The row stays when
/// the store fails, and the next cleanup tries again.
pub(crate) async fn remove_media(st: &AppState, id: &str) -> Result<bool, sqlx::Error> {
    if let Err(e) = st.store.delete(&operator::media_key(id)).await {
        warn!(media = %id, error = %e, "delete the file of a notice failed");
        return Ok(false);
    }
    sqlx::query("DELETE FROM operator_media WHERE id = ? AND notice_id IS NULL").bind(id).execute(&st.db).await?;
    Ok(true)
}

/// POST /v1/admin/notices {target, title, body, created_at, key, signature, media?} → {"id": n}
pub async fn publish_notice(State(st): State<AppState>, body: Body) -> ApiResult {
    let req: NoticeRequest = json_body(body).await?;
    let target = if req.target == EVERYONE { None } else { Some(account_id(&req.target)?) };
    // Exactly the text that was signed: nothing is trimmed here.
    let title = operator::clean_line(&req.title, operator::MAX_TITLE)
        .filter(|t| *t == req.title)
        .ok_or_else(|| bad_request("title must be 1-120 characters on one line, without spaces around it"))?;
    let text = operator::clean_text(&req.body, operator::MAX_BODY)
        .filter(|t| *t == req.body)
        .ok_or_else(|| bad_request("body must be 1-2000 characters, without spaces around it"))?;
    recent(req.created_at, "created_at")?;
    if let Some(account) = &target {
        let exists = sqlx::query("SELECT id FROM accounts WHERE id = ?").bind(account).fetch_optional(&st.db).await?;
        if exists.is_none() {
            return Err(not_found("unknown account"));
        }
    }
    let to = target.as_deref().unwrap_or(EVERYONE);
    let (signer, signature) = req.signed.check(&st, &operator::notice_string(to, req.created_at, &title, &text))?;
    // The file: its own statement, by the key that signed the notice.
    let media = match &req.media {
        None => None,
        Some(m) => {
            let hash = operator::parse_sha256(&m.sha256).ok_or_else(|| bad_request("media.sha256 must be 64 lower case hex digits"))?;
            if m.mime != operator::MEDIA_MIME_MP4 {
                return Err(bad_request("media.mime must be video/mp4"));
            }
            let message = operator::notice_media_string(to, req.created_at, &title, &text, &m.sha256, m.size, &m.mime);
            let sig = b64::decode(&m.signature).filter(|s| operator::verify(&signer, &message, s));
            Some((hash, m.size, m.mime.clone(), sig.ok_or_else(|| bad_request("the media is not signed by the key of the notice"))?))
        }
    };
    let mut tx = st.db.begin().await?;
    let done = sqlx::query("INSERT INTO operator_notices (account_id, title, body, created_at, signer, signature) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&target)
        .bind(&title)
        .bind(&text)
        .bind(req.created_at)
        .bind(&signer[..])
        .bind(&signature)
        .execute(&mut *tx)
        .await?;
    let id = done.last_insert_id();
    if let Some((hash, size, mime, sig)) = &media {
        let taken = sqlx::query(
            "UPDATE operator_media SET notice_id = ?, signature = ?, state = ?
             WHERE sha256 = ? AND size = ? AND mime = ? AND state = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(id)
        .bind(sig)
        .bind(MEDIA_TAKEN)
        .bind(&hash[..])
        .bind(size)
        .bind(mime)
        .bind(MEDIA_READY)
        .execute(&mut *tx)
        .await?;
        if taken.rows_affected() != 1 {
            // The transaction is dropped: no notice without the file its signer meant.
            return Err(bad_request("upload the media first (PUT /v1/admin/notices/media/{sha256})"));
        }
    }
    tx.commit().await?;
    // Connected apps fetch it now; the others when they connect.
    let event = json!({"kind": "operator_notice", "id": id});
    match &target {
        Some(account) => st.hub.send_event(account, 0, &event),
        None => st.hub.broadcast_event(&event),
    }
    // The others get the wake-up of a message: no text of the notice leaves the server, and the
    // app fetches it when it is opened.
    st.push.notify_devices(target.clone());
    info!(id, everyone = target.is_none(), media = media.is_some(), "admin published a notice");
    Ok(reply(StatusCode::OK, json!({ "id": id })))
}

/// How many accounts got each of these notices, and how many of them read it. Totals only: which
/// accounts is not for the admin API to tell.
async fn seen_counts(st: &AppState, ids: &[i64]) -> Result<HashMap<i64, (i64, i64)>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "SELECT notice_id, COUNT(*) AS received, CAST(SUM(is_read) AS SIGNED) AS read_by
         FROM operator_notice_seen WHERE notice_id IN ({}) GROUP BY notice_id",
        placeholders(ids.len())
    );
    let mut q = sqlx::query(&sql);
    for id in ids {
        q = q.bind(id);
    }
    let rows = q.fetch_all(&st.db).await?;
    Ok(rows.iter().map(|r| (r.i64("notice_id"), (r.i64("received"), r.i64("read_by")))).collect())
}

/// GET /v1/admin/notices?limit=50&offset=0, newest first, with how many accounts got and read
/// each, and the size limit of a video.
pub async fn list_notices(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let limit = int_param(&p, "limit", 50, 1, 200)?;
    let offset = int_param(&p, "offset", 0, 0, 1_000_000)?;
    let total = sqlx::query("SELECT COUNT(*) AS v FROM operator_notices").fetch_one(&st.db).await?.i64("v");
    let rows = sqlx::query(
        "SELECT n.id, n.account_id, n.title, n.body, n.created_at, a.number, m.sha256, m.size, m.mime
         FROM operator_notices n LEFT JOIN accounts a ON a.id = n.account_id
         LEFT JOIN operator_media m ON m.notice_id = n.id ORDER BY n.id DESC LIMIT ? OFFSET ?",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&st.db)
    .await?;
    let ids: Vec<i64> = rows.iter().map(|r| r.i64("id")).collect();
    let seen = seen_counts(&st, &ids).await?;
    let accounts = sqlx::query("SELECT COUNT(*) AS v FROM accounts").fetch_one(&st.db).await?.i64("v");
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let (received, read) = seen.get(&r.i64("id")).copied().unwrap_or_default();
            let audience = if r.opt_string("account_id").is_some() { 1 } else { accounts };
            let media = r.opt_bytes("sha256").map(|h| json!({"sha256": hex::encode(h), "size": r.i64("size"), "mime": r.string("mime")}));
            json!({"id": r.i64("id"), "target": r.opt_string("account_id").unwrap_or_else(|| EVERYONE.into()), "number": r.opt_string("number"),
                   "title": r.string("title"), "body": r.string("body"), "created_at": r.i64("created_at"), "media": media,
                   "received": received, "read": read, "audience": audience})
        })
        .collect();
    // The limit, for the admin app to refuse a larger file before it uploads anything.
    Ok(reply(StatusCode::OK, json!({ "total": total, "items": items, "media_max_bytes": max_media_bytes(&st) })))
}

/// POST /v1/admin/notices/{id}/delete: the server stops handing it out. Apps that already
/// have it keep it (and a video they already downloaded); its file is deleted here.
pub async fn delete_notice(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id: u64 = id.parse().map_err(|_| bad_request("notice id must be a number"))?;
    let media = sqlx::query("SELECT id FROM operator_media WHERE notice_id = ?").bind(id).fetch_optional(&st.db).await?;
    let done = sqlx::query("DELETE FROM operator_notices WHERE id = ?").bind(id).execute(&st.db).await?;
    if done.rows_affected() == 0 {
        return Err(not_found("unknown notice"));
    }
    // The notice is gone already; what fails here is left to the cleanup (jobs.rs).
    if let Some(media) = media {
        if let Err(e) = remove_media(&st, &media.string("id")).await {
            warn!(error = %e, "remove the file of a deleted notice failed");
        }
    }
    info!(id, "admin deleted a notice");
    Ok(no_content())
}
