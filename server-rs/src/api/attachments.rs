//! Attachments: slot creation, streaming upload into object storage, download (API section 9).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use futures_util::{StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;
use tokio_util::io::StreamReader;
use tracing::{error, warn};

use super::keys::null_default;
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{
    bad_request, conflict, forbidden, internal_from, not_found, rate_limited, storage_unavailable,
    too_large, ApiError, ApiResult,
};
use crate::ids;
use crate::state::AppState;
use crate::storage::StorageError;
use crate::validate::{parse_json, MAX_JSON_BODY};

// Attachment states.
pub const ATTACHMENT_CREATED: i64 = 0;
pub const ATTACHMENT_UPLOADING: i64 = 1;
pub const ATTACHMENT_UPLOADED: i64 = 2;
/// A resumable upload that was cancelled or refused (api/attachment_uploads.rs): nothing is
/// stored, the row stays for the daily quota.
pub const ATTACHMENT_GIVEN_UP: i64 = 3;

pub const KIND_MESSAGE: &str = "message";
pub const KIND_AVATAR: &str = "avatar";

/// Avatars are kept for as long as anything may refer to them (they have no expiry), so they
/// get a much smaller limit than message attachments. Clients upload a 512x512 JPEG,
/// encrypted, and refuse to download avatars above 8 MiB.
pub const MAX_AVATAR_BYTES: i64 = 8 << 20;

/// How long an avatar stays after its owner replaced it (`avatar_replaced`). A device that was
/// offline still holds the old profile and may publish it again; devices are unlinked after 30
/// days without a sign of life by default.
pub const SUPERSEDED_AVATAR_KEEP_MS: i64 = 30 * 86_400_000;

/// Uploads one account may stream at the same time (each holds a connection and up to 32 MiB
/// of memory or a temporary file). Clients upload the attachments of a message one by one.
pub(crate) const MAX_CONCURRENT_UPLOADS: usize = 8;

/// Uploads in progress per account.
#[derive(Default)]
pub struct UploadSlots(Arc<Mutex<HashMap<String, usize>>>);

/// One upload in progress; released when dropped.
pub struct UploadSlot {
    slots: Arc<Mutex<HashMap<String, usize>>>,
    account: String,
}

impl UploadSlots {
    /// None when the account already has `max` uploads in progress.
    pub fn acquire(&self, account: &str, max: usize) -> Option<UploadSlot> {
        let mut m = self.0.lock().unwrap();
        let n = m.entry(account.to_string()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(UploadSlot { slots: self.0.clone(), account: account.to_string() })
    }
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        let mut m = self.slots.lock().unwrap();
        if let Some(n) = m.get_mut(&self.account) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.account);
            }
        }
    }
}

/// Deadline for streaming `size` bytes: a fixed allowance plus a very conservative minimum
/// throughput of 64 KiB/s.
pub(crate) fn transfer_timeout(size: i64) -> Duration {
    Duration::from_secs(5 * 60 + (size.max(0) / (64 << 10)) as u64)
}

#[derive(Deserialize)]
struct CreateRequest {
    #[serde(default)]
    size: Option<i64>,
    #[serde(default, deserialize_with = "null_default")]
    kind: String,
    /// It will be sent in pieces (api/attachment_uploads.rs).
    #[serde(default, deserialize_with = "null_default")]
    resumable: bool,
    /// Kept for this long only (kind "message"), when that is less than
    /// CHATAPP_ATTACHMENT_TTL_DAYS: the photo of a story. See [`attachment_expiry`].
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

/// Shortest lifetime of an attachment: the daily quota counts what was created in the last 24
/// hours, so nothing may be gone before that.
const MIN_ATTACHMENT_TTL_SECONDS: i64 = 24 * 3600;

/// When an attachment created at `now` with this `ttl_seconds` stops being served; None: with
/// the server's own limit, which applies in any case. Only the photos of stories have one: they
/// are refused while stories are off. (The envelopes with a `ttl_seconds` are not, api/messages.rs:
/// an author takes a story back with them.)
fn attachment_expiry(ttl_seconds: Option<i64>, kind: &str, stories: bool, now: i64) -> Result<Option<i64>, ApiError> {
    match ttl_seconds {
        None => Ok(None),
        Some(_) if kind != KIND_MESSAGE => Err(bad_request("ttl_seconds is for kind message")),
        Some(s) if s <= 0 => Err(bad_request("ttl_seconds must be a positive integer")),
        Some(_) if !stories => Err(forbidden("stories are turned off on this server")),
        Some(s) => Ok(Some(now.saturating_add(s.max(MIN_ATTACHMENT_TTL_SECONDS).saturating_mul(1000)))),
    }
}

pub async fn create(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: CreateRequest = parse_json(body, MAX_JSON_BODY).await?;
    let size = match req.size {
        Some(s) if s >= 1 => s,
        _ => return Err(bad_request("size must be a positive integer")),
    };
    if size > st.settings.get().attachment_max_bytes {
        return Err(too_large("attachment exceeds max_attachment_bytes"));
    }
    if req.kind != KIND_MESSAGE && req.kind != KIND_AVATAR {
        return Err(bad_request("kind must be message or avatar"));
    }
    if req.kind == KIND_AVATAR && size > MAX_AVATAR_BYTES {
        return Err(too_large("avatar exceeds the avatar size limit"));
    }
    let now = crate::now_millis();
    let expires_at = attachment_expiry(req.ttl_seconds, &req.kind, st.settings.get().stories_enabled, now)?;
    // The account row is locked while the quota is checked and the slot inserted, so that
    // parallel requests cannot each see the same remaining quota.
    let mut tx = st.db.begin().await?;
    sqlx::query!("SELECT id FROM accounts WHERE id = ? FOR UPDATE", &p.account)
        .fetch_optional(&mut *tx)
        .await?;
    // Per-account daily quota (declared sizes, including uploads that never completed).
    // SUM is a DECIMAL: read it as text and parse, like RowExt::i64 did.
    let used: i64 = sqlx::query!("SELECT COALESCE(SUM(size), 0) AS `used!: String` FROM attachments WHERE owner_id = ? AND created_at > ?", &p.account, crate::now_millis() - 24 * 3600 * 1000)
        .fetch_one(&mut *tx)
        .await?
        .used
        .split('.')
        .next()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| panic!("column used: not an integer"));
    if used + size > st.cfg.attachment_daily_bytes {
        let mut e = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "quota_exceeded",
            "daily upload quota reached",
        );
        e.retry_after = Some(Duration::from_secs(3600));
        return Err(e);
    }
    if req.kind == KIND_AVATAR {
        let total: i64 = sqlx::query("SELECT CAST(COALESCE(SUM(size), 0) AS SIGNED) AS v FROM attachments WHERE owner_id = ? AND kind = ?")
            .bind(&p.account)
            .bind(KIND_AVATAR)
            .fetch_one(&mut *tx)
            .await?
            .i64("v");
        if total + size > st.cfg.avatar_total_bytes {
            let mut e = ApiError::new(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded", "avatar storage quota reached");
            e.retry_after = Some(Duration::from_secs(24 * 3600));
            return Err(e);
        }
    }
    let id = ids::new_attachment_id();
    sqlx::query("INSERT INTO attachments (id, owner_id, kind, size, state, created_at, upload_device, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id)
        .bind(&p.account)
        .bind(&req.kind)
        .bind(size)
        .bind(ATTACHMENT_CREATED)
        .bind(now)
        .bind(req.resumable.then_some(p.device))
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut answer = json!({"id": id});
    if req.resumable {
        answer["upload"] = super::attachment_uploads::limits_json(now);
    }
    Ok(reply(StatusCode::OK, answer))
}

/// Notes that `account` put the avatar `new` where `old` was (its profile, or a v1 group), in the
/// transaction that does it: jobs.rs removes `old` after `SUPERSEDED_AVATAR_KEEP_MS`.
///
/// Only an avatar the account uploaded itself is noted. The server does not check whose avatar a
/// profile or a group names, so an account could otherwise have somebody else's removed by naming
/// it once and replacing it: that of a private group (v2) is known to its members only, and the
/// server cannot tell that it is in use.
pub(crate) async fn avatar_replaced(
    tx: &mut sqlx::MySqlConnection,
    account: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<(), sqlx::Error> {
    if let Some(new) = new {
        sqlx::query("DELETE FROM superseded_avatars WHERE id = ?").bind(new).execute(&mut *tx).await?;
    }
    if let Some(old) = old.filter(|old| Some(*old) != new) {
        sqlx::query(
            "INSERT INTO superseded_avatars (id, superseded_at)
             SELECT id, ? FROM attachments WHERE id = ? AND owner_id = ? AND kind = ?
             ON DUPLICATE KEY UPDATE superseded_at = VALUES(superseded_at)",
        )
        .bind(crate::now_millis())
        .bind(old)
        .bind(account)
        .bind(KIND_AVATAR)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

pub(super) fn path_attachment_id(id: &str) -> Result<String, ApiError> {
    if !ids::valid_attachment_id(id) {
        return Err(bad_request(
            "id must be a 32-character lowercase hex attachment id",
        ));
    }
    Ok(id.to_string())
}

pub async fn upload(
    State(st): State<AppState>,
    p: Principal,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult {
    let id = path_attachment_id(&id)?;
    let row = sqlx::query!("SELECT owner_id AS `owner_id: String`, size, state FROM attachments WHERE id = ?", &id)
        .fetch_optional(&st.db)
        .await?;
    let Some(row) = row else {
        return Err(not_found("unknown attachment"));
    };
    let (owner, size) = (row.owner_id, row.size);
    if owner != p.account {
        return Err(forbidden("only the creator can upload this attachment"));
    }
    // Known length (Content-Length, or an empty body): must match the declared size.
    if let Some(len) = body.size_hint().exact() {
        if len as i128 != size as i128 {
            if len as i128 > size as i128 {
                return Err(too_large("body is larger than the declared size"));
            }
            return Err(bad_request("body length does not match the declared size"));
        }
    }
    // Before the attachment's slot is claimed, so that a refused upload can be retried.
    let Some(slot) = st.uploads.acquire(&p.account, MAX_CONCURRENT_UPLOADS) else {
        return Err(rate_limited(Duration::from_secs(5)));
    };
    // Claim the upload slot atomically (only once, and not one opened for pieces).
    let res = sqlx::query("UPDATE attachments SET state = ? WHERE id = ? AND owner_id = ? AND state = ? AND upload_device IS NULL")
        .bind(ATTACHMENT_UPLOADING)
        .bind(&id)
        .bind(&p.account)
        .bind(ATTACHMENT_CREATED)
        .execute(&st.db)
        .await?;
    if res.rows_affected() != 1 {
        return Err(conflict("attachment already uploaded, or uploaded in pieces"));
    }
    // From here on the transfer runs in its own task, so the slot is released (or the upload
    // completed) even if the client goes away and this request future is dropped.
    let st2 = st.clone();
    tokio::spawn(async move {
        let _slot = slot;
        store_upload(&st2, &id, size, body).await
    })
        .await
        .map_err(|e| internal_from("attachment upload task failed", e))?
}

async fn store_upload(st: &AppState, id: &str, size: i64, body: Body) -> ApiResult {
    let release = || async {
        if let Err(e) = sqlx::query!("UPDATE attachments SET state = ? WHERE id = ? AND state = ?", ATTACHMENT_CREATED, id, ATTACHMENT_UPLOADING)
            .execute(&st.db)
            .await
        {
            warn!(attachment = %id, error = %e, "reset attachment state failed");
        }
    };
    let deadline = Instant::now() + transfer_timeout(size);
    let mut reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));

    let put = st.store.put(id, Box::pin(&mut reader), size as u64);
    let result = match tokio::time::timeout_at(deadline, put).await {
        Ok(r) => r,
        Err(_) => Err(StorageError::Read(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upload deadline exceeded",
        ))),
    };
    if let Err(e) = result {
        release().await;
        return Err(match e {
            StorageError::SizeMismatch => bad_request("body is shorter than the declared size"),
            StorageError::Read(_) => bad_request("upload interrupted"),
            e => {
                error!(attachment = %id, error = %e, "attachment upload to storage failed");
                storage_unavailable(e)
            }
        });
    }
    // The store read exactly size bytes; anything left means the body was too long.
    let mut extra = [0u8; 1];
    let n = match tokio::time::timeout_at(deadline, reader.read(&mut extra)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    if n > 0 {
        release().await;
        if let Err(e) = st.store.delete(id).await {
            warn!(attachment = %id, error = %e, "delete oversized attachment failed");
        }
        return Err(too_large("body is larger than the declared size"));
    }
    sqlx::query!("UPDATE attachments SET state = ?, uploaded_at = ? WHERE id = ?", ATTACHMENT_UPLOADED, crate::now_millis(), id)
        .execute(&st.db)
        .await?;
    crate::metrics::bump(crate::metrics::ATTACHMENTS_UPLOADED, 1);
    crate::metrics::bump(crate::metrics::ATTACHMENT_BYTES, size);
    Ok(no_content())
}

pub async fn download(
    State(st): State<AppState>,
    _p: Principal,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let id = path_attachment_id(&id)?;
    let size = sqlx::query("SELECT size FROM attachments WHERE id = ? AND state = ? AND (expires_at IS NULL OR expires_at > ?)")
        .bind(&id)
        .bind(ATTACHMENT_UPLOADED)
        .bind(crate::now_millis())
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| not_found("unknown attachment"))?
        .i64("size")
        .max(0) as u64;
    // Uploaded only once: what is behind an id never changes.
    let etag = format!("\"{id}\"");
    serve_object(&st, &id, "application/octet-stream", "unknown attachment", size, Some(&etag), &headers).await
}

/// The part of a file a `Range` header asks for.
#[derive(Debug, PartialEq)]
enum Part {
    /// No range, or one this server does not serve (several parts, other units): the whole file,
    /// as HTTP allows.
    Whole,
    /// First byte and the one after the last.
    Bytes(u64, u64),
    /// Nothing of the file is in the range.
    Outside,
}

fn requested_part(range: Option<&str>, size: u64) -> Part {
    let Some((a, b)) = range.and_then(|r| r.strip_prefix("bytes=")).and_then(|r| r.split_once('-')) else { return Part::Whole };
    let num = |s: &str| if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) { None } else { s.parse::<u64>().ok() };
    let (start, end) = match (num(a), num(b)) {
        (Some(a), Some(b)) if a <= b => (a, size.min(b.saturating_add(1))),
        (Some(a), None) if b.is_empty() => (a, size),
        // The last n bytes.
        (None, Some(n)) if a.is_empty() => (if n == 0 { size } else { size.saturating_sub(n) }, size),
        _ => return Part::Whole,
    };
    if start < end { Part::Bytes(start, end) } else { Part::Outside }
}

/// The part a request asks for. With `If-Range` the range counts only for the object it names:
/// another one is sent whole.
fn part_of(headers: &HeaderMap, size: u64, etag: Option<&str>) -> Part {
    let get = |name| headers.get(name).and_then(|v: &header::HeaderValue| v.to_str().ok());
    if headers.contains_key(header::IF_RANGE) && (etag.is_none() || get(header::IF_RANGE) != etag) {
        return Part::Whole;
    }
    requested_part(get(header::RANGE), size)
}

/// Answers with an object of `size` bytes, whole or the range the request asks for (a download
/// that broke off goes on from there); `missing`: the message of the 404.
pub(super) async fn serve_object(
    st: &AppState,
    key: &str,
    content_type: &str,
    missing: &str,
    size: u64,
    etag: Option<&str>,
    headers: &HeaderMap,
) -> ApiResult {
    let mut resp = match part_of(headers, size, etag) {
        Part::Whole => stream_object(st, key, content_type, missing).await?,
        Part::Bytes(start, end) => Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_RANGE, format!("bytes {start}-{}/{size}", end - 1))
            .header(header::CONTENT_LENGTH, (end - start).to_string())
            .body(timed_body(st.store.get_range(key, start, end), key, end - start))
            .map_err(|e| internal_from("build range response", e))?,
        Part::Outside => Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(header::CONTENT_RANGE, format!("bytes */{size}"))
            .body(Body::empty())
            .map_err(|e| internal_from("build range response", e))?,
    };
    resp.headers_mut().insert(header::ACCEPT_RANGES, header::HeaderValue::from_static("bytes"));
    if let Some(v) = etag.and_then(|e| header::HeaderValue::from_str(e).ok()) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    Ok(resp)
}

/// A download's body with its write deadline: the stream ends (and the connection breaks) once
/// it passes.
pub(super) fn timed_body(stream: crate::storage::ByteStream, key: &str, size: u64) -> Body {
    let deadline = tokio::time::sleep(transfer_timeout(size as i64));
    let log_id = key.to_string();
    Body::from_stream(
        stream
            .take_until(deadline)
            .inspect_err(move |e| warn!(attachment = %log_id, error = %e, "attachment download interrupted")),
    )
}

/// Answers with an object of the store as it is, streamed; `missing`: the message of the 404.
pub(super) async fn stream_object(st: &AppState, key: &str, content_type: &str, missing: &str) -> ApiResult {
    let (stream, size) = match st.store.get(key).await {
        Ok(v) => v,
        Err(StorageError::NotFound) => return Err(not_found(missing)),
        Err(e) => {
            error!(attachment = %key, error = %e, "attachment download from storage failed");
            return Err(storage_unavailable(e));
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, size.to_string())
        .body(timed_body(stream, key, size))
        .map_err(|e| internal_from("build download response", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_deadline_grows_with_size() {
        assert_eq!(transfer_timeout(0), Duration::from_secs(300));
        assert_eq!(transfer_timeout(-1), Duration::from_secs(300));
        assert_eq!(transfer_timeout((64 << 10) - 1), Duration::from_secs(300));
        assert_eq!(transfer_timeout(60 * (64 << 10)), Duration::from_secs(360));
        // 100 MiB at 64 KiB/s.
        assert_eq!(transfer_timeout(100 << 20), Duration::from_secs(300 + 1600));
    }

    #[test]
    fn lifetimes_of_attachments() {
        let day = 86_400_000;
        assert_eq!(attachment_expiry(None, KIND_MESSAGE, true, 5).unwrap(), None);
        assert_eq!(attachment_expiry(None, KIND_AVATAR, true, 5).unwrap(), None);
        assert_eq!(attachment_expiry(Some(86_400), KIND_MESSAGE, true, 5).unwrap(), Some(day + 5));
        assert_eq!(attachment_expiry(Some(60), KIND_MESSAGE, true, 5).unwrap(), Some(day + 5), "the daily quota still sees it");
        assert_eq!(attachment_expiry(Some(2 * 86_400), KIND_MESSAGE, true, 5).unwrap(), Some(2 * day + 5));
        assert!(attachment_expiry(Some(86_400), KIND_AVATAR, true, 5).is_err());
        assert!(attachment_expiry(Some(0), KIND_MESSAGE, true, 5).is_err());
        // Stories off: ordinary attachments only.
        assert_eq!(attachment_expiry(None, KIND_MESSAGE, false, 5).unwrap(), None);
        assert_eq!(attachment_expiry(Some(86_400), KIND_MESSAGE, false, 5).unwrap_err().status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn attachment_ids_in_paths() {
        let id = ids::new_attachment_id();
        assert_eq!(path_attachment_id(&id).unwrap(), id);
        for bad in ["", "abc", &id.to_uppercase(), &format!("{id}0"), "../../etc/passwd", &"g".repeat(32)] {
            assert_eq!(path_attachment_id(bad).unwrap_err().status, StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[test]
    fn concurrent_uploads_per_account() {
        let slots = UploadSlots::default();
        let mut a: Vec<UploadSlot> = (0..3).map(|_| slots.acquire("a", 3).unwrap()).collect();
        assert!(slots.acquire("a", 3).is_none());
        // Other accounts are not affected.
        let b = slots.acquire("b", 3).unwrap();
        a.pop();
        let again = slots.acquire("a", 3).unwrap();
        assert!(slots.acquire("a", 3).is_none());
        drop(again);
        drop(a);
        assert!(slots.0.lock().unwrap().get("a").is_none());
        drop(b);
        assert!(slots.0.lock().unwrap().get("b").is_none(), "released accounts are forgotten");
    }

    #[test]
    fn create_request_fields_are_optional() {
        let r: CreateRequest = crate::validate::parse_json_bytes(br#"{"size":10,"kind":"avatar"}"#).unwrap();
        assert_eq!((r.size, r.kind.as_str(), r.resumable), (Some(10), KIND_AVATAR, false));
        assert!(crate::validate::parse_json_bytes::<CreateRequest>(br#"{"size":10,"kind":"message","resumable":true}"#).unwrap().resumable);
        let r: CreateRequest = crate::validate::parse_json_bytes(br#"{"kind":null}"#).unwrap();
        assert_eq!((r.size, r.kind.as_str()), (None, ""));
    }

    #[test]
    fn ranges() {
        let part = |r| requested_part(Some(r), 1000);
        assert_eq!(requested_part(None, 1000), Part::Whole);
        assert_eq!(part("bytes=0-0"), Part::Bytes(0, 1));
        assert_eq!(part("bytes=100-"), Part::Bytes(100, 1000));
        assert_eq!(part("bytes=100-5000"), Part::Bytes(100, 1000));
        assert_eq!(part("bytes=100-18446744073709551615"), Part::Bytes(100, 1000));
        assert_eq!(part("bytes=-100"), Part::Bytes(900, 1000));
        assert_eq!(part("bytes=-5000"), Part::Bytes(0, 1000));
        for r in ["bytes=1000-", "bytes=-0", "bytes=5000-6000"] {
            assert_eq!(part(r), Part::Outside, "{r}");
        }
        for r in ["bytes=5-4", "bytes=0-1,5-6", "items=0-1", "bytes=a-b", "bytes=-", "bytes=+1-2", ""] {
            assert_eq!(part(r), Part::Whole, "{r}");
        }
    }

    #[test]
    fn a_range_of_another_object_is_not_served() {
        let headers = |if_range: Option<&'static str>| {
            let mut h = HeaderMap::new();
            h.insert(header::RANGE, header::HeaderValue::from_static("bytes=10-"));
            if let Some(v) = if_range {
                h.insert(header::IF_RANGE, header::HeaderValue::from_static(v));
            }
            h
        };
        assert_eq!(part_of(&headers(None), 100, Some("\"a\"")), Part::Bytes(10, 100));
        assert_eq!(part_of(&headers(Some("\"a\"")), 100, Some("\"a\"")), Part::Bytes(10, 100));
        assert_eq!(part_of(&headers(Some("\"b\"")), 100, Some("\"a\"")), Part::Whole);
        assert_eq!(part_of(&headers(Some("\"a\"")), 100, None), Part::Whole);
    }
}
