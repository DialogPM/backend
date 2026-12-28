//! Attachments uploaded in pieces (docs/API.md section 10): an upload that broke off goes on
//! after the last piece the server holds, instead of from the beginning.
//!
//! `POST /v1/attachments` with `"resumable": true` opens the upload; the attachment id, 128
//! random bits, names it, and only the device that opened it can use it. Each piece is an object
//! of its own in the store, so nothing depends on how the storage service does multipart
//! uploads, and a piece may be smaller than those allow. A piece is kept whole or not at all,
//! and always starts where the bytes held end: there are no gaps, no overlaps, and no byte held
//! is ever replaced. At the end the pieces are read one after the other into the attachment's
//! object, whose digest must be the one the client gives.
//!
//! What a partial upload takes counts like any other: its whole size is charged to the daily
//! quota when it is opened, also when it is given up. It ends `UPLOAD_KEEP_MS` after it was
//! opened, whatever arrives meanwhile; jobs.rs then removes the row and the pieces.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use axum::body::{Body, HttpBody};
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use futures_util::{StreamExt, TryStreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_util::io::StreamReader;
use tracing::{error, warn};

use super::attachments::{
    path_attachment_id, transfer_timeout, ATTACHMENT_CREATED, ATTACHMENT_GIVEN_UP, ATTACHMENT_UPLOADED, MAX_CONCURRENT_UPLOADS,
};
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{bad_request, conflict, forbidden, gone, internal_from, not_found, rate_limited, storage_unavailable, too_large, ApiError, ApiResult};
use crate::ids;
use crate::jobs::STALE_UPLOAD_AGE_MS;
use crate::state::AppState;
use crate::storage::StorageError;
use crate::validate::{parse_json, MAX_JSON_BODY};

/// Largest piece: it is held in memory until it is stored.
pub const PIECE_MAX: i64 = 4 << 20;
/// Smallest piece, except the last one: every piece is an object and a row.
pub const PIECE_MIN: i64 = 256 << 10;
/// How long after it was opened an upload can be continued: an hour less than jobs.rs waits
/// before it removes it, so that it never removes one that is being put together.
pub const UPLOAD_KEEP_MS: i64 = STALE_UPLOAD_AGE_MS - 3600 * 1000;
/// A piece whose object was never confirmed is removed after this.
const UNCONFIRMED_PIECE_MS: i64 = 3600 * 1000;

/// Uploads being put together right now (by this process).
#[derive(Default)]
pub struct Assembling(Arc<Mutex<HashSet<String>>>);

struct AssemblingOne(Arc<Mutex<HashSet<String>>>, String);

impl Assembling {
    fn start(&self, id: &str) -> Option<AssemblingOne> {
        self.0.lock().unwrap().insert(id.to_string()).then(|| AssemblingOne(self.0.clone(), id.to_string()))
    }
}

impl Drop for AssemblingOne {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}

fn piece_key(id: &str) -> String {
    format!("pieces/{id}")
}

/// What `POST /v1/attachments` adds to its answer for a resumable upload.
pub(super) fn limits_json(created_at: i64) -> Value {
    json!({"piece_min": PIECE_MIN, "piece_max": PIECE_MAX, "expires_at": created_at + UPLOAD_KEEP_MS})
}

struct Upload {
    size: i64,
    received: i64,
    state: i64,
    created_at: i64,
}

/// Who may touch an upload, from its row: the device that opened it, until it ends.
fn check_owner(p: &Principal, owner: &str, device: Option<i64>, state: i64, created_at: i64, now: i64) -> Result<(), ApiError> {
    if owner != p.account || device.is_some_and(|d| d != p.device) {
        return Err(forbidden("only the device that opened this upload can use it"));
    }
    if device.is_none() {
        return Err(conflict("this attachment is not uploaded in pieces"));
    }
    if state == ATTACHMENT_GIVEN_UP || (state != ATTACHMENT_UPLOADED && now - created_at >= UPLOAD_KEEP_MS) {
        return Err(gone("this upload has ended"));
    }
    Ok(())
}

async fn load(st: &AppState, p: &Principal, id: &str) -> Result<Upload, ApiError> {
    let row = sqlx::query("SELECT owner_id, upload_device, size, received, state, created_at FROM attachments WHERE id = ?")
        .bind(id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| not_found("unknown attachment"))?;
    let u = Upload { size: row.i64("size"), received: row.i64("received"), state: row.i64("state"), created_at: row.i64("created_at") };
    check_owner(p, &row.string("owner_id"), row.opt_i64("upload_device"), u.state, u.created_at, crate::now_millis())?;
    Ok(u)
}

/// The piece does not start where the bytes held end; the client goes on from `received`.
fn offset_mismatch(received: i64) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "offset_mismatch", "the piece does not start where the upload is").with("received", received)
}

/// Whether a piece of `len` bytes at `offset` can follow the `received` bytes held.
fn check_piece(size: i64, received: i64, offset: i64, len: i64) -> Result<(), ApiError> {
    if offset != received {
        return Err(offset_mismatch(received));
    }
    if len < 1 {
        return Err(bad_request("the piece is empty"));
    }
    if len > PIECE_MAX {
        return Err(too_large("the piece is larger than piece_max"));
    }
    if len > size - received {
        return Err(too_large("the piece goes past the declared size"));
    }
    if len < PIECE_MIN && len != size - received {
        return Err(bad_request("only the last piece may be smaller than piece_min"));
    }
    Ok(())
}

fn offset_param(query: Option<&str>) -> Result<i64, ApiError> {
    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "offset")
        .and_then(|(_, v)| v.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or_else(|| bad_request("offset must be a number of bytes"))
}

fn progress(u: &Upload) -> Value {
    json!({
        "size": u.size,
        "received": u.received,
        "piece_min": PIECE_MIN,
        "piece_max": PIECE_MAX,
        "complete": u.state == ATTACHMENT_UPLOADED,
        "expires_at": u.created_at + UPLOAD_KEEP_MS,
    })
}

/// GET /v1/attachments/{id}/upload: how much of it the server holds.
pub async fn status(State(st): State<AppState>, p: Principal, Path(id): Path<String>) -> ApiResult {
    let id = path_attachment_id(&id)?;
    Ok(reply(StatusCode::OK, progress(&load(&st, &p, &id).await?)))
}

/// Checks a piece before its body is read, by its declared length (when there is one).
async fn admit(st: &AppState, p: &Principal, id: &str, query: Option<&str>, declared: Option<i64>) -> Result<(String, i64, Upload), ApiError> {
    let id = path_attachment_id(id)?;
    let offset = offset_param(query)?;
    let u = load(st, p, &id).await?;
    if u.state != ATTACHMENT_CREATED {
        return Err(conflict("attachment already uploaded"));
    }
    check_piece(u.size, u.received, offset, declared.unwrap_or(PIECE_MIN.min(u.size - u.received).max(1)))?;
    Ok((id, offset, u))
}

/// PUT /v1/attachments/{id}/upload?offset=N: the next piece.
pub async fn piece(State(st): State<AppState>, p: Principal, Path(id): Path<String>, RawQuery(q): RawQuery, body: Body) -> ApiResult {
    let declared = body.size_hint().exact().map(|n| n.min(i64::MAX as u64) as i64);
    let (id, offset, u) = match admit(&st, &p, &id, q.as_deref(), declared).await {
        Ok(a) => a,
        Err(e) => {
            // An answer sent while the client still writes may be lost with the connection, and
            // this one tells it where to go on. Read and thrown away, never more than a piece.
            if declared.is_some_and(|n| n <= PIECE_MAX) {
                let drain = body.into_data_stream().take_while(|b| std::future::ready(b.is_ok())).for_each(|_| std::future::ready(()));
                let _ = tokio::time::timeout(std::time::Duration::from_secs(30), drain).await;
            }
            return Err(e);
        }
    };
    let Some(slot) = st.uploads.acquire(&p.account, MAX_CONCURRENT_UPLOADS) else {
        return Err(rate_limited(std::time::Duration::from_secs(5)));
    };
    let read = axum::body::to_bytes(body, PIECE_MAX as usize);
    let bytes = match tokio::time::timeout(transfer_timeout(PIECE_MAX), read).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) if e.to_string().contains("length limit") => return Err(too_large("the piece is larger than piece_max")),
        _ => return Err(bad_request("upload interrupted")),
    };
    check_piece(u.size, u.received, offset, bytes.len() as i64)?;
    // In a task of its own: a client that goes away does not leave it half done.
    tokio::spawn(async move {
        let _slot = slot;
        store_piece(&st, &id, offset, bytes).await
    })
    .await
    .map_err(|e| internal_from("attachment piece task failed", e))?
}

async fn store_piece(st: &AppState, id: &str, offset: i64, bytes: bytes::Bytes) -> ApiResult {
    let piece = ids::new_attachment_id();
    let end = offset + bytes.len() as i64;
    sqlx::query("INSERT INTO attachment_pieces (id, attachment_id, start, size, confirmed, created_at) VALUES (?, ?, ?, ?, 0, ?)")
        .bind(&piece)
        .bind(id)
        .bind(offset)
        .bind(bytes.len() as i64)
        .bind(crate::now_millis())
        .execute(&st.db)
        .await?;
    let size = bytes.len() as u64;
    if let Err(e) = st.store.put(&piece_key(&piece), Box::pin(std::io::Cursor::new(bytes)), size).await {
        error!(attachment = %id, error = %e, "storing a piece of an attachment failed");
        drop_piece(st, &piece).await;
        return Err(storage_unavailable(e));
    }
    match confirm_piece(st, id, &piece, offset, end).await {
        Ok(true) => Ok(reply(StatusCode::OK, json!({"received": end}))),
        Ok(false) => {
            // Another request brought these bytes first, or the upload ended meanwhile.
            drop_piece(st, &piece).await;
            let row = sqlx::query("SELECT received, state FROM attachments WHERE id = ?").bind(id).fetch_optional(&st.db).await?;
            match row {
                Some(r) if r.i64("state") == ATTACHMENT_CREATED => Err(offset_mismatch(r.i64("received"))),
                Some(r) if r.i64("state") == ATTACHMENT_UPLOADED => Err(conflict("attachment already uploaded")),
                _ => Err(gone("this upload has ended")),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// Counts the stored piece as received; false when the upload is no longer at `offset`.
async fn confirm_piece(st: &AppState, id: &str, piece: &str, offset: i64, end: i64) -> Result<bool, sqlx::Error> {
    let mut tx = st.db.begin().await?;
    let moved = sqlx::query("UPDATE attachments SET received = ? WHERE id = ? AND state = ? AND received = ? AND size >= ?")
        .bind(end)
        .bind(id)
        .bind(ATTACHMENT_CREATED)
        .bind(offset)
        .bind(end)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if moved != 1 {
        return Ok(false);
    }
    sqlx::query("UPDATE attachment_pieces SET confirmed = 1 WHERE id = ?").bind(piece).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(true)
}

/// Removes a piece: its object, then its row (kept when the object could not be removed, so that
/// jobs.rs tries again).
async fn drop_piece(st: &AppState, piece: &str) {
    if let Err(e) = st.store.delete(&piece_key(piece)).await {
        warn!(piece, error = %e, "delete piece of an attachment failed");
        return;
    }
    if let Err(e) = sqlx::query("DELETE FROM attachment_pieces WHERE id = ?").bind(piece).execute(&st.db).await {
        warn!(piece, error = %e, "delete piece row failed");
    }
}

async fn drop_pieces(st: &AppState, id: &str) {
    match sqlx::query("SELECT id FROM attachment_pieces WHERE attachment_id = ?").bind(id).fetch_all(&st.db).await {
        Ok(rows) => {
            for r in rows {
                drop_piece(st, &r.string("id")).await;
            }
        }
        Err(e) => warn!(attachment = %id, error = %e, "list pieces of an attachment failed"),
    }
}

#[derive(Deserialize)]
struct CompleteRequest {
    #[serde(default)]
    sha256: String,
}

/// The SHA-256 of the whole attachment, in hex.
fn parse_digest(s: &str) -> Result<Vec<u8>, ApiError> {
    hex::decode(s).ok().filter(|d| d.len() == 32).ok_or_else(|| bad_request("sha256 must be 64 hex characters"))
}

/// POST /v1/attachments/{id}/upload/complete: every byte is here. Repeating it is harmless.
pub async fn complete(State(st): State<AppState>, p: Principal, Path(id): Path<String>, body: Body) -> ApiResult {
    let id = path_attachment_id(&id)?;
    let req: CompleteRequest = parse_json(body, MAX_JSON_BODY).await?;
    let digest = parse_digest(&req.sha256)?;
    let Some(one) = st.assembling.start(&id) else {
        return Err(rate_limited(std::time::Duration::from_secs(2)));
    };
    let u = load(&st, &p, &id).await?;
    if u.state == ATTACHMENT_UPLOADED {
        return Ok(no_content());
    }
    if u.received != u.size {
        return Err(offset_mismatch(u.received));
    }
    let Some(slot) = st.uploads.acquire(&p.account, MAX_CONCURRENT_UPLOADS) else {
        return Err(rate_limited(std::time::Duration::from_secs(5)));
    };
    tokio::spawn(async move {
        let (_one, _slot) = (one, slot);
        assemble(&st, &id, u.size, &digest).await
    })
    .await
    .map_err(|e| internal_from("attachment assembly task failed", e))?
}

/// Whether the pieces, (start, size) in order, are exactly the bytes 0..size.
fn contiguous(pieces: &[(i64, i64)], size: i64) -> bool {
    let end = pieces.iter().try_fold(0, |at, (start, len)| (*start == at && *len > 0).then_some(at + len));
    end == Some(size)
}

async fn assemble(st: &AppState, id: &str, size: i64, digest: &[u8]) -> ApiResult {
    let pieces: Vec<(String, i64, i64)> = sqlx::query("SELECT id, start, size FROM attachment_pieces WHERE attachment_id = ? AND confirmed = 1 ORDER BY start")
        .bind(id)
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|r| (r.string("id"), r.i64("start"), r.i64("size")))
        .collect();
    let spans: Vec<(i64, i64)> = pieces.iter().map(|(_, start, len)| (*start, *len)).collect();
    if !contiguous(&spans, size) {
        return Err(internal_from("the pieces of an attachment do not add up", id));
    }
    // One piece after the other, hashed on the way: never the whole attachment in memory.
    let hash = Arc::new(Mutex::new(Sha256::new()));
    let (store, hashing) = (st.store.clone(), hash.clone());
    let bytes = futures_util::stream::iter(pieces)
        .map(move |(piece, _, len)| store.get_range(&piece_key(&piece), 0, len as u64))
        .flatten()
        .inspect_ok(move |b| hashing.lock().unwrap().update(b));
    let mut reader = StreamReader::new(bytes);
    let put = st.store.put(id, Box::pin(&mut reader), size as u64);
    match tokio::time::timeout(transfer_timeout(size), put).await {
        Ok(Ok(())) => {}
        // Here the bytes come from the store too: whatever failed, it was not the client.
        Ok(Err(e)) => {
            error!(attachment = %id, error = %e, "putting an attachment together failed");
            return Err(storage_unavailable(e));
        }
        Err(_) => return Err(storage_unavailable(StorageError::Backend("putting an attachment together took too long".into()))),
    }
    drop(reader);
    let got = std::mem::take(&mut *hash.lock().unwrap()).finalize();
    let good = got.as_slice() == digest;
    // Only from here on can it be downloaded.
    let (state, uploaded_at) = if good { (ATTACHMENT_UPLOADED, Some(crate::now_millis())) } else { (ATTACHMENT_GIVEN_UP, None) };
    let changed = sqlx::query("UPDATE attachments SET state = ?, uploaded_at = ? WHERE id = ? AND state = ?")
        .bind(state)
        .bind(uploaded_at)
        .bind(id)
        .bind(ATTACHMENT_CREATED)
        .execute(&st.db)
        .await?
        .rows_affected();
    if changed == 1 && good {
        drop_pieces(st, id).await;
        crate::metrics::bump(crate::metrics::ATTACHMENTS_UPLOADED, 1);
        crate::metrics::bump(crate::metrics::ATTACHMENT_BYTES, size);
        return Ok(no_content());
    }
    // Not the bytes the client meant, or given up, expired or deleted with its account meanwhile.
    if let Err(e) = st.store.delete(id).await {
        warn!(attachment = %id, error = %e, "delete refused attachment failed");
    }
    drop_pieces(st, id).await;
    if good {
        return Err(gone("this upload has ended"));
    }
    Err(ApiError::new(StatusCode::BAD_REQUEST, "digest_mismatch", "the attachment does not have the digest given; upload it again"))
}

/// DELETE /v1/attachments/{id}/upload: gives the upload up. The pieces go at once; the row stays
/// until it would have expired, so that giving up does not give the daily quota back.
pub async fn cancel(State(st): State<AppState>, p: Principal, Path(id): Path<String>) -> ApiResult {
    let id = path_attachment_id(&id)?;
    let u = load(&st, &p, &id).await?;
    let changed = sqlx::query("UPDATE attachments SET state = ? WHERE id = ? AND state = ?")
        .bind(ATTACHMENT_GIVEN_UP)
        .bind(&id)
        .bind(ATTACHMENT_CREATED)
        .execute(&st.db)
        .await?
        .rows_affected();
    if u.state == ATTACHMENT_UPLOADED || changed == 0 {
        return Err(conflict("attachment already uploaded"));
    }
    drop_pieces(&st, &id).await;
    Ok(no_content())
}

/// Removes the pieces no upload needs any more (jobs.rs): of attachments that are complete, given
/// up or gone (expired, or deleted with their account), and those never confirmed.
pub async fn sweep_pieces(st: &AppState, now: i64, limit: i64) -> Result<usize, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT p.id FROM attachment_pieces p LEFT JOIN attachments a ON a.id = p.attachment_id
         WHERE a.id IS NULL OR a.state IN (?, ?) OR (p.confirmed = 0 AND p.created_at < ?) LIMIT ?",
    )
    .bind(ATTACHMENT_UPLOADED)
    .bind(ATTACHMENT_GIVEN_UP)
    .bind(now - UNCONFIRMED_PIECE_MS)
    .bind(limit)
    .fetch_all(&st.db)
    .await?;
    for r in &rows {
        drop_piece(st, &r.string("id")).await;
    }
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: i64 = 1 << 20;

    fn code(r: Result<(), ApiError>) -> (u16, &'static str) {
        r.map_or_else(|e| (e.status.as_u16(), e.code), |()| (200, ""))
    }

    #[test]
    fn a_piece_goes_right_after_the_bytes_held() {
        let size = 10 * MB;
        assert_eq!(code(check_piece(size, 0, 0, MB)), (200, ""));
        assert_eq!(code(check_piece(size, MB, MB, PIECE_MAX)), (200, ""));
        // A gap, an overlap, and the same piece again: told where the upload is.
        for offset in [0, MB - 1, MB + 1, size] {
            let e = check_piece(size, MB, offset, MB).unwrap_err();
            assert_eq!((e.status, e.code, &e.extra["received"]), (StatusCode::CONFLICT, "offset_mismatch", &json!(MB)), "{offset}");
        }
        // Never past the declared size, nor when nothing is missing.
        assert_eq!(code(check_piece(size, 9 * MB, 9 * MB, MB)), (200, ""));
        assert_eq!(code(check_piece(size, 9 * MB, 9 * MB, MB + 1)), (413, "payload_too_large"));
        assert_eq!(code(check_piece(size, size, size, 1)), (413, "payload_too_large"));
        assert_eq!(code(check_piece(i64::MAX, 0, 0, i64::MAX)), (413, "payload_too_large"));
        // Sizes: one byte is a piece only at the end.
        assert_eq!(code(check_piece(size, 0, 0, PIECE_MAX + 1)), (413, "payload_too_large"));
        assert_eq!(code(check_piece(size, 0, 0, 0)), (400, "bad_request"));
        assert_eq!(code(check_piece(size, 0, 0, PIECE_MIN - 1)), (400, "bad_request"));
        assert_eq!(code(check_piece(size + 1, size, size, 1)), (200, ""));
    }

    #[test]
    fn only_the_device_that_opened_it_until_it_ends() {
        let p = Principal { account: "a".into(), device: 2, token_hash: vec![] };
        let now = 10 * UPLOAD_KEEP_MS;
        let check = |owner: &str, device, state, age| code(check_owner(&p, owner, device, state, now - age, now));
        assert_eq!(check("a", Some(2), ATTACHMENT_CREATED, 0), (200, ""));
        assert_eq!(check("a", Some(2), ATTACHMENT_CREATED, UPLOAD_KEEP_MS - 1), (200, ""));
        assert_eq!(check("b", Some(2), ATTACHMENT_CREATED, 0), (403, "forbidden"));
        assert_eq!(check("a", Some(1), ATTACHMENT_CREATED, 0), (403, "forbidden"));
        assert_eq!(check("b", None, ATTACHMENT_CREATED, 0), (403, "forbidden"));
        assert_eq!(check("a", None, ATTACHMENT_CREATED, 0), (409, "conflict"));
        assert_eq!(check("a", Some(2), ATTACHMENT_CREATED, UPLOAD_KEEP_MS), (410, "gone"));
        assert_eq!(check("a", Some(2), ATTACHMENT_GIVEN_UP, 0), (410, "gone"));
        // A client that lost the answer to `complete` can still ask.
        assert_eq!(check("a", Some(2), ATTACHMENT_UPLOADED, 2 * UPLOAD_KEEP_MS), (200, ""));
    }

    #[test]
    fn pieces_add_up() {
        assert!(contiguous(&[(0, 5), (5, 5), (10, 1)], 11));
        for (bad, size) in [
            (&[(0, 5), (6, 5)][..], 11),
            (&[(0, 5), (4, 6)], 10),
            (&[(0, 5)], 6),
            (&[(0, 5), (5, 5)], 9),
            (&[(1, 5)], 5),
            (&[(0, 5), (5, 0)], 5),
            (&[], 1),
        ] {
            assert!(!contiguous(bad, size), "{bad:?}");
        }
    }

    #[test]
    fn parameters() {
        assert_eq!(offset_param(Some("offset=12")).unwrap(), 12);
        for bad in [None, Some(""), Some("offset="), Some("offset=-1"), Some("offset=1.5"), Some("offset=99999999999999999999")] {
            assert_eq!(offset_param(bad).unwrap_err().status, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        assert_eq!(parse_digest(&"ab".repeat(32)).unwrap(), vec![0xab; 32]);
        for bad in ["", "ab", &"ab".repeat(33), &"zz".repeat(32)] {
            assert!(parse_digest(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn one_assembly_at_a_time() {
        let a = Assembling::default();
        let one = a.start("x").unwrap();
        assert!(a.start("x").is_none() && a.start("y").is_some());
        drop(one);
        assert!(a.start("x").is_some());
    }
}
