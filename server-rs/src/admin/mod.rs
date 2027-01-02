//! Admin API under /v1/admin (docs/ADMIN-API.md). Enabled only when CHATAPP_ADMIN_PUBLIC_KEYS
//! lists at least one Ed25519 public key; every request must be signed (auth.rs).
//!
//! It exposes operational and moderation data only: never message content (the server has
//! none, except the messages a user chose to send with an abuse report), never who talks to
//! whom, never IP addresses.

pub mod actions;
pub mod attachments;
pub mod auth;
pub mod bots;
pub mod call_reports;
pub mod deletion_reasons;
pub mod groups;
pub mod logbuf;
pub mod moderation;
pub mod operator;
pub mod push;
pub mod stories;
pub mod usernames;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, RawQuery, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::mysql::MySqlRow;
use sqlx::MySqlPool;
use tracing::{debug, info};

use crate::api::{no_content, reply};
use crate::db::RowExt;
use crate::error::{bad_request, not_found, rate_limited, unauthorized, ApiError, ApiResult};
use crate::metrics;
use crate::ratelimit::{Limiter, Rule};
use crate::state::AppState;

/// Largest admin request body.
const MAX_ADMIN_BODY: usize = 64 << 10;
/// Failed signature checks allowed (all keys and clients together) before 429.
const FAILED_AUTH_RULE: Rule = Rule::new(20, Duration::from_secs(60));
/// Failed signature checks from one address before its requests are refused unread. The admin keys
/// are public (`/v1/info`), so anybody can have a body read and a signature verified; far above
/// what a wrong clock or key makes an admin app send, whose address this may be too.
const FAILED_AUTH_IP_RULE: Rule = Rule::new(60, Duration::from_secs(60));
const DAY_MS: i64 = 86_400_000;

/// Admin state kept in `Inner::admin` (None: the admin API is disabled).
pub struct Admin {
    pub verifier: auth::Verifier,
    failures: Limiter,
}

impl Admin {
    pub fn new(cfg: &crate::config::Config) -> Option<Admin> {
        let keys = &cfg.admin_public_keys;
        (!keys.is_empty()).then(|| Admin {
            verifier: auth::Verifier::with_origins(keys, &cfg.public_origins, cfg.admin_require_origin),
            failures: Limiter::new(),
        })
    }

    /// Periodic cleanup of expired nonces and limiter buckets.
    pub fn cleanup(&self) {
        self.verifier.prune(crate::now_millis());
        self.failures.cleanup();
    }
}

/// The /v1/admin routes (empty when the admin API is disabled, so they answer 404 like any
/// unknown path).
pub fn routes(st: &AppState) -> Router<AppState> {
    if st.admin.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/v1/admin/overview", get(overview))
        .route("/v1/admin/stats", get(stats))
        .route("/v1/admin/deletion-reasons", get(deletion_reasons::get))
        .route("/v1/admin/countries", get(countries))
        .route("/v1/admin/platforms", get(platforms))
        .route("/v1/admin/groups", get(groups))
        .route("/v1/admin/groups/list", get(groups::list))
        .route("/v1/admin/groups/{id}", get(groups::detail))
        .route("/v1/admin/attachments", get(attachments::list))
        .route("/v1/admin/attachments/summary", get(attachments::summary))
        .route("/v1/admin/attachments/accounts", get(attachments::accounts))
        .route("/v1/admin/reports", get(list_reports))
        .route("/v1/admin/reports/{id}", get(get_report))
        .route("/v1/admin/reports/{id}/resolve", post(resolve_report))
        .route("/v1/admin/accounts", get(search_accounts))
        .route("/v1/admin/accounts/{id}", get(get_account))
        .route("/v1/admin/accounts/{id}/ban", post(ban))
        .route("/v1/admin/accounts/{id}/unban", post(unban))
        .route("/v1/admin/accounts/{id}/logout", post(logout))
        .route("/v1/admin/accounts/{id}/delete", post(delete_account))
        .route("/v1/admin/accounts/{id}/username/remove", post(usernames::remove))
        .route("/v1/admin/accounts/{id}/badge", post(operator::set_badge))
        .route("/v1/admin/accounts/{id}/unbadge", post(operator::remove_badge))
        .route("/v1/admin/accounts/{id}/public-stories/allow", post(stories::allow))
        .route("/v1/admin/accounts/{id}/public-stories/disallow", post(stories::disallow))
        .route("/v1/admin/stories", get(stories::stats))
        .route("/v1/admin/stories/authors", get(stories::authors))
        .route("/v1/admin/stories/public", get(stories::public))
        .route("/v1/admin/stories/{id}/delete", post(stories::delete))
        .route("/v1/admin/badges", get(operator::list_badges))
        .route("/v1/admin/notices", get(operator::list_notices).post(operator::publish_notice))
        .route("/v1/admin/notices/{id}/delete", post(operator::delete_notice))
        .route("/v1/admin/notices/media/{sha256}", put(operator::upload_media))
        .route("/v1/admin/usernames", get(usernames::list))
        .route("/v1/admin/usernames/matches", get(usernames::matches))
        .route("/v1/admin/usernames/block", post(usernames::block))
        .route("/v1/admin/usernames/unblock", post(usernames::unblock))
        .route("/v1/admin/bots", get(bots::list))
        .route("/v1/admin/bots/{id}/disable", post(bots::disable))
        .route("/v1/admin/bots/{id}/enable", post(bots::enable))
        .route("/v1/admin/bots/{id}/delete", post(bots::delete))
        .route("/v1/admin/settings", get(get_settings).put(put_settings))
        .route("/v1/admin/queue/purge", post(purge_queue))
        .route("/v1/admin/security", get(security))
        .route("/v1/admin/logs", get(logs))
        .route("/v1/admin/calls", get(calls))
        .route("/v1/admin/calls/feedback", get(call_feedback))
        .route("/v1/admin/calls/reports", get(call_reports::list))
        .route("/v1/admin/transfers", get(transfers))
        .route("/v1/admin/retention", get(retention))
        .route("/v1/admin/actions", get(actions::list))
        .route("/v1/admin/push", get(push::get).put(push::register))
        .route("/v1/admin/push/kinds", put(push::set_kinds))
        .route("/v1/admin/push/unregister", post(push::unregister))
        .route_layer(from_fn_with_state(st.clone(), require_signature))
}

/// The fingerprint of the key that signed a request, for the handlers that need to know whose it is.
#[derive(Clone)]
pub struct AdminKey(pub String);

/// What every request with a good signature goes through before its handler.
fn accepted(st: &AppState, fingerprint: &str, parts: &mut axum::http::request::Parts) {
    // Never the query string or the body (they may hold account numbers or reasons).
    info!(method = %parts.method, path = %parts.uri.path(), key = %fingerprint, "admin request");
    parts.extensions.insert(AdminKey(fingerprint.to_string()));
    st.admin_push.seen(fingerprint, push::device_of(&parts.headers));
}

pub fn is_admin_path(path: &str) -> bool {
    path == "/v1/admin" || path.starts_with("/v1/admin/")
}

/// Verifies the request signature (body included) before the handler runs.
async fn require_signature(State(st): State<AppState>, req: axum::extract::Request, next: Next) -> Response {
    let Some(admin) = st.admin.as_ref() else {
        return not_found("no such endpoint").into_response();
    };
    let (mut parts, body) = req.into_parts();
    let path_q = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or_else(|| parts.uri.path());
    let hdr = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let signed = auth::SignedHeaders {
        key: hdr(auth::HEADER_KEY),
        timestamp: hdr(auth::HEADER_TIMESTAMP),
        nonce: hdr(auth::HEADER_NONCE),
        signature: hdr(auth::HEADER_SIGNATURE),
        version: hdr(auth::HEADER_VERSION),
    };
    // In memory, for the limit only.
    let ip = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| st.client_ip(&parts.headers, c.0))
        .unwrap_or_default();
    let ip_key = format!("admin-ip:{ip}");
    if let Some(wait) = admin.failures.exhausted(&ip_key, FAILED_AUTH_IP_RULE) {
        metrics::rate_limited("admin_auth");
        return rate_limited(wait).into_response();
    }
    let now = crate::now_millis();
    // The file of a notice is far larger than any other body. Its path names its hash, which is
    // what the signature covers, so the signature is verified before any of it is read.
    if let Some(hash) = parts.uri.path().strip_prefix(operator::MEDIA_PATH) {
        return match admin.verifier.verify_hash(parts.method.as_str(), path_q, &signed, hash, now) {
            Ok(fingerprint) => {
                accepted(&st, &fingerprint, &mut parts);
                actions::recorded(&st, &fingerprint, axum::http::Request::from_parts(parts, body), next).await
            }
            Err(reason) => rejected(admin, reason, parts.uri.path(), &ip_key),
        };
    }
    // Headers first: a request without a configured key or with a stale timestamp is refused
    // before its body is read or any signature is verified.
    let checked = match admin.verifier.precheck(&signed, now) {
        Ok(()) => match crate::validate::read_body(body, MAX_ADMIN_BODY).await {
            Ok(bytes) => admin.verifier.verify(parts.method.as_str(), path_q, &signed, &bytes, now).map(|f| (f, bytes)),
            Err(e) => return e.into_response(),
        },
        Err(reason) => Err(reason),
    };
    match checked {
        Ok((fingerprint, bytes)) => {
            accepted(&st, &fingerprint, &mut parts);
            actions::recorded(&st, &fingerprint, axum::http::Request::from_parts(parts, Body::from(bytes)), next).await
        }
        Err(reason) => rejected(admin, reason, parts.uri.path(), &ip_key),
    }
}

/// The answer to a request that is not properly signed: always the same, whatever the reason.
fn rejected(admin: &Admin, reason: auth::Reject, path: &str, ip_key: &str) -> Response {
    metrics::inc(&metrics::FAILED_ADMIN_AUTH);
    debug!(?reason, path = %path, "admin request rejected");
    let _ = admin.failures.allow(ip_key, FAILED_AUTH_IP_RULE);
    if let Err(wait) = admin.failures.allow("admin-auth", FAILED_AUTH_RULE) {
        metrics::rate_limited("admin_auth");
        return rate_limited(wait).into_response();
    }
    unauthorized("unauthorized").into_response()
}

/// CORS for the admin API, so a desktop app's webview may call it directly: any origin may
/// send signed requests (no cookies or ambient credentials exist; the signature is the
/// only authorization). Only active while the admin API is enabled.
pub async fn cors(State(st): State<AppState>, req: axum::extract::Request, next: Next) -> Response {
    if st.admin.is_none() || !is_admin_path(req.uri().path()) {
        return next.run(req).await;
    }
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT"));
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, x-admin-key, x-admin-timestamp, x-admin-nonce, x-admin-signature, x-admin-signature-version, x-admin-device"),
        );
        h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        return resp;
    }
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp
}

// --- helpers -------------------------------------------------------------------------------------

fn params(q: &Option<String>) -> HashMap<String, String> {
    q.as_deref()
        .map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect())
        .unwrap_or_default()
}

fn int_param(p: &HashMap<String, String>, name: &str, def: i64, min: i64, max: i64) -> Result<i64, ApiError> {
    match p.get(name).map(String::as_str) {
        None | Some("") => Ok(def),
        Some(v) => v
            .parse::<i64>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| bad_request(format!("{name} must be an integer in {min}..{max}"))),
    }
}

async fn json_body<T: DeserializeOwned>(body: Body) -> Result<T, ApiError> {
    let bytes = crate::validate::read_body(body, MAX_ADMIN_BODY).await?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return serde_json::from_str("{}").map_err(|e| bad_request(format!("invalid JSON body: {e}")));
    }
    serde_json::from_slice(&bytes).map_err(|e| bad_request(format!("invalid JSON body: {e}")))
}

fn account_id(id: &str) -> Result<String, ApiError> {
    crate::ids::normalize_uuid(id).ok_or_else(|| bad_request("account id must be a UUID"))
}

async fn scalar(db: &MySqlPool, sql: &str, binds: &[i64]) -> Result<Option<i64>, sqlx::Error> {
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    Ok(q.fetch_one(db).await?.opt_i64("v"))
}

/// Trims an optional free-text field and bounds its length.
fn note(v: Option<String>, name: &str) -> Result<Option<String>, ApiError> {
    let v = v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if v.as_ref().is_some_and(|s| s.chars().count() > 500) {
        return Err(bad_request(format!("{name} must be at most 500 characters")));
    }
    Ok(v)
}

// --- GET /overview ---------------------------------------------------------------------------

/// Database aggregates are cached briefly: the dashboard polls, and some are table scans.
static OVERVIEW_CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);
const OVERVIEW_CACHE_TTL: Duration = Duration::from_secs(10);

/// The size of the queue is a scan of every queued message's content: seconds on a large queue.
/// No request waits for it once a size is known: the overview answers with the last one, and
/// one older than `QUEUED_BYTES_TTL` starts a single scan in the background for the answers
/// after it. Only the first request after a start or after the queue was emptied from the
/// admin (`purge_queue`) waits, and requests arriving meanwhile wait for that same scan.
static QUEUED_BYTES_CACHE: Mutex<Option<(Instant, i64)>> = Mutex::new(None);
const QUEUED_BYTES_TTL: Duration = Duration::from_secs(300);
/// Held by the one scan that runs.
static QUEUED_BYTES_SCAN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Raised when the queue is emptied: a scan started before that does not write its size.
static QUEUED_BYTES_EPOCH: AtomicU64 = AtomicU64::new(0);

async fn scan_queued_bytes(db: &MySqlPool) -> Result<i64, sqlx::Error> {
    let epoch = QUEUED_BYTES_EPOCH.load(Ordering::SeqCst);
    let v = scalar(db, "SELECT CAST(COALESCE(SUM(LENGTH(content)), 0) AS SIGNED) AS v FROM envelopes", &[])
        .await?
        .unwrap_or(0);
    if QUEUED_BYTES_EPOCH.load(Ordering::SeqCst) == epoch {
        *QUEUED_BYTES_CACHE.lock().unwrap() = Some((Instant::now(), v));
    }
    Ok(v)
}

fn forget_queued_bytes() {
    QUEUED_BYTES_EPOCH.fetch_add(1, Ordering::SeqCst);
    *QUEUED_BYTES_CACHE.lock().unwrap() = None;
}

async fn queued_bytes(db: &MySqlPool) -> Result<i64, sqlx::Error> {
    let known = *QUEUED_BYTES_CACHE.lock().unwrap();
    if let Some((at, v)) = known {
        if at.elapsed() >= QUEUED_BYTES_TTL {
            // Not started when a scan already runs.
            if let Ok(scan) = QUEUED_BYTES_SCAN.try_lock() {
                let db = db.clone();
                tokio::spawn(async move {
                    let _scan = scan;
                    if let Err(e) = scan_queued_bytes(&db).await {
                        debug!(error = %e, "queue size scan failed");
                    }
                });
            }
        }
        return Ok(v);
    }
    let _scan = QUEUED_BYTES_SCAN.lock().await;
    // The scan this one waited for may have left its size.
    let known = *QUEUED_BYTES_CACHE.lock().unwrap();
    match known {
        Some((_, v)) => Ok(v),
        None => scan_queued_bytes(db).await,
    }
}

async fn db_overview(db: &MySqlPool) -> Result<Value, sqlx::Error> {
    if let Some((at, v)) = OVERVIEW_CACHE.lock().unwrap().as_ref() {
        if at.elapsed() < OVERVIEW_CACHE_TTL {
            return Ok(v.clone());
        }
    }
    let now = crate::now_millis();
    let (d1, d7) = (now - DAY_MS, now - 7 * DAY_MS);
    let n = |v: Option<i64>| v.unwrap_or(0);
    let accounts_total = n(scalar(db, "SELECT COUNT(*) AS v FROM accounts", &[]).await?);
    let new_24h = n(scalar(db, "SELECT COUNT(*) AS v FROM accounts WHERE created_at >= ?", &[d1]).await?);
    let new_7d = n(scalar(db, "SELECT COUNT(*) AS v FROM accounts WHERE created_at >= ?", &[d7]).await?);
    let banned = n(scalar(db, "SELECT COUNT(*) AS v FROM accounts WHERE banned_at IS NOT NULL", &[]).await?);
    let devices_total = n(scalar(db, "SELECT COUNT(*) AS v FROM devices", &[]).await?);
    // "Active": the device reached the server (a request or its connection; a phone woken by a
    // push counts), noted at most once a minute (auth::LAST_SEEN_UPDATE_INTERVAL).
    let active_1h = n(scalar(db, "SELECT COUNT(*) AS v FROM devices WHERE last_seen_at >= ?", &[now - DAY_MS / 24]).await?);
    let active_24h = n(scalar(db, "SELECT COUNT(*) AS v FROM devices WHERE last_seen_at >= ?", &[d1]).await?);
    let active_7d = n(scalar(db, "SELECT COUNT(*) AS v FROM devices WHERE last_seen_at >= ?", &[d7]).await?);
    // Counting and the oldest row read only an index; the size reads every queued message, so
    // it is refreshed far less often (QUEUED_BYTES_TTL).
    let queued = n(scalar(db, "SELECT COUNT(*) AS v FROM envelopes", &[]).await?);
    let oldest_queued = scalar(db, "SELECT MIN(server_timestamp) AS v FROM envelopes", &[]).await?;
    let queued_bytes = if queued == 0 { 0 } else { queued_bytes(db).await? };
    let att = sqlx::query!(
        "SELECT COUNT(*) AS `n?: i64`, CAST(COALESCE(SUM(size), 0) AS SIGNED) AS `b?: i64` FROM attachments WHERE state = ?",
        crate::api::attachments::ATTACHMENT_UPLOADED
    )
    .fetch_one(db)
    .await?;
    let vault = n(scalar(db, "SELECT CAST(COALESCE(SUM(vault_bytes), 0) AS SIGNED) AS v FROM accounts", &[]).await?);
    let db_size = scalar(
        db,
        "SELECT CAST(COALESCE(SUM(data_length + index_length), 0) AS SIGNED) AS v
         FROM information_schema.tables WHERE table_schema = DATABASE()",
        &[],
    )
    .await?;
    let kt_size = n(scalar(db, "SELECT size AS v FROM kt_state WHERE id = 1", &[]).await.unwrap_or(None));
    let kt_last = if kt_size > 0 {
        scalar(db, "SELECT created_at AS v FROM kt_leaves WHERE idx = ?", &[kt_size - 1]).await.ok().flatten()
    } else {
        None
    };
    let open_reports = n(scalar(db, "SELECT COUNT(*) AS v FROM spam_reports WHERE resolved_at IS NULL", &[]).await?);
    let aliases = sqlx::query("SELECT COUNT(*) AS total, COUNT(DISTINCT account_id) AS accounts FROM username_aliases").fetch_one(db).await?;
    let phones = sqlx::query("SELECT COUNT(*) AS total, COUNT(CASE WHEN discoverable_by_phone THEN 1 END) AS findable FROM accounts WHERE phone IS NOT NULL")
        .fetch_one(db)
        .await?;
    let v = json!({
        "accounts": {
            "total": accounts_total, "new_24h": new_24h, "new_7d": new_7d, "banned": banned,
            // Aliases that exist, and the accounts that have at least one.
            "aliases": aliases.i64("total"), "with_aliases": aliases.i64("accounts"),
            // Accounts with a verified phone number, and those of them that can be found by it.
            "with_phone": phones.i64("total"), "with_phone_discoverable": phones.i64("findable"),
        },
        "devices": {"total": devices_total, "active_1h": active_1h, "active_24h": active_24h, "active_7d": active_7d},
        "messages": {
            "queued_envelopes": queued,
            "queued_bytes": queued_bytes,
            "oldest_queued_at": oldest_queued,
        },
        "storage": {
            "attachments_count": att.n.unwrap_or(0),
            "attachments_bytes": att.b.unwrap_or(0),
            "vault_bytes": vault,
        },
        "database": {"size_bytes": db_size},
        "key_transparency": {"log_size": kt_size, "last_sequenced_at": kt_last},
        "moderation": {"open_reports": open_reports, "banned_accounts": banned},
    });
    *OVERVIEW_CACHE.lock().unwrap() = Some((Instant::now(), v.clone()));
    Ok(v)
}

fn deployed_commit() -> Option<String> {
    let clean = |s: &str| {
        let s = s.trim();
        (!s.is_empty() && s.len() <= 128).then(|| s.to_string())
    };
    if let Some(c) = std::env::var("CHATAPP_COMMIT").ok().as_deref().and_then(clean) {
        return Some(c);
    }
    std::fs::read_to_string("/app/DEPLOYED_COMMIT").ok().as_deref().and_then(clean)
}

/// {"last_at": ms, "size_bytes": n} from CHATAPP_BACKUP_STATUS_FILE, or null.
fn backup_status(path: &str) -> Value {
    if path.is_empty() {
        return Value::Null;
    }
    let Ok(raw) = std::fs::read(path) else {
        return Value::Null;
    };
    if raw.len() > 64 << 10 {
        return Value::Null;
    }
    match serde_json::from_slice::<Value>(&raw) {
        Ok(v) if v.is_object() => json!({
            "last_at": v.get("last_at").and_then(Value::as_i64),
            "size_bytes": v.get("size_bytes").and_then(Value::as_i64),
        }),
        _ => Value::Null,
    }
}

#[cfg(target_os = "linux")]
fn system_info() -> Value {
    let load: Option<Vec<f64>> = std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| {
        let v: Vec<f64> = s.split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
        (v.len() == 3).then_some(v)
    });
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem = |key: &str| -> Option<u64> {
        meminfo
            .lines()
            .find(|l| l.starts_with(key) && l[key.len()..].starts_with(':'))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|kb| kb.parse::<u64>().ok())
            .map(|kb| kb * 1024)
    };
    let (disk_total, disk_avail) = disk_space().map_or((None, None), |(t, a)| (Some(t), Some(a)));
    json!({
        "load_avg": load,
        "mem_total_bytes": mem("MemTotal"),
        "mem_available_bytes": mem("MemAvailable"),
        "disk_total_bytes": disk_total,
        "disk_available_bytes": disk_avail,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).ok(),
        // Processor time in use over the last few seconds, of all cores together: by the
        // whole machine and by this process (metrics::run_cpu_sampler).
        "cpu_percent": metrics::cpu_percent(),
        "process_cpu_percent": metrics::process_cpu_percent(),
    })
}

/// Total and available bytes of the disk the server runs on.
#[cfg(target_os = "linux")]
fn disk_space() -> Option<(u64, u64)> {
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid NUL-terminated path and a properly sized out-parameter.
    let rc = unsafe { libc::statvfs(c"/".as_ptr(), &mut s) };
    if rc != 0 {
        return None;
    }
    let frsize = s.f_frsize as u64;
    Some((s.f_blocks as u64 * frsize, s.f_bavail as u64 * frsize))
}

#[cfg(not(target_os = "linux"))]
fn disk_space() -> Option<(u64, u64)> {
    None
}

#[cfg(not(target_os = "linux"))]
fn system_info() -> Value {
    json!({
        "load_avg": null,
        "mem_total_bytes": null,
        "mem_available_bytes": null,
        "disk_total_bytes": null,
        "disk_available_bytes": null,
        "cpus": std::thread::available_parallelism().map(|n| n.get()).ok(),
        // Never sampled where /proc is missing: both are null.
        "cpu_percent": metrics::cpu_percent(),
        "process_cpu_percent": metrics::process_cpu_percent(),
    })
}

async fn overview(State(st): State<AppState>) -> ApiResult {
    let mut v = db_overview(&st.db).await?;
    let s = st.settings.get();
    let now = crate::now_millis();
    let started = metrics::started_at();
    let o = v.as_object_mut().expect("object");
    o.insert(
        "server".into(),
        json!({
            "version": crate::api::VERSION,
            "commit": deployed_commit(),
            "started_at": started,
            "uptime_s": (now - started).max(0) / 1000,
            "name": st.cfg.server_name,
        }),
    );
    if let Some(d) = o.get_mut("devices").and_then(Value::as_object_mut) {
        d.insert("online_now".into(), st.hub.online_count().into());
    }
    o.insert("system".into(), system_info());
    o.insert(
        "features".into(),
        json!({
            "registration_enabled": s.registration_enabled,
            "pow_bits": crate::adaptive_pow::effective_bits(&st),
            "pow_adaptive": crate::adaptive_pow::status(&st),
            "push_enabled": st.push.enabled(),
            "voip_push_enabled": st.push.voip_enabled(),
            "turn_enabled": !st.cfg.turn_urls.is_empty(),
            // Large group calls: a media server is configured and the setting is on.
            "sfu_enabled": s.large_calls(&st.cfg),
            "groups_v2": crate::api::groups_v2::default_on(),
            "max_devices": s.max_devices,
        }),
    );
    o.insert("backup".into(), backup_status(&st.cfg.backup_status_file));
    Ok(reply(StatusCode::OK, v))
}

// --- GET /countries ------------------------------------------------------------------------

/// Accounts active and registered per country over the last `days` days: daily totals only
/// (metrics.rs), from the country of the address at connection time (geoip.rs).
async fn countries(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    metrics::flush(&st.db).await;
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let rows = sqlx::query(
        "SELECT day, metric, value FROM daily_stats WHERE day >= ? AND day <= ? AND (metric LIKE 'active:%' OR metric LIKE 'reg:%' OR metric LIKE 'sys:%')",
    )
    .bind(first)
    .bind(today)
    .fetch_all(&st.db)
    .await?;
    #[derive(Default)]
    struct Totals {
        active_today: i64,
        active_days: i64,
        registrations: i64,
        /// Active accounts per day summed over the period, by system.
        systems: std::collections::BTreeMap<String, i64>,
    }
    let mut by_country: std::collections::BTreeMap<String, Totals> = Default::default();
    for r in &rows {
        let (metric, day, value) = (r.string("metric"), r.i64("day"), r.i64("value"));
        let Some((kind, country)) = metric.split_once(':') else { continue };
        // `sys:<CC>:<system>`.
        let (country, system) = match country.split_once(':') {
            Some((country, system)) => (country, Some(system)),
            None => (country, None),
        };
        if (kind == "sys") != system.is_some() {
            continue;
        }
        let t = by_country.entry(country.to_string()).or_default();
        match kind {
            "active" => {
                t.active_days += value;
                if day == today {
                    t.active_today += value;
                }
            }
            "reg" => t.registrations += value,
            "sys" => *t.systems.entry(system.unwrap_or_default().to_string()).or_default() += value,
            _ => {}
        }
    }
    let mut items: Vec<(String, Totals)> = by_country.into_iter().collect();
    items.sort_by(|a, b| b.1.active_days.cmp(&a.1.active_days).then(b.1.registrations.cmp(&a.1.registrations)).then(a.0.cmp(&b.0)));
    let items: Vec<Value> = items
        .into_iter()
        .map(|(country, t)| {
            // Every system, in the order of `GET /platforms`; zeros where none connected.
            let systems: serde_json::Map<String, Value> =
                metrics::SYSTEMS.iter().map(|s| (s.to_string(), t.systems.get(*s).copied().unwrap_or(0).into())).collect();
            json!({"country": country, "active_today": t.active_today, "active_days": t.active_days, "registrations": t.registrations, "systems": systems})
        })
        .collect();
    Ok(reply(
        StatusCode::OK,
        json!({"enabled": st.geoip.enabled(), "days": days, "items": items, "attribution": "IP Geolocation by DB-IP (https://db-ip.com)"}),
    ))
}

// --- GET /platforms ------------------------------------------------------------------------

/// The groups of `GET /platforms`, in the order they are returned. `desktop`: a desktop app
/// that has not said its system yet (older than the `os` parameter); `other`: web and cli.
const PLATFORM_GROUPS: [&str; 7] = ["android", "ios", "windows", "macos", "linux", "desktop", "other"];

/// SQL for the group of a row of `devices` (one of PLATFORM_GROUPS), shared by `/platforms`
/// and the account list.
macro_rules! platform_group_sql {
    () => {
        "CASE WHEN platform = 'android' THEN 'android'
              WHEN platform = 'ios' THEN 'ios'
              WHEN platform = 'desktop' AND os IN ('windows', 'macos', 'linux') THEN os
              WHEN platform = 'desktop' THEN 'desktop'
              ELSE 'other' END"
    };
}

/// The groups in a comma-separated list (as GROUP_CONCAT gives it), in the order of
/// PLATFORM_GROUPS, each once; anything else is dropped.
fn platform_list(joined: Option<&str>) -> Vec<&'static str> {
    let have: Vec<&str> = joined.unwrap_or("").split(',').collect();
    PLATFORM_GROUPS.iter().copied().filter(|g| have.contains(g)).collect()
}

#[derive(Default, Clone, Copy, PartialEq, Debug)]
struct PlatformTotals {
    devices: i64,
    new_devices: i64,
    active_devices: i64,
    active_accounts: i64,
}

/// One entry per group, zeros for those without devices; rows of an unknown group are dropped.
fn platform_items(rows: &[(String, PlatformTotals)]) -> Vec<Value> {
    PLATFORM_GROUPS
        .iter()
        .map(|group| {
            let t = rows.iter().find(|(g, _)| g == group).map(|(_, t)| *t).unwrap_or_default();
            json!({
                "platform": group,
                "devices": t.devices,
                "new_devices": t.new_devices,
                "active_devices": t.active_devices,
                "active_accounts": t.active_accounts,
            })
        })
        .collect()
}

/// Devices and accounts per platform: the linked devices as they are now, those linked in the
/// last `days` days and the accounts seen in that time, from `devices` (platform, os,
/// created_at, last_seen_at). An account active on two platforms counts for both.
async fn platforms(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    // The same days as /stats: from the start of the UTC day `days - 1` days ago.
    let since = (metrics::day_of(crate::now_millis()) - days + 1) * 86_400_000;
    let rows = sqlx::query(concat!(
        "SELECT g, COUNT(*) AS devices, CAST(COALESCE(SUM(is_new), 0) AS SIGNED) AS new_devices,
                CAST(COALESCE(SUM(is_active), 0) AS SIGNED) AS active_devices,
                COUNT(DISTINCT CASE WHEN is_active = 1 THEN account_id END) AS active_accounts
         FROM (SELECT account_id, ",
        platform_group_sql!(),
        " AS g, created_at >= ? AS is_new, last_seen_at >= ? AS is_active
               FROM devices) d
         GROUP BY g",
    ))
    .bind(since)
    .bind(since)
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<(String, PlatformTotals)> = rows
        .iter()
        .map(|r| {
            (
                r.string("g"),
                PlatformTotals {
                    devices: r.i64("devices"),
                    new_devices: r.i64("new_devices"),
                    active_devices: r.i64("active_devices"),
                    active_accounts: r.i64("active_accounts"),
                },
            )
        })
        .collect();
    let total = sqlx::query("SELECT COUNT(DISTINCT account_id) AS n FROM devices WHERE last_seen_at >= ?")
        .bind(since)
        .fetch_one(&st.db)
        .await?
        .i64("n");
    Ok(reply(StatusCode::OK, json!({"days": days, "active_accounts": total, "items": platform_items(&rows)})))
}

// --- GET /groups ---------------------------------------------------------------------------

/// The sizes groups are counted by: (fewest members, most members; None = no upper bound).
const GROUP_SIZES: [(i64, Option<i64>); 6] = [(0, Some(1)), (2, Some(2)), (3, Some(5)), (6, Some(10)), (11, Some(50)), (51, None)];

/// Groups per size from (members, groups) pairs: one entry per GROUP_SIZES, zeros included.
fn group_sizes(counts: &[(i64, i64)]) -> Vec<Value> {
    GROUP_SIZES
        .iter()
        .map(|&(min, max)| {
            let groups: i64 = counts.iter().filter(|(members, _)| *members >= min && max.is_none_or(|m| *members <= m)).map(|(_, n)| n).sum();
            json!({"min": min, "max": max, "groups": groups})
        })
        .collect()
}

/// The two kinds of group: (name, table, members table). `v1`: the member list is on the
/// server; `v2`: private groups (zkgroup), whose members the server holds only as ciphertexts.
const GROUP_KINDS: [(&str, &str, &str); 2] = [("v1", "chat_groups", "group_members"), ("v2", "groups_v2", "group_members_v2")];

/// How many groups exist, how many of them were created lately and how large they are: counts
/// only, from the creation time and the member rows the server already holds. No group id,
/// name, member or creator is read. A group deleted since (its last member left) is not
/// counted: there is no history of groups.
async fn groups(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    // The same UTC days as /stats.
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let since = |n: i64| (today - n + 1) * DAY_MS;
    let mut kinds: Vec<Value> = Vec::new();
    let mut per_day: HashMap<(i64, &str), i64> = HashMap::new();
    let mut sum = [0i64; 4];
    for (kind, table, members) in GROUP_KINDS {
        // nosemgrep: dialog-sql-built-with-format -- only table names from the GROUP_KINDS constant is joined in
        let r = sqlx::query(&format!(
            "SELECT COUNT(*) AS total, CAST(COALESCE(SUM(created_at >= ?), 0) AS SIGNED) AS d1,
                    CAST(COALESCE(SUM(created_at >= ?), 0) AS SIGNED) AS d7,
                    CAST(COALESCE(SUM(created_at >= ?), 0) AS SIGNED) AS d30
             FROM {table}"
        ))
        .bind(since(1))
        .bind(since(7))
        .bind(since(30))
        .fetch_one(&st.db)
        .await?;
        let totals = [r.i64("total"), r.i64("d1"), r.i64("d7"), r.i64("d30")];
        for (a, b) in sum.iter_mut().zip(totals) {
            *a += b;
        }
        // nosemgrep: dialog-sql-built-with-format -- only table names from the GROUP_KINDS constant is joined in
        let sizes: Vec<(i64, i64)> = sqlx::query(&format!(
            "SELECT members, COUNT(*) AS n
             FROM (SELECT COUNT(m.group_id) AS members FROM {table} g LEFT JOIN {members} m ON m.group_id = g.id GROUP BY g.id) t
             GROUP BY members"
        ))
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|r| (r.i64("members"), r.i64("n")))
        .collect();
        // nosemgrep: dialog-sql-built-with-format -- only table names from the GROUP_KINDS constant is joined in
        for r in sqlx::query(&format!("SELECT FLOOR(created_at / {DAY_MS}) AS day, COUNT(*) AS n FROM {table} WHERE created_at >= ? GROUP BY day"))
            .bind(first * DAY_MS)
            .fetch_all(&st.db)
            .await?
        {
            per_day.insert((r.i64("day"), kind), r.i64("n"));
        }
        kinds.push(json!({
            "kind": kind, "total": totals[0], "new_today": totals[1], "new_7d": totals[2], "new_30d": totals[3],
            "sizes": group_sizes(&sizes),
        }));
    }
    let series: Vec<Value> = (first..=today)
        .map(|d| {
            let n = |kind| per_day.get(&(d, kind)).copied().unwrap_or(0);
            json!({"date": metrics::date_string(d), "v1": n("v1"), "v2": n("v2")})
        })
        .collect();
    Ok(reply(
        StatusCode::OK,
        json!({"days": days, "total": sum[0], "new_today": sum[1], "new_7d": sum[2], "new_30d": sum[3], "kinds": kinds, "series": series}),
    ))
}

// --- GET /stats ----------------------------------------------------------------------------

async fn stats(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    metrics::flush(&st.db).await;
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let rows = sqlx::query!(
        "SELECT day AS `day: i64`, metric AS `metric: String`, value FROM daily_stats WHERE day >= ? AND day <= ?",
        first,
        today
    )
    .fetch_all(&st.db)
    .await?;
    let mut by_day: HashMap<(i64, String), i64> = HashMap::new();
    for r in rows {
        by_day.insert((r.day, r.metric), r.value);
    }
    // Accounts deleted per day, from the numbers they leave behind (account_numbers keeps the
    // number of a deleted account and when it went): by its owner, by the operator, or for
    // inactivity; those are the ones whose recovery key is kept, so they can come back. An
    // account restored since is not counted.
    let gone = sqlx::query(
        "SELECT deleted_at DIV 86400000 AS day, COUNT(*) AS n, COALESCE(SUM(recovery_public_key IS NOT NULL), 0) AS inactive
         FROM account_numbers WHERE deleted_at >= ? GROUP BY deleted_at DIV 86400000",
    )
    .bind(first * metrics::DAY_MS)
    .fetch_all(&st.db)
    .await?;
    let gone: HashMap<i64, (i64, i64)> = gone.iter().map(|r| (r.i64("day"), (r.i64("n"), r.i64("inactive")))).collect();
    let out: Vec<Value> = (first..=today)
        .map(|d| {
            let mut m = serde_json::Map::new();
            m.insert("date".into(), metrics::date_string(d).into());
            for metric in metrics::DAILY_METRICS {
                m.insert(metric.into(), by_day.get(&(d, metric.to_string())).copied().unwrap_or(0).into());
            }
            let (deleted, inactive) = gone.get(&d).copied().unwrap_or_default();
            m.insert("accounts_deleted".into(), deleted.into());
            m.insert("accounts_deleted_inactive".into(), inactive.into());
            Value::Object(m)
        })
        .collect();
    Ok(reply(StatusCode::OK, json!({"days": out})))
}

// --- reports ----------------------------------------------------------------------------------

async fn list_reports(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let filter = match p.get("status").map(String::as_str).unwrap_or("open") {
        "open" | "" => "WHERE r.resolved_at IS NULL",
        "resolved" => "WHERE r.resolved_at IS NOT NULL",
        "all" => "",
        _ => return Err(bad_request("status must be open, resolved or all")),
    };
    let limit = int_param(&p, "limit", 50, 1, 500)?;
    let offset = int_param(&p, "offset", 0, 0, 1_000_000)?;
    let total = scalar(&st.db, &format!("SELECT COUNT(*) AS v FROM spam_reports r {filter}"), &[]).await?.unwrap_or(0);
    // nosemgrep: dialog-sql-built-with-format -- only one of the fixed WHERE clauses chosen just above is joined in
    let rows = sqlx::query(&format!(
        "SELECT r.id, r.created_at, r.updated_at, r.reporter_id, r.reported_id, a.number, r.reason,
                r.envelope_ids, r.report_count, r.resolved_at, r.resolution, r.resolution_note,
                r.comment, JSON_LENGTH(r.messages) AS message_count
         FROM spam_reports r LEFT JOIN accounts a ON a.id = r.reported_id
         {filter} ORDER BY r.updated_at DESC, r.id DESC LIMIT ? OFFSET ?"
    ))
    .bind(limit)
    .bind(offset)
    .fetch_all(&st.db)
    .await?;
    let items: Vec<Value> = rows.iter().map(report_item).collect();
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items})))
}

/// A report as the list shows it.
fn report_item(r: &MySqlRow) -> Value {
    let resolved_at = r.opt_i64("resolved_at");
    json!({
        "id": r.i64("id"),
        "created_at": r.i64("created_at"),
        "updated_at": r.i64("updated_at"),
        "reporter_account_id": r.string("reporter_id"),
        "reported_account_id": r.string("reported_id"),
        "reported_number": r.opt_string("number"),
        "reason": r.opt_string("reason"),
        "comment": r.opt_string("comment"),
        "message_count": r.opt_i64("message_count").unwrap_or(0),
        "envelope_count": r
            .opt_string("envelope_ids")
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .map_or(0, |v| v.len()),
        "report_count": r.i64("report_count"),
        "status": if resolved_at.is_some() { "resolved" } else { "open" },
        "resolved_at": resolved_at,
        "resolution": r.opt_string("resolution"),
        "note": r.opt_string("resolution_note"),
    })
}

/// Whether the comment and messages of a report are past their time (jobs.rs clears them).
fn report_details_expired(updated_at: i64, resolved_at: Option<i64>, now: i64) -> bool {
    use crate::api::security::{REPORT_DETAILS_KEEP_MS, REPORT_DETAILS_RESOLVED_KEEP_MS};
    updated_at < now - REPORT_DETAILS_KEEP_MS || resolved_at.is_some_and(|t| t < now - REPORT_DETAILS_RESOLVED_KEEP_MS)
}

/// GET /v1/admin/reports/{id}: one report with the messages its reporter chose to send.
async fn get_report(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id: u64 = id.parse().map_err(|_| bad_request("report id must be a number"))?;
    let row = sqlx::query(
        "SELECT r.id, r.created_at, r.updated_at, r.reporter_id, r.reported_id, a.number, r.reason,
                r.envelope_ids, r.report_count, r.resolved_at, r.resolution, r.resolution_note,
                r.comment, r.messages, JSON_LENGTH(r.messages) AS message_count
         FROM spam_reports r LEFT JOIN accounts a ON a.id = r.reported_id WHERE r.id = ?",
    )
    .bind(id)
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| not_found("unknown report"))?;
    let messages: Vec<Value> = row
        .opt_string("messages")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if !messages.is_empty() {
        info!(report = id, messages = messages.len(), "admin opened the messages of a report");
    }
    let mut out = report_item(&row);
    out["messages"] = Value::Array(messages);
    out["details_expired"] =
        report_details_expired(row.i64("updated_at"), row.opt_i64("resolved_at"), crate::now_millis()).into();
    Ok(reply(StatusCode::OK, out))
}

#[derive(Deserialize)]
struct ResolveRequest {
    #[serde(default)]
    action: String,
    #[serde(default)]
    note: Option<String>,
}

async fn resolve_report(State(st): State<AppState>, Path(id): Path<String>, body: Body) -> ApiResult {
    let id: u64 = id.parse().map_err(|_| bad_request("report id must be a number"))?;
    let req: ResolveRequest = json_body(body).await?;
    let note = note(req.note, "note")?;
    let row = sqlx::query!("SELECT reported_id AS `reported_id: String` FROM spam_reports WHERE id = ?", id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| not_found("unknown report"))?;
    let reported = row.reported_id;
    match req.action.as_str() {
        "dismiss" => {
            let now = crate::now_millis();
            sqlx::query!(
                "UPDATE spam_reports SET resolved_at = COALESCE(resolved_at, ?), resolution = 'dismissed',
                     resolution_note = ? WHERE id = ?",
                now,
                note,
                id
            )
            .execute(&st.db)
            .await?;
        }
        "ban" => {
            let reason = note.clone().unwrap_or_else(|| format!("report {id}"));
            if do_ban(&st, &reported, Some(&reason)).await?.is_none() {
                // The reported account was deleted meanwhile: just close the report.
                let now = crate::now_millis();
                sqlx::query!("UPDATE spam_reports SET resolved_at = COALESCE(resolved_at, ?) WHERE id = ?", now, id)
                    .execute(&st.db)
                    .await?;
            }
            sqlx::query!("UPDATE spam_reports SET resolution = 'banned', resolution_note = ? WHERE id = ?", note, id)
                .execute(&st.db)
                .await?;
        }
        _ => return Err(bad_request("action must be dismiss or ban")),
    }
    *OVERVIEW_CACHE.lock().unwrap() = None;
    info!(report = id, action = %req.action, "admin resolved report");
    Ok(no_content())
}

// --- accounts ---------------------------------------------------------------------------------

/// A value bound to the account list query.
enum Bind {
    Text(String),
    Int(i64),
}

fn bound<'q>(sql: &'q str, binds: &'q [Bind]) -> sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments> {
    binds.iter().fold(sqlx::query(sql), |q, b| match b {
        Bind::Text(s) => q.bind(s.as_str()),
        Bind::Int(n) => q.bind(*n),
    })
}

async fn search_accounts(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let query = p.get("query").map(|s| s.trim().to_string()).unwrap_or_default();
    let limit = int_param(&p, "limit", 20, 1, 100)?;
    if query.len() > 64 {
        return Err(bad_request("query too long"));
    }
    // Filters, on what the list already shows: a device seen in the last `active_hours` hours
    // (the "last seen" column), created at or after `created_since` (the "created" column).
    let now = crate::now_millis();
    let active_hours = int_param(&p, "active_hours", 0, 1, 24 * 365)?;
    let created_since = int_param(&p, "created_since", -1, 0, i64::MAX)?;
    let mut filters: Vec<&str> = Vec::new();
    let mut filter_binds: Vec<Bind> = Vec::new();
    if active_hours > 0 {
        filters.push("EXISTS (SELECT 1 FROM devices d WHERE d.account_id = a.id AND d.last_seen_at >= ?)");
        filter_binds.push(Bind::Int(now - active_hours * 3_600_000));
    }
    if created_since >= 0 {
        filters.push("a.created_at >= ?");
        filter_binds.push(Bind::Int(created_since));
    }
    let with_phone = int_param(&p, "with_phone", 0, 0, 1)? == 1;
    if with_phone {
        filters.push("a.phone IS NOT NULL");
    }
    // What was applied, so that the panel can tell a server that knows the filters from an
    // older one, which ignores them and lists everything.
    let applied = json!({
        "active_hours": (active_hours > 0).then_some(active_hours),
        "created_since": (created_since >= 0).then_some(created_since),
        "with_phone": with_phone.then_some(true),
    });
    let mut conds: Vec<&str> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    if !query.is_empty() {
        if crate::ids::valid_number(&query) {
            conds.push("a.number = ?");
            binds.push(Bind::Text(query.clone()));
        }
        let (username, username_ok) = crate::api::username::normalize_username(&query);
        if username_ok {
            conds.push("a.username = ?");
            binds.push(Bind::Text(username));
        }
        let prefix = query.to_ascii_lowercase();
        if (4..=36).contains(&prefix.len()) && prefix.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            conds.push("a.id LIKE ?");
            binds.push(Bind::Text(format!("{prefix}%")));
        }
        // A phone number is told by its "+", with or without spaces and the like.
        let phone: String = query.chars().filter(|c| !matches!(c, ' ' | '(' | ')' | '.' | '-')).collect();
        if crate::validate::valid_phone(&phone) {
            conds.push("a.phone = ?");
            binds.push(Bind::Text(phone));
        }
        if conds.is_empty() {
            return Err(bad_request("query must be an account number, a username, an account id prefix of at least 4 characters or a phone number with its +"));
        }
    }
    let mut clauses: Vec<String> = Vec::new();
    if !conds.is_empty() {
        clauses.push(format!("({})", conds.join(" OR ")));
    }
    clauses.extend(filters.iter().map(|f| f.to_string()));
    binds.extend(filter_binds);
    let filter = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
    // Without a query: every account (that passes the filters), newest first, one page at a
    // time. A search returns its few matches at once.
    let offset = if query.is_empty() { int_param(&p, "offset", 0, 0, i64::MAX)? } else { 0 };
    let list_sql = format!("{ACCOUNT_ROW_SQL}{filter} ORDER BY a.created_at DESC LIMIT ? OFFSET ?");
    let rows = bound(&list_sql, &binds).bind(limit).bind(offset).fetch_all(&st.db).await?;
    let items: Vec<Value> = rows.iter().map(account_row_json).collect();
    let total = if query.is_empty() {
        let count_sql = format!("SELECT COUNT(*) AS v FROM accounts a{filter}");
        bound(&count_sql, &binds).fetch_one(&st.db).await?.i64("v")
    } else {
        items.len() as i64
    };
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items, "filter": applied})))
}

/// One row of the account list / search results. `platforms`: the groups of its devices
/// (platform_group_sql), comma-separated.
const ACCOUNT_ROW_SQL: &str = concat!(
    "SELECT a.id, a.number, a.username, a.created_at, a.banned_at,
        a.inactive_delete_days, a.last_active_at, a.public_stories, a.phone, a.discoverable_by_phone,
        (SELECT COUNT(*) FROM devices d WHERE d.account_id = a.id) AS devices,
        (SELECT MAX(d.last_seen_at) FROM devices d WHERE d.account_id = a.id) AS last_seen_at,
        (SELECT GROUP_CONCAT(DISTINCT ",
    platform_group_sql!(),
    ") FROM devices d WHERE d.account_id = a.id) AS platforms,
        (SELECT COUNT(*) FROM username_aliases u WHERE u.account_id = a.id) AS aliases
     FROM accounts a"
);

fn account_row_json(r: &sqlx::mysql::MySqlRow) -> Value {
    json!({
        "id": r.string("id"),
        "number": r.string("number"),
        "username": r.opt_string("username"),
        "created_at": r.i64("created_at"),
        "banned_at": r.opt_i64("banned_at"),
        "devices": r.i64("devices"),
        "platforms": platform_list(r.opt_string("platforms").as_deref()),
        // How many aliases (more names that lead to the account); the names are in the detail.
        "aliases": r.i64("aliases"),
        // The verified number (null: none), and whether the account can be found by it.
        "phone": r.opt_string("phone"),
        "discoverable": r.boolean("discoverable_by_phone"),
        "last_seen_at": r.opt_i64("last_seen_at"),
        "last_active_at": r.i64("last_active_at").max(r.i64("created_at")),
        "inactive_delete_days": r.i64("inactive_delete_days"),
        "inactive_delete_at": inactive_delete_at(r),
        // Marked by the operator (admin/stories.rs): its public stories are seen by everyone.
        "public_stories": r.i64("public_stories") != 0,
    })
}

/// When the account is deleted for inactivity if it stays away (null: never, also for banned
/// accounts, which the job keeps).
fn inactive_delete_at(r: &sqlx::mysql::MySqlRow) -> Option<i64> {
    if r.opt_i64("banned_at").is_some() {
        return None;
    }
    crate::api::accounts::inactive_delete_at(r.i64("inactive_delete_days"), r.i64("last_active_at"), r.i64("created_at"))
}

async fn get_account(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = account_id(&id)?;
    let r = sqlx::query!(
        "SELECT id AS `id: String`, number AS `number: String`, username AS `username: String`, created_at, banned_at,
                ban_reason AS `ban_reason: String`, login_approval AS `login_approval: bool`,
                (totp_secret IS NOT NULL) AS `totp_enabled!: i64`, discoverable_by_phone AS `discoverable_by_phone: bool`
         FROM accounts WHERE id = ?",
        id
    )
    .fetch_optional(&st.db)
    .await?
    .ok_or_else(|| not_found("unknown account"))?;
    // Device names are encrypted for the account's own devices: never returned.
    let devices: Vec<Value> = sqlx::query(concat!(
        "SELECT device_id, platform, ",
        platform_group_sql!(),
        " AS device_system, created_at, last_seen_at FROM devices WHERE account_id = ? ORDER BY device_id"
    ))
    .bind(&id)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|d| {
        json!({
            "device_id": d.i64("device_id"),
            "platform": d.string("platform"),
            // The group of `GET /platforms`: a desktop by its system once the app said it.
            "system": d.string("device_system"),
            "created_at": d.i64("created_at"),
            "last_seen_at": d.i64("last_seen_at"),
        })
    })
    .collect();
    // The account's aliases: public names (anyone who looks one up finds the account), oldest
    // first. Their links are not returned.
    let aliases: Vec<Value> = sqlx::query("SELECT alias, display_name, created_at FROM username_aliases WHERE account_id = ? ORDER BY created_at, alias")
        .bind(&id)
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|a| json!({"alias": a.string("alias"), "display_name": a.opt_string("display_name"), "created_at": a.i64("created_at")}))
        .collect();
    let against = sqlx::query!("SELECT COUNT(*) AS `v!: i64` FROM spam_reports WHERE reported_id = ?", id)
        .fetch_one(&st.db)
        .await?
        .v;
    let by = sqlx::query!("SELECT COUNT(*) AS `v!: i64` FROM spam_reports WHERE reporter_id = ?", id)
        .fetch_one(&st.db)
        .await?
        .v;
    let extras = operator::account_extras(&st, &id).await?;
    let inactivity = sqlx::query("SELECT inactive_delete_days, last_active_at, created_at, banned_at, public_stories, phone FROM accounts WHERE id = ?")
        .bind(&id)
        .fetch_optional(&st.db)
        .await?
        .ok_or_else(|| not_found("unknown account"))?;
    Ok(reply(
        StatusCode::OK,
        json!({
            "id": r.id,
            "number": r.number,
            "username": r.username,
            "created_at": r.created_at,
            "banned_at": r.banned_at,
            "ban_reason": r.ban_reason,
            "login_approval": r.login_approval,
            "totp_enabled": r.totp_enabled != 0,
            "phone": inactivity.opt_string("phone"),
            "discoverable": r.discoverable_by_phone,
            "last_active_at": inactivity.i64("last_active_at").max(inactivity.i64("created_at")),
            "inactive_delete_days": inactivity.i64("inactive_delete_days"),
            "inactive_delete_at": inactive_delete_at(&inactivity),
            "public_stories": inactivity.i64("public_stories") != 0,
            "devices": devices,
            "aliases": aliases,
            "reports_against": against,
            "reports_by": by,
            // The key a badge is signed over, and the badge the account has (null: none).
            "identity_key": extras["identity_key"],
            "badge": extras["badge"],
        }),
    ))
}

/// Bans and closes the account's WebSockets now.
async fn do_ban(st: &AppState, account: &str, reason: Option<&str>) -> Result<Option<moderation::BanOutcome>, ApiError> {
    let out = moderation::ban_account(&st.db, account, reason).await?;
    if out.is_some() {
        st.prov.revoke(account, None);
        st.hub.close_account(account, &json!({"kind": "account_banned"}), "account banned");
        crate::api::bots::wake_owner(st, account).await;
        *OVERVIEW_CACHE.lock().unwrap() = None;
        info!(account, "admin banned account");
    }
    Ok(out)
}

/// Deletes an account for good, as its owner could from the app: its devices sign out and
/// wipe themselves, its messages, keys, profile and files go, it leaves its groups. The
/// account number stays retired and the username reserved; nothing can restore it.
async fn delete_account(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = account_id(&id)?;
    // Not tied to the request: the deletion completes even if the admin app goes away.
    let (st2, id2) = (st.clone(), id.clone());
    let deleted = tokio::spawn(async move {
        crate::api::accounts::delete_account_data(&st2, &id2, crate::api::accounts::Deletion::Admin).await
    })
    .await
    .map_err(|e| crate::error::internal_from("delete account task", e))??;
    if !deleted {
        return Err(not_found("unknown account"));
    }
    *OVERVIEW_CACHE.lock().unwrap() = None;
    info!(account = %id, "admin deleted account");
    Ok(no_content())
}

#[derive(Deserialize)]
struct BanRequest {
    #[serde(default)]
    reason: Option<String>,
}

async fn ban(State(st): State<AppState>, Path(id): Path<String>, body: Body) -> ApiResult {
    let id = account_id(&id)?;
    let req: BanRequest = json_body(body).await?;
    let reason = note(req.reason, "reason")?;
    do_ban(&st, &id, reason.as_deref()).await?.ok_or_else(|| not_found("unknown account"))?;
    Ok(no_content())
}

async fn unban(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = account_id(&id)?;
    if !moderation::unban_account(&st.db, &id).await? {
        return Err(not_found("unknown account"));
    }
    *OVERVIEW_CACHE.lock().unwrap() = None;
    info!(account = %id, "admin unbanned account");
    Ok(no_content())
}

async fn logout(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = account_id(&id)?;
    let devices = moderation::logout_account(&st.db, &id).await?.ok_or_else(|| not_found("unknown account"))?;
    st.prov.revoke(&id, None);
    for d in &devices {
        st.hub.close_device(&id, *d, "device unlinked");
    }
    info!(account = %id, devices = devices.len(), "admin logged out all devices");
    Ok(no_content())
}

// --- settings ---------------------------------------------------------------------------------

async fn get_settings(State(st): State<AppState>) -> ApiResult {
    Ok(reply(StatusCode::OK, settings_reply(&st)))
}

/// The settings, plus the read-only facts the panel needs to explain them: `sfu_configured`,
/// whether a media server is configured at all (without one `calls_large_enabled` does nothing),
/// and which of the message provider's secrets `phone_confirm_enabled` needs are set
/// (`phone_confirm_verify_token_configured`, `phone_confirm_app_secret_configured`), never
/// what they are.
fn settings_reply(st: &AppState) -> Value {
    with_settings_facts(st.settings.describe(), &st.cfg)
}

fn with_settings_facts(mut settings: Value, cfg: &crate::config::Config) -> Value {
    settings["sfu_configured"] = (!cfg.sfu_url.is_empty()).into();
    settings["phone_confirm_verify_token_configured"] = (!cfg.phone_confirm_verify_token.is_empty()).into();
    settings["phone_confirm_app_secret_configured"] = (!cfg.phone_confirm_app_secret.is_empty()).into();
    settings
}

async fn put_settings(State(st): State<AppState>, body: Body) -> ApiResult {
    let v: Value = json_body(body).await?;
    let changes = crate::settings::validate_changes(&v).map_err(bad_request)?;
    st.settings.save(&st.db, &changes).await?;
    let names: Vec<&str> = changes.iter().map(|(n, _)| *n).collect();
    info!(settings = ?names, "admin changed settings");
    Ok(reply(StatusCode::OK, settings_reply(&st)))
}

/// Deletes undelivered messages (queued envelopes): all of them, or only those waiting for
/// devices not seen for `inactive_days` days (devices that may never come back). Messages are
/// end-to-end encrypted, so the server can only drop them; recipients never receive them.
async fn purge_queue(State(st): State<AppState>, body: Body) -> ApiResult {
    #[derive(serde::Deserialize)]
    struct Req {
        /// "all" or "inactive".
        scope: String,
        #[serde(default)]
        inactive_days: Option<i64>,
    }
    let req: Req = json_body(body).await?;
    let deleted = match req.scope.as_str() {
        // Runtime queries (not sqlx::query!): admin-only, no offline query data needed.
        "all" => sqlx::query("DELETE FROM envelopes").execute(&st.db).await?.rows_affected(),
        "inactive" => {
            let days = req.inactive_days.unwrap_or(7);
            if !(1..=365).contains(&days) {
                return Err(bad_request("inactive_days must be in 1..365"));
            }
            let cutoff = crate::now_millis() - days * 86_400_000;
            sqlx::query(
                "DELETE e FROM envelopes e JOIN devices d ON d.account_id = e.account_id AND d.device_id = e.device_id
                 WHERE d.last_seen_at < ?",
            )
            .bind(cutoff)
            .execute(&st.db)
            .await?
            .rows_affected()
        }
        _ => return Err(bad_request("scope must be \"all\" or \"inactive\"")),
    };
    // The dashboard shows the emptied queue at once, not the sizes kept from before.
    forget_queued_bytes();
    *OVERVIEW_CACHE.lock().unwrap() = None;
    info!(scope = %req.scope, deleted, "admin purged queued messages");
    Ok(reply(StatusCode::OK, json!({ "deleted": deleted })))
}

// --- security, logs, calls ----------------------------------------------------------------------

async fn security() -> ApiResult {
    Ok(reply(
        StatusCode::OK,
        json!({
            "since": metrics::started_at(),
            "failed_auth_logins": metrics::get(&metrics::FAILED_AUTH_LOGINS),
            "failed_totp": metrics::get(&metrics::FAILED_TOTP),
            "rate_limited": metrics::rate_limited_snapshot(),
            "failed_admin_auth": metrics::get(&metrics::FAILED_ADMIN_AUTH),
            "pow_rejected": metrics::get(&metrics::POW_REJECTED),
        }),
    ))
}

async fn logs(RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let level = match p.get("level").map(String::as_str).unwrap_or("warn") {
        "warn" | "" => "warn",
        "error" => "error",
        _ => return Err(bad_request("level must be warn or error")),
    };
    let limit = int_param(&p, "limit", 200, 1, logbuf::CAPACITY as i64)?;
    Ok(reply(StatusCode::OK, json!({"items": logbuf::recent(level, limit as usize)})))
}

async fn calls(State(st): State<AppState>) -> ApiResult {
    Ok(reply(
        StatusCode::OK,
        json!({
            "turn_enabled": !st.cfg.turn_urls.is_empty(),
            "turn_urls_count": st.cfg.turn_urls.len(),
            "turn_credentials_issued_24h": metrics::TURN_CREDENTIALS_ISSUED.sum(),
            "voip_push_enabled": st.push.voip_enabled(),
            "push_enabled": st.push.enabled(),
            "pushes_sent_24h": metrics::PUSHES_SENT.sum(),
            "push_failures_24h": metrics::PUSH_FAILURES.sum(),
        }),
    ))
}

// --- GET /calls/feedback --------------------------------------------------------------------

/// Counts by stars (index 0 is one star) with their total and average.
#[derive(Default, Clone, Copy)]
struct Stars([i64; 5]);

impl Stars {
    fn add(&mut self, stars: usize, n: i64) {
        if (1..=5).contains(&stars) {
            self.0[stars - 1] += n;
        }
    }

    fn total(&self) -> i64 {
        self.0.iter().sum()
    }

    /// The average, to two decimals; null with no ratings.
    fn average(&self) -> Value {
        let total = self.total();
        if total == 0 {
            return Value::Null;
        }
        let sum: i64 = self.0.iter().enumerate().map(|(i, n)| (i as i64 + 1) * n).sum();
        json!((sum as f64 * 100.0 / total as f64).round() / 100.0)
    }

    fn json(&self) -> Value {
        json!({"total": self.total(), "average": self.average(), "stars": self.0})
    }
}

/// The ratings of calls of the last `days` days from their rows of daily_stats
/// (metrics::call_rating): (day, metric, value).
fn call_feedback_summary(rows: &[(i64, String, i64)], first: i64, today: i64) -> Value {
    let mut all = Stars::default();
    let (mut audio, mut video) = (Stars::default(), Stars::default());
    let mut systems: std::collections::BTreeMap<String, Stars> = Default::default();
    let mut versions: std::collections::BTreeMap<(String, String), Stars> = Default::default();
    let mut issues: std::collections::BTreeMap<String, i64> = Default::default();
    let mut days: std::collections::BTreeMap<i64, Stars> = Default::default();
    for (day, metric, value) in rows {
        let parts: Vec<&str> = metric.split(':').collect();
        match parts.as_slice() {
            ["cf", kind, system, stars] => {
                let stars = stars.parse().unwrap_or(0);
                all.add(stars, *value);
                if *kind == "v" { &mut video } else { &mut audio }.add(stars, *value);
                systems.entry(system.to_string()).or_default().add(stars, *value);
                days.entry(*day).or_default().add(stars, *value);
            }
            ["cv", system, version, stars] => {
                versions.entry((system.to_string(), version.to_string())).or_default().add(stars.parse().unwrap_or(0), *value);
            }
            ["ci", _kind, _system, issue] => *issues.entry(issue.to_string()).or_default() += *value,
            _ => {}
        }
    }
    let systems: Vec<Value> = metrics::SYSTEMS
        .iter()
        .filter_map(|s| systems.get(*s).map(|v| json!({"system": s, "total": v.total(), "average": v.average(), "stars": v.0})))
        .collect();
    let mut versions: Vec<Value> = versions
        .iter()
        .map(|((s, v), st)| json!({"system": s, "version": v, "total": st.total(), "average": st.average()}))
        .collect();
    versions.sort_by_key(|v| std::cmp::Reverse(v["total"].as_i64().unwrap_or(0)));
    versions.truncate(30);
    let issues: Vec<Value> = metrics::CALL_ISSUES.iter().map(|i| json!({"issue": i, "count": issues.get(*i).copied().unwrap_or(0)})).collect();
    let series: Vec<Value> = (first..=today)
        .map(|d| {
            let s = days.get(&d).copied().unwrap_or_default();
            json!({"date": metrics::date_string(d), "total": s.total(), "average": s.average()})
        })
        .collect();
    json!({
        "days": today - first + 1,
        "total": all.total(), "average": all.average(), "stars": all.0,
        "audio": audio.json(), "video": video.json(),
        "systems": systems, "versions": versions, "issues": issues, "series": series,
    })
}

async fn call_feedback(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    metrics::flush(&st.db).await;
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let rows = sqlx::query(
        "SELECT day, metric, value FROM daily_stats
         WHERE day >= ? AND day <= ? AND (metric LIKE 'cf:%' OR metric LIKE 'cv:%' OR metric LIKE 'ci:%')",
    )
    .bind(first)
    .bind(today)
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<(i64, String, i64)> = rows.iter().map(|r| (r.i64("day"), r.string("metric"), r.i64("value"))).collect();
    let mut summary = call_feedback_summary(&rows, first, today);
    // Reports of bad calls kept over the same days (GET /v1/admin/calls/reports).
    summary["reports"] = json!(call_reports::count_since(&st.db, first * metrics::DAY_MS).await?);
    Ok(reply(StatusCode::OK, summary))
}

// --- GET /transfers -------------------------------------------------------------------------

/// Direct file transfers of the last days from their rows of daily_stats
/// (metrics::transfer_report): (day, metric, value). Totals only; the server never sees the
/// files, and what the sending apps report names no account and no conversation.
fn transfers_summary(rows: &[(i64, String, i64)], first: i64, today: i64) -> Value {
    let mut events: std::collections::BTreeMap<&str, i64> = Default::default();
    let mut systems: std::collections::BTreeMap<String, [i64; 3]> = Default::default();
    let mut sizes: std::collections::BTreeMap<String, [i64; 2]> = Default::default();
    // (offered, done, failed, accounts)
    let mut days: std::collections::BTreeMap<i64, [i64; 4]> = Default::default();
    for (day, metric, value) in rows {
        let parts: Vec<&str> = metric.split(':').collect();
        match parts.as_slice() {
            ["ft", event, system] => {
                let Some(event) = metrics::TRANSFER_EVENTS.iter().copied().find(|e| e == event) else { continue };
                *events.entry(event).or_default() += *value;
                if let Some(i) = ["offered", "done", "failed"].iter().position(|e| *e == event) {
                    systems.entry(system.to_string()).or_default()[i] += *value;
                    days.entry(*day).or_default()[i] += *value;
                }
            }
            ["fz", event, size] => {
                if let Some(i) = ["offered", "done"].iter().position(|e| e == event) {
                    sizes.entry(size.to_string()).or_default()[i] += *value;
                }
            }
            [metrics::TRANSFER_ACCOUNTS] => days.entry(*day).or_default()[3] += *value,
            _ => {}
        }
    }
    let n = |e: &str| events.get(e).copied().unwrap_or(0);
    let systems: Vec<Value> = metrics::SYSTEMS
        .iter()
        .filter_map(|s| systems.get(*s).filter(|v| v[0] > 0).map(|v| json!({"system": s, "offered": v[0], "done": v[1], "failed": v[2]})))
        .collect();
    let sizes: Vec<Value> = metrics::TRANSFER_SIZES
        .iter()
        .map(|z| {
            let v = sizes.get(*z).copied().unwrap_or_default();
            json!({"size": z, "offered": v[0], "done": v[1]})
        })
        .collect();
    let series: Vec<Value> = (first..=today)
        .map(|d| {
            let v = days.get(&d).copied().unwrap_or_default();
            json!({"date": metrics::date_string(d), "offered": v[0], "done": v[1], "failed": v[2], "accounts": v[3]})
        })
        .collect();
    json!({
        "days": today - first + 1,
        "offered": n("offered"), "accepted": n("accepted"), "done": n("done"),
        "declined": n("declined"), "cancelled": n("cancelled"), "failed": n("failed"),
        "sizes": sizes, "systems": systems, "series": series,
    })
}

async fn transfers(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    metrics::flush(&st.db).await;
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let rows = sqlx::query(
        "SELECT day, metric, value FROM daily_stats
         WHERE day >= ? AND day <= ? AND (metric LIKE 'ft:%' OR metric LIKE 'fz:%' OR metric = 'ft_accounts')",
    )
    .bind(first)
    .bind(today)
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<(i64, String, i64)> = rows.iter().map(|r| (r.i64("day"), r.string("metric"), r.i64("value"))).collect();
    Ok(reply(StatusCode::OK, transfers_summary(&rows, first, today)))
}

// --- GET /retention -------------------------------------------------------------------------

/// The accounts registered on one day: how many registered (accounts deleted since included),
/// and how many of them were seen again 7 and 30 days or more after they registered.
#[derive(Clone, Copy, Default)]
struct DayCohort {
    day: i64,
    registered: i64,
    seen_7: i64,
    seen_30: i64,
}

/// Retention by week of registration (Monday to Sunday, UTC), newest first. A day counts for
/// the 7-day figure once all of its accounts are at least 7 days old (and so for 30): the
/// `eligible_*` numbers are the registrations of those days, the `retained_*` the ones seen
/// again that late or later.
fn retention_weeks(cohorts: &[DayCohort], today: i64, weeks: i64) -> Value {
    // 1970-01-05 (day 4) was a Monday.
    let week_of = |day: i64| (day + 3).div_euclid(7);
    let this_week = week_of(today);
    let mut out = Vec::new();
    let mut sum = [0i64; 5];
    for w in (this_week - weeks + 1..=this_week).rev() {
        let (from, to) = (w * 7 - 3, w * 7 + 3);
        let mut v = [0i64; 5];
        for c in cohorts.iter().filter(|c| week_of(c.day) == w) {
            v[0] += c.registered;
            if today > c.day + 7 {
                v[1] += c.registered;
                v[2] += c.seen_7.min(c.registered);
            }
            if today > c.day + 30 {
                v[3] += c.registered;
                v[4] += c.seen_30.min(c.registered);
            }
        }
        for i in 0..5 {
            sum[i] += v[i];
        }
        out.push(json!({
            "from": metrics::date_string(from), "to": metrics::date_string(to), "registered": v[0],
            "eligible_7": v[1], "retained_7": v[2], "eligible_30": v[3], "retained_30": v[4],
        }));
    }
    json!({
        "weeks": out,
        "total": {"registered": sum[0], "eligible_7": sum[1], "retained_7": sum[2], "eligible_30": sum[3], "retained_30": sum[4]},
    })
}

/// How many new accounts still use the service 7 and 30 days after they registered. Computed
/// from what the server already holds: when each account was created and when it was last
/// connected. Nothing new is recorded for it.
async fn retention(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let weeks = int_param(&p, "weeks", 12, 1, 52)?;
    metrics::flush(&st.db).await;
    let today = metrics::day_of(crate::now_millis());
    let first = (today + 3).div_euclid(7) * 7 - 3 - (weeks - 1) * 7;
    let mut days: std::collections::BTreeMap<i64, DayCohort> = Default::default();
    // The accounts that still exist, by the day they registered. An account counts as seen from
    // the last connection of any of its devices.
    let rows = sqlx::query(
        "SELECT CAST(a.created_at DIV 86400000 AS SIGNED) AS day, COUNT(*) AS n,
                CAST(COALESCE(SUM(GREATEST(COALESCE(a.last_seen_at, 0), COALESCE(d.seen, 0)) >= a.created_at + 604800000), 0) AS SIGNED) AS s7,
                CAST(COALESCE(SUM(GREATEST(COALESCE(a.last_seen_at, 0), COALESCE(d.seen, 0)) >= a.created_at + 2592000000), 0) AS SIGNED) AS s30
         FROM accounts a
         LEFT JOIN (SELECT account_id, MAX(last_seen_at) AS seen FROM devices GROUP BY account_id) d ON d.account_id = a.id
         WHERE a.created_at >= ? GROUP BY day",
    )
    .bind(first * 86_400_000)
    .fetch_all(&st.db)
    .await?;
    for r in rows {
        let day = r.i64("day");
        days.insert(day, DayCohort { day, registered: r.i64("n"), seen_7: r.i64("s7"), seen_30: r.i64("s30") });
    }
    // The registrations of each day as counted when they happened: an account deleted since
    // then still counts as one that registered (and was not retained).
    let rows = sqlx::query("SELECT day, value FROM daily_stats WHERE metric = 'registrations' AND day >= ? AND day <= ?")
        .bind(first)
        .bind(today)
        .fetch_all(&st.db)
        .await?;
    for r in rows {
        let day = r.i64("day");
        let c = days.entry(day).or_insert(DayCohort { day, ..Default::default() });
        c.registered = c.registered.max(r.i64("value"));
    }
    let cohorts: Vec<DayCohort> = days.into_values().collect();
    Ok(reply(StatusCode::OK, retention_weeks(&cohorts, today, weeks)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_details_expire() {
        let now = 1_000 * DAY_MS;
        assert!(!report_details_expired(now - 89 * DAY_MS, None, now));
        assert!(report_details_expired(now - 91 * DAY_MS, None, now));
        assert!(!report_details_expired(now - 31 * DAY_MS, Some(now - 29 * DAY_MS), now));
        assert!(report_details_expired(now - 32 * DAY_MS, Some(now - 31 * DAY_MS), now));
    }

    /// The settings answer says whether a media server is configured, beside the settings.
    #[test]
    fn settings_say_whether_a_media_server_is_configured() {
        let rt = crate::settings::Runtime::new(crate::settings::Settings::from_config(&crate::config::Config::default()));
        let none = with_settings_facts(rt.describe(), &crate::config::Config::default());
        assert_eq!(none["sfu_configured"], false);
        assert_eq!(none["calls_large_enabled"], json!({"value": false, "source": "env"}));
        let cfg = crate::config::Config { sfu_url: "https://sfu.example.com".into(), ..Default::default() };
        let some = with_settings_facts(rt.describe(), &cfg);
        assert_eq!(some["sfu_configured"], true);
        assert_eq!(some["calls_large_enabled"]["value"], false, "configured does not mean on");
        // It is not a setting: it cannot be written.
        assert!(crate::settings::validate_changes(&json!({"sfu_configured": true})).is_err());
    }

    /// The settings answer says which of the message provider's secrets are set, and never
    /// contains them; the number is a setting like the others.
    #[test]
    fn settings_say_whether_the_provider_secrets_are_set() {
        for (token, secret) in [("", ""), ("tok-3f9a", ""), ("", "sec-77c1"), ("tok-3f9a", "sec-77c1")] {
            let cfg = crate::config::Config {
                phone_confirm_number: "+15550000000".into(),
                phone_confirm_verify_token: token.into(),
                phone_confirm_app_secret: secret.into(),
                phone_confirm_access_token: "acc-51d0".into(),
                ..Default::default()
            };
            let rt = crate::settings::Runtime::new(crate::settings::Settings::from_config(&cfg));
            let v = with_settings_facts(rt.describe(), &cfg);
            assert_eq!(v["phone_confirm_verify_token_configured"], !token.is_empty());
            assert_eq!(v["phone_confirm_app_secret_configured"], !secret.is_empty());
            assert_eq!(v["phone_confirm_number"], json!({"value": "+15550000000", "source": "env"}));
            let text = v.to_string();
            assert!(!text.contains("tok-3f9a") && !text.contains("sec-77c1") && !text.contains("acc-51d0"), "{text}");
        }
        // They are not settings: they cannot be written.
        for name in ["phone_confirm_verify_token_configured", "phone_confirm_app_secret_configured", "phone_confirm_verify_token", "phone_confirm_app_secret", "phone_confirm_access_token", "phone_confirm_number_id"] {
            assert!(crate::settings::validate_changes(&json!({ name: "x" })).is_err(), "{name}");
        }
    }

    #[test]
    fn platforms_always_list_every_group() {
        let t = |devices, new_devices, active_devices, active_accounts| PlatformTotals { devices, new_devices, active_devices, active_accounts };
        let items = platform_items(&[("linux".into(), t(4, 1, 3, 2)), ("android".into(), t(10, 5, 8, 7)), ("bogus".into(), t(9, 9, 9, 9))]);
        let names: Vec<&str> = items.iter().map(|i| i["platform"].as_str().unwrap()).collect();
        assert_eq!(names, PLATFORM_GROUPS, "fixed order, unknown groups dropped");
        assert_eq!(items[0], json!({"platform": "android", "devices": 10, "new_devices": 5, "active_devices": 8, "active_accounts": 7}));
        assert_eq!(items[4], json!({"platform": "linux", "devices": 4, "new_devices": 1, "active_devices": 3, "active_accounts": 2}));
        // A group without devices is there with zeros, the desktops of unknown system included.
        assert_eq!(items[5], json!({"platform": "desktop", "devices": 0, "new_devices": 0, "active_devices": 0, "active_accounts": 0}));
    }

    #[test]
    fn account_platforms_are_listed_once_in_a_fixed_order() {
        assert_eq!(platform_list(Some("linux,android,linux,bogus,ios")), ["android", "ios", "linux"]);
        assert_eq!(platform_list(Some("desktop")), ["desktop"]);
        assert!(platform_list(Some("")).is_empty());
        assert!(platform_list(None).is_empty(), "an account without devices");
    }

    #[test]
    fn groups_are_counted_by_size() {
        // (members, groups): an empty group and one of a single member share the first entry.
        let sizes = group_sizes(&[(0, 1), (1, 2), (2, 4), (3, 1), (5, 1), (6, 1), (10, 1), (11, 1), (50, 1), (51, 1), (900, 2)]);
        let groups: Vec<i64> = sizes.iter().map(|s| s["groups"].as_i64().unwrap()).collect();
        assert_eq!(groups, [3, 4, 2, 2, 2, 3]);
        assert_eq!(sizes[0], json!({"min": 0, "max": 1, "groups": 3}));
        assert_eq!(sizes[5], json!({"min": 51, "max": null, "groups": 3}));
        assert_eq!(group_sizes(&[]).iter().map(|s| s["groups"].as_i64().unwrap()).sum::<i64>(), 0);
    }

    #[test]
    fn backup_status_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("status.json");
        assert_eq!(backup_status(""), Value::Null);
        assert_eq!(backup_status(p.to_str().unwrap()), Value::Null);
        std::fs::write(&p, r#"{"last_at": 1790000000000, "size_bytes": 12345}"#).unwrap();
        assert_eq!(backup_status(p.to_str().unwrap()), json!({"last_at": 1790000000000i64, "size_bytes": 12345}));
        std::fs::write(&p, "garbage").unwrap();
        assert_eq!(backup_status(p.to_str().unwrap()), Value::Null);
    }

    #[test]
    fn admin_paths() {
        assert!(is_admin_path("/v1/admin/overview"));
        assert!(is_admin_path("/v1/admin"));
        assert!(!is_admin_path("/v1/administrator"));
    }
    #[test]
    fn direct_transfers_are_summed_by_outcome_size_system_and_day() {
        let rows = vec![
            (100, "ft:offered:android".to_string(), 4),
            (100, "ft:accepted:android".to_string(), 3),
            (100, "ft:done:android".to_string(), 2),
            (101, "ft:failed:android".to_string(), 1),
            (101, "ft:offered:windows".to_string(), 1),
            (101, "ft:declined:windows".to_string(), 1),
            (101, "ft:made_up:windows".to_string(), 9),
            (100, "fz:offered:10mb".to_string(), 3),
            (100, "fz:offered:more".to_string(), 1),
            (100, "fz:done:10mb".to_string(), 2),
            (100, "ft_accounts".to_string(), 2),
            (101, "ft_accounts".to_string(), 1),
            (101, "registrations".to_string(), 9),
        ];
        let v = transfers_summary(&rows, 100, 102);
        assert_eq!((v["offered"].clone(), v["accepted"].clone(), v["done"].clone()), (json!(5), json!(3), json!(2)));
        assert_eq!((v["declined"].clone(), v["cancelled"].clone(), v["failed"].clone()), (json!(1), json!(0), json!(1)));
        assert_eq!(v["systems"], json!([
            {"system": "android", "offered": 4, "done": 2, "failed": 1},
            {"system": "windows", "offered": 1, "done": 0, "failed": 0},
        ]));
        assert_eq!(v["sizes"][0], json!({"size": "10mb", "offered": 3, "done": 2}));
        assert_eq!(v["sizes"][3], json!({"size": "more", "offered": 1, "done": 0}));
        assert_eq!(v["sizes"].as_array().unwrap().len(), 4);
        assert_eq!(v["series"][0], json!({"date": metrics::date_string(100), "offered": 4, "done": 2, "failed": 0, "accounts": 2}));
        assert_eq!(v["series"][1], json!({"date": metrics::date_string(101), "offered": 1, "done": 0, "failed": 1, "accounts": 1}));
        assert_eq!(v["series"][2]["offered"], 0);
        assert_eq!(transfers_summary(&[], 100, 100)["offered"], 0);
    }

    #[test]
    fn call_ratings_are_summed_by_kind_system_and_day() {
        let rows = vec![
            (100, "cf:a:android:5".to_string(), 3),
            (100, "cf:v:android:1".to_string(), 1),
            (101, "cf:a:windows:4".to_string(), 2),
            (101, "cv:windows:0.2.18:4".to_string(), 2),
            (101, "ci:v:android:frozen".to_string(), 1),
            (101, "ci:a:windows:echo".to_string(), 2),
            (101, "registrations".to_string(), 9),
        ];
        let v = call_feedback_summary(&rows, 100, 102);
        assert_eq!(v["total"], 6);
        assert_eq!(v["stars"], json!([1, 0, 0, 2, 3]));
        assert_eq!(v["average"], json!(4.0));
        assert_eq!(v["audio"], json!({"total": 5, "average": 4.6, "stars": [0, 0, 0, 2, 3]}));
        assert_eq!(v["video"]["average"], json!(1.0));
        assert_eq!(v["systems"][0]["system"], "android");
        assert_eq!(v["systems"][0]["total"], 4);
        assert_eq!(v["systems"][1], json!({"system": "windows", "total": 2, "average": 4.0, "stars": [0, 0, 0, 2, 0]}));
        assert_eq!(v["versions"], json!([{"system": "windows", "version": "0.2.18", "total": 2, "average": 4.0}]));
        let echo = v["issues"].as_array().unwrap().iter().find(|i| i["issue"] == "echo").unwrap();
        assert_eq!(echo["count"], 2);
        assert_eq!(v["series"].as_array().unwrap().len(), 3);
        assert_eq!(v["series"][2], json!({"date": metrics::date_string(102), "total": 0, "average": null}));
        // No ratings at all: zeros and no average.
        let none = call_feedback_summary(&[], 100, 100);
        assert_eq!(none["total"], 0);
        assert_eq!(none["average"], Value::Null);
    }

    #[test]
    fn retention_counts_only_the_days_that_are_old_enough() {
        // Days that leave 4 when divided by 7 are Mondays (1970-01-05 was day 4): 19996, 20031, 20038.
        let today = 20_040;
        let c = |day, registered, seen_7, seen_30| DayCohort { day, registered, seen_7, seen_30 };
        let cohorts = [c(19_996, 10, 4, 2), c(20_002, 5, 5, 1), c(20_031, 8, 3, 0), c(20_033, 6, 1, 0), c(20_040, 2, 0, 0)];
        let v = retention_weeks(&cohorts, today, 7);
        let weeks = v["weeks"].as_array().unwrap();
        assert_eq!(weeks.len(), 7);
        // Newest first: the week of today (day 20038 is its Monday).
        assert_eq!(weeks[0]["from"], metrics::date_string(20_038));
        assert_eq!(weeks[0]["registered"], 2);
        assert_eq!(weeks[0]["eligible_7"], 0);
        // The week before: day 20031 is more than 7 days old, day 20033 is exactly 7 (not yet).
        assert_eq!(weeks[1]["registered"], 8 + 6);
        assert_eq!(weeks[1]["eligible_7"], 8);
        assert_eq!(weeks[1]["retained_7"], 3);
        assert_eq!(weeks[1]["eligible_30"], 0);
        // The oldest week: both days are old enough for both figures.
        assert_eq!(weeks[6]["from"], metrics::date_string(19_996));
        assert_eq!(weeks[6], json!({
            "from": metrics::date_string(19_996), "to": metrics::date_string(20_002), "registered": 15,
            "eligible_7": 15, "retained_7": 9, "eligible_30": 15, "retained_30": 3,
        }));
        assert_eq!(v["total"], json!({"registered": 31, "eligible_7": 23, "retained_7": 12, "eligible_30": 15, "retained_30": 3}));
    }
}
