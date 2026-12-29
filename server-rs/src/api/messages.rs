//! 1:1 messages, the envelope queue and the WebSocket endpoint (API section 7).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{MySql, MySqlPool, Transaction};

use super::{no_content, query_int, reply};
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{
    bad_request, conflict, gone, not_found, queue_full, too_large, unauthorized, ApiError,
    ApiResult,
};
use crate::ids;
use crate::push::Wake;
use crate::state::AppState;
use crate::validate::{
    b64, parse_json, path_uuid, MAX_DEVICE_ID, MAX_JSON_BODY, MAX_MESSAGE_CONTENT,
};

// Envelope types (libsignal CiphertextMessageType, plus 6 for sealed sender).
pub const ENVELOPE_WHISPER: i64 = 2;
pub const ENVELOPE_PREKEY: i64 = 3;
pub const ENVELOPE_SEALED: i64 = 6;
pub const ENVELOPE_SENDER_KEY: i64 = 7;
pub const ENVELOPE_PLAINTEXT: i64 = 8;

pub fn valid_envelope_type(t: i64) -> bool {
    matches!(
        t,
        ENVELOPE_WHISPER | ENVELOPE_PREKEY | ENVELOPE_SENDER_KEY | ENVELOPE_PLAINTEXT
    )
}

const DEFAULT_FETCH_LIMIT: i64 = 100;
const MAX_FETCH_LIMIT: i64 = 1000;
/// Bounds the size of one multi-row INSERT (256 KiB content each).
const ENVELOPE_INSERT_BATCH: usize = 32;
/// Most envelopes queued for one device (a device that never fetches would otherwise collect
/// envelopes for message_ttl_days without bound). A 1:1 send to a full queue is refused with
/// 507; group sends skip the full devices, as if their envelopes had expired.
pub const MAX_QUEUED_PER_DEVICE: i64 = 10_000;

/// Total content bytes of `envs`, for the per-sender storage budget (`send_bytes_sender`).
pub fn content_bytes(envs: &[Envelope]) -> u32 {
    envs.iter().fold(0u32, |n, e| n.saturating_add(e.content.len().min(u32::MAX as usize) as u32))
}

/// Charges `bytes` of stored content to `sender` (`acct:<id>` or `ip:<address>`).
pub fn charge_sender(st: &AppState, sender: &str, bytes: u32) -> Result<(), ApiError> {
    st.rate_limit_n(&format!("send-bytes:{sender}"), st.limits.send_bytes_sender, bytes)
}

/// The (account, device) pairs among the destinations of `envs` whose queue holds
/// MAX_QUEUED_PER_DEVICE envelopes or more (one GROUP BY query per 500 devices, on the
/// (account_id, device_id) index).
pub async fn full_queues(
    tx: &mut Transaction<'_, MySql>,
    envs: &[Envelope],
) -> Result<HashSet<(String, i64)>, sqlx::Error> {
    let devices: BTreeSet<(&str, i64)> = envs
        .iter()
        .map(|e| (e.dest_account.as_str(), e.destination_device))
        .collect();
    let devices: Vec<(&str, i64)> = devices.into_iter().collect();
    let mut full = HashSet::new();
    for part in devices.chunks(500) {
        let sql = format!(
            "SELECT account_id, device_id FROM envelopes WHERE (account_id, device_id) IN ({})
             GROUP BY account_id, device_id HAVING COUNT(*) >= ?",
            vec!["(?, ?)"; part.len()].join(", ")
        );
        let mut q = sqlx::query(&sql);
        for (a, d) in part {
            q = q.bind(*a).bind(*d);
        }
        for r in q.bind(MAX_QUEUED_PER_DEVICE).fetch_all(&mut **tx).await? {
            full.insert((r.string("account_id"), r.i64("device_id")));
        }
    }
    Ok(full)
}

/// Drops the envelopes of `envs` whose destination queue is full; returns how many.
pub async fn drop_for_full_queues(
    tx: &mut Transaction<'_, MySql>,
    envs: &mut Vec<Envelope>,
) -> Result<usize, sqlx::Error> {
    let full = full_queues(tx, envs).await?;
    if full.is_empty() {
        return Ok(0);
    }
    let before = envs.len();
    envs.retain(|e| !full.contains(&(e.dest_account.clone(), e.destination_device)));
    Ok(before - envs.len())
}

/// Wire representation of a message envelope.
#[derive(Serialize, Clone, Debug)]
pub struct Envelope {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: i64,
    pub source_account: String,
    pub source_device: i64,
    pub destination_device: i64,
    pub group_id: Option<String>,
    pub timestamp: i64,
    pub server_timestamp: i64,
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    /// Destination account (not serialized; the recipient knows who it is).
    #[serde(skip)]
    pub dest_account: String,
    /// Not delivered after this (ms), when the sender gave it a lifetime of its own (not
    /// serialized).
    #[serde(skip)]
    pub expires_at: Option<i64>,
}

impl Envelope {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("envelope serializes")
    }
}

/// JSON body limit for a 1:1 send: one base64 content per device plus overhead.
pub fn max_send_body(st: &AppState) -> usize {
    let per_device = MAX_MESSAGE_CONTENT * 4 / 3 + 1024;
    (st.settings.get().max_devices as usize * per_device + (64 << 10)).max(MAX_JSON_BODY)
}

#[derive(Deserialize)]
pub struct OutgoingMessage {
    #[serde(default)]
    pub device_id: i64,
    #[serde(default)]
    pub registration_id: i64,
    #[serde(default, rename = "type")]
    pub kind: i64,
    #[serde(default, with = "b64")]
    pub content: Vec<u8>,
}

#[derive(Deserialize)]
pub struct SendRequest {
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub messages: Vec<OutgoingMessage>,
    /// Set by the caller's client on an incoming-call offer (the content stays encrypted):
    /// offline devices then get a high-priority call push carrying only this id (API 14).
    #[serde(default)]
    pub call_id: Option<String>,
    /// Set by the sender's client on call signalling that follows an offer (ICE candidates,
    /// answers...): stored and delivered like any message, but never announced by a push.
    /// The offer's own call push already woke the device; a "New message" alert for these
    /// would be wrong. Ignored on a call offer (`call_id`).
    #[serde(default)]
    pub no_push: bool,
    /// Set by the sender's client on a message sent without sound: the push for it, if any,
    /// makes none. Ignored on a call offer. Not stored and not passed on in the envelope (the recipient's app reads it in
    /// the encrypted content).
    #[serde(default)]
    pub quiet: bool,
    /// How long the message may wait for a device that is away, when that is less than the
    /// server's `message_ttl_days` (a story and what belongs to it, which nobody should get
    /// after a day). See [`envelope_expiry`].
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

/// Shortest lifetime a sender may give a message: below it, a message would be lost to a phone
/// that is out of reach for a moment.
pub const MIN_ENVELOPE_TTL_SECONDS: i64 = 3600;

/// When a message sent at `now` with this `ttl_seconds` stops being delivered; None: with the
/// server's own limit only, which applies in any case.
pub fn envelope_expiry(ttl_seconds: Option<i64>, now: i64) -> Result<Option<i64>, ApiError> {
    match ttl_seconds {
        None => Ok(None),
        Some(s) if s <= 0 => Err(bad_request("ttl_seconds must be a positive integer")),
        Some(s) => Ok(Some(now.saturating_add(s.max(MIN_ENVELOPE_TTL_SECONDS).saturating_mul(1000)))),
    }
}

pub fn validate_content(content: &[u8]) -> Result<(), ApiError> {
    if content.is_empty() {
        return Err(bad_request("content must not be empty"));
    }
    if content.len() > MAX_MESSAGE_CONTENT {
        return Err(too_large("content exceeds 256 KiB"));
    }
    Ok(())
}

pub fn validate_timestamp(ts: i64) -> Result<(), ApiError> {
    if ts <= 0 {
        return Err(bad_request(
            "timestamp must be a positive millisecond timestamp",
        ));
    }
    Ok(())
}

pub async fn send_message(
    State(st): State<AppState>,
    p: Principal,
    Path(account_id): Path<String>,
    body: Body,
) -> ApiResult {
    let sender = format!("acct:{}", p.account);
    send_messages(&st, Some(&p), &sender, &account_id, body).await
}

/// Stores and delivers a 1:1 message. `p` is None for sealed sender deliveries: the envelopes
/// then carry no source and must all be sealed. `sender` identifies the caller for the call
/// offer limits (`acct:<id>`, or `ip:<address>` for sealed sends).
pub async fn send_messages(
    st: &AppState,
    p: Option<&Principal>,
    sender: &str,
    account_id: &str,
    body: Body,
) -> ApiResult {
    let dest = path_uuid("account_id", account_id)?;
    let req: SendRequest = parse_json(body, max_send_body(st)).await?;
    validate_timestamp(req.timestamp)?;
    let wake = match req.call_id.as_deref() {
        None | Some("") => Wake::message(req.quiet),
        Some(id) if crate::push::valid_call_id(id) => Wake::Call { call_id: id.to_string() },
        Some(_) => return Err(bad_request("invalid call_id")),
    };
    if matches!(wake, Wake::Call { .. }) {
        // A call offer rings the callee's phones (high-priority / VoIP push): bound how often
        // one sender may ring anyone, and one destination in particular.
        st.rate_limit(&format!("call:{sender}"), st.limits.call_sender)?;
        st.rate_limit(&format!("call:{sender}:{dest}"), st.limits.call_pair)?;
    }
    if req.messages.len() as i64 > MAX_DEVICE_ID {
        return Err(bad_request("too many messages"));
    }
    let mut given: BTreeMap<i64, OutgoingMessage> = BTreeMap::new();
    for m in req.messages {
        if m.device_id < 1 || m.device_id > MAX_DEVICE_ID {
            return Err(bad_request("device_id must be in 1..127"));
        }
        if given.contains_key(&m.device_id) {
            return Err(bad_request(format!("duplicate device_id {}", m.device_id)));
        }
        if p.is_none() && m.kind != ENVELOPE_SEALED {
            return Err(bad_request("anonymous deliveries must be sealed"));
        }
        if p.is_some() && !valid_envelope_type(m.kind) {
            return Err(bad_request("invalid message type"));
        }
        validate_content(&m.content)?;
        given.insert(m.device_id, m);
    }

    // Online (not stored) sends are charged too: they are not stored, but every byte is still
    // written to the recipients' sockets.
    let bytes = given.values().fold(0u32, |n, m| n.saturating_add(m.content.len() as u32));
    charge_sender(st, sender, bytes)?;

    let server_ts = crate::now_millis();
    let expires_at = envelope_expiry(req.ttl_seconds, server_ts)?;
    let mut tx = st.db.begin().await?;
    // A shared lock on the destination account row serializes against device changes
    // (login, unlink, recovery lock it exclusively).
    let exists = sqlx::query!("SELECT id FROM accounts WHERE id = ? FOR SHARE", &dest)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(not_found("unknown account"));
    }
    let mut current = device_registrations(&mut tx, &dest).await?;
    if let Some(p) = p {
        if dest == p.account {
            current.remove(&p.device);
        }
    }
    let missing: Vec<i64> = current
        .keys()
        .filter(|d| !given.contains_key(d))
        .copied()
        .collect();
    let extra: Vec<i64> = given
        .keys()
        .filter(|d| !current.contains_key(d))
        .copied()
        .collect();
    if !missing.is_empty() || !extra.is_empty() {
        return Err(conflict("device list mismatch")
            .with("missing_devices", missing)
            .with("extra_devices", extra));
    }
    let stale: Vec<i64> = given
        .iter()
        .filter(|(d, m)| current[d] != m.registration_id)
        .map(|(d, _)| *d)
        .collect();
    if !stale.is_empty() {
        return Err(gone("stale registration ids").with("stale_devices", stale));
    }
    let envs: Vec<Envelope> = given
        .into_iter()
        .map(|(d, m)| Envelope {
            id: ids::new_uuid(),
            kind: m.kind,
            source_account: p.map(|p| p.account.clone()).unwrap_or_default(),
            source_device: p.map(|p| p.device).unwrap_or(0),
            destination_device: d,
            group_id: None,
            timestamp: req.timestamp,
            server_timestamp: server_ts,
            content: m.content,
            dest_account: dest.clone(),
            expires_at,
        })
        .collect();
    if !req.online {
        let full = full_queues(&mut tx, &envs).await?;
        if !full.is_empty() {
            let mut devices: Vec<i64> = full.iter().map(|(_, d)| *d).collect();
            devices.sort_unstable();
            return Err(queue_full("the recipient's message queue is full")
                .with("full_devices", devices));
        }
        insert_envelopes(&mut tx, &envs).await?;
    }
    tx.commit().await?;
    if let Wake::Call { call_id } = &wake {
        crate::metrics::call_started(call_id);
    }
    let push = !req.no_push || matches!(wake, Wake::Call { .. });
    deliver_wake(st, &envs, req.online, push.then_some(&wake));
    Ok(reply(
        StatusCode::OK,
        json!({"server_timestamp": server_ts}),
    ))
}

/// Pushes envelopes to connected devices after they were stored (or, for ephemeral messages,
/// instead of storing them). A stored envelope for a device without an open socket schedules a
/// mobile push (asynchronous, coalesced); one written to a socket that does not acknowledge
/// it in time does too. Ephemeral envelopes never do, and neither do envelopes between the
/// devices of one account (copies of what we sent from another device, read/settings syncs):
/// they would show "New message" on the phone for a message we wrote ourselves. The device
/// fetches them at its next connection.
pub fn deliver(st: &AppState, envs: &[Envelope], ephemeral: bool) {
    deliver_wake(st, envs, ephemeral, Some(&Wake::Message))
}

/// [`deliver`] announcing `wake` (a call offer, a message without sound) in the pushes; no push at all when None.
pub fn deliver_wake(st: &AppState, envs: &[Envelope], ephemeral: bool, wake: Option<&Wake>) {
    crate::metrics::bump(crate::metrics::ENVELOPES_SENT, envs.len() as i64);
    for e in envs {
        let j = e.to_json();
        if ephemeral {
            st.hub
                .send_ephemeral(&e.dest_account, e.destination_device, &j);
            continue;
        }
        let own_sync = !e.source_account.is_empty() && e.source_account == e.dest_account;
        if own_sync {
            st.hub.send_envelope(&e.dest_account, e.destination_device, &e.id, &j);
            continue;
        }
        let written = st
            .hub
            .send_envelope(&e.dest_account, e.destination_device, &e.id, &j);
        let Some(wake) = wake else { continue };
        if written {
            st.push
                .notify_unless_acked(&e.dest_account, e.destination_device, &e.id, wake.clone());
        } else {
            st.push.notify(&e.dest_account, e.destination_device, wake.clone());
        }
    }
}

/// device_id -> registration_id of an account.
pub async fn device_registrations(
    tx: &mut Transaction<'_, MySql>,
    account: &str,
) -> Result<BTreeMap<i64, i64>, sqlx::Error> {
    let rows = sqlx::query!("SELECT device_id AS `device_id: i64`, registration_id AS `registration_id: i64` FROM devices WHERE account_id = ?", account)
        .fetch_all(&mut **tx)
        .await?;
    Ok(rows
        .iter()
        .map(|r| (r.device_id, r.registration_id))
        .collect())
}

pub async fn insert_envelopes(
    tx: &mut Transaction<'_, MySql>,
    envs: &[Envelope],
) -> Result<(), sqlx::Error> {
    for batch in envs.chunks(ENVELOPE_INSERT_BATCH) {
        let mut sql = String::from(
            "INSERT INTO envelopes (id, account_id, device_id, type, source_account, source_device,
             group_id, client_timestamp, server_timestamp, content, expires_at) VALUES ",
        );
        sql.push_str(&vec!["(?,?,?,?,?,?,?,?,?,?,?)"; batch.len()].join(","));
        let mut q = sqlx::query(&sql);
        for e in batch {
            q = q
                .bind(&e.id)
                .bind(&e.dest_account)
                .bind(e.destination_device)
                .bind(e.kind)
                .bind(&e.source_account)
                .bind(e.source_device)
                .bind(&e.group_id)
                .bind(e.timestamp)
                .bind(e.server_timestamp)
                .bind(&e.content)
                .bind(e.expires_at);
        }
        q.execute(&mut **tx).await?;
    }
    Ok(())
}

/// Up to `limit` queued envelopes of a device with seq > `after_seq`, as (seq, envelope).
pub async fn fetch_envelopes(
    db: &MySqlPool,
    account: &str,
    device: i64,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<(i64, Envelope)>, sqlx::Error> {
    // Those past the lifetime their sender gave them are left for jobs.rs to remove.
    let rows = sqlx::query(
        "SELECT seq, id, type, source_account, source_device, group_id, client_timestamp, server_timestamp, content, expires_at
         FROM envelopes WHERE account_id = ? AND device_id = ? AND seq > ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY seq LIMIT ?",
    )
    .bind(account)
    .bind(device)
    .bind(after_seq)
    .bind(crate::now_millis())
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.i64("seq"),
                Envelope {
                    id: r.string("id"),
                    kind: r.i64("type"),
                    source_account: r.string("source_account"),
                    source_device: r.i64("source_device"),
                    destination_device: device,
                    group_id: r.opt_string("group_id"),
                    timestamp: r.i64("client_timestamp"),
                    server_timestamp: r.i64("server_timestamp"),
                    content: r.bytes("content"),
                    dest_account: account.to_string(),
                    expires_at: r.opt_i64("expires_at"),
                },
            )
        })
        .collect())
}

pub async fn fetch_messages(
    State(st): State<AppState>,
    p: Principal,
    RawQuery(q): RawQuery,
) -> ApiResult {
    let limit = query_int(
        q.as_deref(),
        "limit",
        DEFAULT_FETCH_LIMIT,
        1,
        MAX_FETCH_LIMIT,
    )?;
    let mut envs: Vec<Envelope> = fetch_envelopes(&st.db, &p.account, p.device, 0, limit + 1)
        .await?
        .into_iter()
        .map(|(_, e)| e)
        .collect();
    let more = envs.len() as i64 > limit;
    envs.truncate(limit as usize);
    Ok(reply(
        StatusCode::OK,
        json!({"envelopes": envs, "more": more}),
    ))
}

pub async fn ack_message(
    State(st): State<AppState>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult {
    let id = ids::normalize_uuid(&id).ok_or_else(|| bad_request("id must be a UUID"))?;
    // Idempotent: an unknown or already acknowledged id is not an error.
    sqlx::query!("DELETE FROM envelopes WHERE id = ? AND account_id = ? AND device_id = ?", &id, &p.account, p.device)
        .execute(&st.db)
        .await?;
    Ok(no_content())
}

/// Daily activity totals (admin statistics): an account is counted the first time it connects
/// in a day, in total and, with a GeoIP database, for the country it connects from. The
/// country goes into that day's total only, also split by the system of the device that
/// connected (`sys:<CC>:<system>`); the account keeps just the day it was counted.
async fn count_active(st: &AppState, account: &str, device: i64, country: Option<crate::geoip::Country>) {
    let today = crate::metrics::day_of(crate::now_millis());
    let first = sqlx::query("UPDATE accounts SET stats_day = ? WHERE id = ? AND (stats_day IS NULL OR stats_day < ?)")
        .bind(today)
        .bind(account)
        .bind(today)
        .execute(&st.db)
        .await;
    match first {
        Ok(r) if r.rows_affected() == 1 => {
            crate::metrics::bump(crate::metrics::ACTIVE_ACCOUNTS, 1);
            if let Some(country) = country {
                crate::metrics::bump_country(crate::metrics::COUNTRY_ACTIVE, country);
                match sqlx::query("SELECT platform, os FROM devices WHERE account_id = ? AND device_id = ?").bind(account).bind(device).fetch_optional(&st.db).await {
                    Ok(Some(d)) => {
                        let system = crate::metrics::system_of(&d.string("platform"), d.opt_string("os").as_deref());
                        crate::metrics::bump_country_system(country, system);
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "count active system failed"),
                }
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "count active account failed"),
    }
}

/// Upgrades an authenticated request to the delivery socket.
pub async fn websocket(
    State(st): State<AppState>,
    p: Principal,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    RawQuery(query): RawQuery,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    // `?active=0`: the user is away from this device (idle desktop, app in the background); it
    // connects without showing the account online. Older clients send nothing: active.
    let active = !query.as_deref().unwrap_or("").split('&').any(|kv| kv == "active=0");
    // Same order as Go: account lookup first, then the upgrade.
    let privacy = match sqlx::query!("SELECT privacy_last_seen AS `privacy_last_seen: String` FROM accounts WHERE id = ?", &p.account)
        .fetch_optional(&st.db)
        .await
    {
        Ok(Some(r)) => r.privacy_last_seen,
        Ok(None) => return unauthorized("account not found").into_response(),
        Err(e) => return ApiError::from(e).into_response(),
    };
    let ws = match ws {
        Ok(ws) => ws,
        // Like coder/websocket: a request that is not a WebSocket handshake gets 426.
        Err(e) => return (StatusCode::UPGRADE_REQUIRED, e.body_text()).into_response(),
    };
    // `?os=windows|macos|linux`: which system a desktop app runs on, for the admin statistics
    // per platform. Kept on the device as that one word; anything else is ignored.
    if let Some(os) = crate::validate::desktop_os_param(query.as_deref().unwrap_or("")) {
        let r = sqlx::query("UPDATE devices SET os = ? WHERE account_id = ? AND device_id = ? AND platform = 'desktop' AND (os IS NULL OR os <> ?)")
            .bind(os)
            .bind(&p.account)
            .bind(p.device)
            .bind(os)
            .execute(&st.db)
            .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "store device os failed");
        }
    }
    // After the system was stored: the day's totals name it.
    count_active(&st, &p.account, p.device, st.client_country(&headers, peer)).await;
    let hub = st.hub.clone();
    // The library's read buffer is 128 KiB by default, taken whole for every socket when it
    // opens: 10 000 people connected held 1.4 GiB for it alone. What a client writes here is
    // small (acknowledgements, pings, presence); a larger frame is read in several steps.
    ws.max_message_size(256 << 10)
        .read_buffer_size(4 << 10)
        .on_upgrade(move |socket| hub.serve(socket, p.account, p.device, p.token_hash, privacy == "nobody", active))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(content: Vec<u8>) -> Envelope {
        Envelope {
            id: "e1".into(),
            kind: ENVELOPE_WHISPER,
            source_account: "src".into(),
            source_device: 1,
            destination_device: 2,
            group_id: None,
            timestamp: 10,
            server_timestamp: 20,
            content,
            dest_account: "dest".into(),
            expires_at: Some(30),
        }
    }

    #[test]
    fn envelope_types() {
        for t in [ENVELOPE_WHISPER, ENVELOPE_PREKEY, ENVELOPE_SENDER_KEY, ENVELOPE_PLAINTEXT] {
            assert!(valid_envelope_type(t), "{t}");
        }
        // Sealed envelopes only come in through the sealed-sender endpoint.
        for t in [ENVELOPE_SEALED, -1, 0, 1, 4, 5, 9, i64::MAX] {
            assert!(!valid_envelope_type(t), "{t}");
        }
    }

    #[test]
    fn content_limits() {
        assert_eq!(validate_content(&[]).unwrap_err().status, StatusCode::BAD_REQUEST);
        assert!(validate_content(&[0]).is_ok());
        assert!(validate_content(&vec![0; MAX_MESSAGE_CONTENT]).is_ok());
        assert_eq!(
            validate_content(&vec![0; MAX_MESSAGE_CONTENT + 1]).unwrap_err().status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[test]
    fn timestamps_must_be_positive() {
        assert!(validate_timestamp(1).is_ok());
        assert!(validate_timestamp(0).is_err());
        assert!(validate_timestamp(-5).is_err());
    }

    #[test]
    fn lifetimes_of_messages() {
        assert_eq!(envelope_expiry(None, 1_000).unwrap(), None);
        assert_eq!(envelope_expiry(Some(86_400), 1_000).unwrap(), Some(86_401_000));
        assert_eq!(envelope_expiry(Some(1), 1_000).unwrap(), Some(3_601_000), "never under an hour");
        assert_eq!(envelope_expiry(Some(i64::MAX), 1_000).unwrap(), Some(i64::MAX));
        assert!(envelope_expiry(Some(0), 1_000).is_err());
        assert!(envelope_expiry(Some(-5), 1_000).is_err());
        // Older apps do not send it.
        let r: SendRequest = serde_json::from_str(r#"{"timestamp":1,"messages":[]}"#).unwrap();
        assert_eq!(r.ttl_seconds, None);
    }

    #[test]
    fn content_bytes_adds_up() {
        assert_eq!(content_bytes(&[]), 0);
        assert_eq!(content_bytes(&[envelope(vec![0; 3]), envelope(vec![0; 40])]), 43);
    }

    #[test]
    fn envelope_wire_format() {
        let v: serde_json::Value = serde_json::from_str(&envelope(vec![1, 2, 3]).to_json()).unwrap();
        assert_eq!(
            v,
            json!({
                "id": "e1", "type": 2, "source_account": "src", "source_device": 1,
                "destination_device": 2, "group_id": null, "timestamp": 10,
                "server_timestamp": 20, "content": "AQID"
            })
        );
        assert!(v.get("expires_at").is_none());
        // The destination account stays on the server.
        assert!(v.get("dest_account").is_none());
    }
}
