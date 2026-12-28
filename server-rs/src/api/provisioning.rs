//! Device linking by QR code (API section 13).
//!
//! Sessions are short-lived (5 minutes) and kept in memory: the server runs as a single
//! instance, and losing them on restart only means the user scans again.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, Path, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::accounts::create_device;
use super::{no_content, reply};
use crate::auth::Principal;
use crate::error::{
    bad_request, conflict, internal_from, not_found, rate_limited, unauthorized, ApiError,
    ApiResult,
};
use crate::ids;
use crate::state::AppState;
use crate::validate::{b64, parse_json, DeviceInfo, MAX_JSON_BODY};

const PROVISIONING_TTL_MS: i64 = 5 * 60 * 1000;
const MAX_PROVISIONING_BODY: usize = 8 << 10;
const MAX_LINK_PAYLOAD: usize = 4 << 10;
/// Sessions live in memory: cap them so unauthenticated requests cannot exhaust it.
const MAX_PROVISIONING_SESSIONS: usize = 10000;
/// Sessions of new devices (mode "new", which need no account) at most: the rest is kept for
/// those a logged-in device opens.
const MAX_NEW_SESSIONS: usize = 8000;
/// A new device asks for the state of its session every few seconds. When there is no room, the
/// sessions nobody asked for in this long make it.
const ABANDONED_AFTER_MS: i64 = 60 * 1000;

struct Session {
    mode: String,  // "new" | "existing"
    state: String, // waiting | claimed | approved | done
    device_name: String,
    /// Creating account (mode existing) or approving account.
    account: String,
    /// Poll keys (sha256) of the two sides.
    creator_key: Vec<u8>,
    /// The new device's key (== creator_key for mode new).
    new_key: Option<Vec<u8>>,
    payload: Option<Vec<u8>>,
    /// The device that approved the link (None until approved). Its unlinking withdraws the
    /// payload it handed over, not only the link token.
    approver_device: Option<i64>,
    link_token: String,
    expires_at: i64,
    /// When it was created or last polled.
    seen_at: i64,
}

impl Session {
    fn view(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("mode".into(), json!(self.mode));
        m.insert("state".into(), json!(self.state));
        m.insert(
            "device_name".into(),
            if self.device_name.is_empty() {
                Value::Null
            } else {
                json!(self.device_name)
            },
        );
        m.insert("expires_at".into(), json!(self.expires_at));
        m
    }
}

struct LinkToken {
    account: String,
    /// The device that approved the link and the hash of its bearer token at that time (device
    /// ids are reused, so the id alone would not identify it). The link is only honoured while
    /// that device still exists: a grant to add a device must not outlive its issuer.
    approver_device: i64,
    approver_token_hash: Vec<u8>,
    expires_at: i64,
}

#[derive(Default)]
struct Sessions {
    sessions: HashMap<String, Session>,
    /// hex(sha256(token)) -> account
    tokens: HashMap<String, LinkToken>,
}

impl Sessions {
    /// A live session (None if unknown or expired).
    fn get(&mut self, id: &str) -> Option<&mut Session> {
        if self
            .sessions
            .get(id)
            .is_some_and(|s| crate::now_millis() > s.expires_at)
        {
            self.sessions.remove(id);
        }
        self.sessions.get_mut(id)
    }

    /// Adds a session, unless there is no room for one of its mode.
    fn insert(&mut self, id: String, sess: Session, now: i64) -> bool {
        if !self.has_room(&sess.mode) {
            self.cleanup();
            if !self.has_room(&sess.mode) {
                self.sessions.retain(|_, s| !(s.mode == "new" && s.state == "waiting" && now - s.seen_at > ABANDONED_AFTER_MS));
            }
            if !self.has_room(&sess.mode) {
                return false;
            }
        }
        self.sessions.insert(id, sess);
        true
    }

    fn has_room(&self, mode: &str) -> bool {
        self.sessions.len() < MAX_PROVISIONING_SESSIONS
            // Counted only when there may be too many.
            && (mode != "new" || self.sessions.len() < MAX_NEW_SESSIONS || self.sessions.values().filter(|s| s.mode == "new").count() < MAX_NEW_SESSIONS)
    }

    fn cleanup(&mut self) {
        let now = crate::now_millis();
        self.sessions.retain(|_, s| now <= s.expires_at);
        self.tokens.retain(|_, t| now <= t.expires_at);
    }
}

/// In-memory device-linking sessions and link tokens.
#[derive(Default)]
pub struct ProvisioningStore {
    inner: Mutex<Sessions>,
}

impl ProvisioningStore {
    /// Drops expired sessions and tokens.
    pub fn cleanup(&self) {
        self.inner.lock().unwrap().cleanup();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Sessions> {
        self.inner.lock().unwrap()
    }

    /// Drops the pending device-linking grants of an account: every one (`device` None: account
    /// recovery, deletion or forced logout, where all devices go) or those approved by one
    /// device (unlinked). The approved sessions go too: they hold the payload with the
    /// account's keys, which the new device's poll would otherwise still hand out.
    /// link_device checks the approving device again, so for the tokens this only shortens
    /// the window.
    pub fn revoke(&self, account: &str, device: Option<i64>) {
        let mut ps = self.lock();
        ps.tokens.retain(|_, t| t.account != account || device.is_some_and(|d| d != t.approver_device));
        ps.sessions.retain(|_, s| {
            let by_removed = device.is_none() || s.approver_device == device;
            !(s.account == account && s.state == "approved" && by_removed)
        });
    }
}

fn random_b64(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(ids::random_bytes(n))
}

fn hash_key(k: &str) -> Vec<u8> {
    Sha256::digest(k.as_bytes()).to_vec()
}

fn valid_device_name(n: &str) -> Result<String, ApiError> {
    let n = n.trim();
    if n.is_empty() || n.chars().count() > 64 {
        return Err(bad_request("device_name must be 1-64 characters"));
    }
    Ok(n.to_string())
}

fn session_not_found() -> ApiError {
    not_found("link session not found or expired")
}

#[derive(Deserialize)]
struct CreateRequest {
    #[serde(default)]
    mode: String,
    #[serde(default)]
    device_name: String,
}

/// POST /v1/provisioning. Mode "existing" requires authentication, mode "new" does not.
pub async fn create(State(st): State<AppState>, req: Request) -> ApiResult {
    let (mut parts, body) = req.into_parts();
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .ok_or_else(|| internal_from("provisioning", "missing peer address"))?;
    st.rate_limit(
        &format!("provision:ip:{}", st.client_ip(&parts.headers, peer)),
        st.limits.login_ip,
    )?;
    let req: CreateRequest = parse_json(body, MAX_PROVISIONING_BODY).await?;
    let (account, name) = match req.mode.as_str() {
        "new" => (String::new(), valid_device_name(&req.device_name)?),
        "existing" => (
            Principal::from_request_parts(&mut parts, &st)
                .await?
                .account,
            String::new(),
        ),
        _ => return Err(bad_request("mode must be new or existing")),
    };
    let poll_key = random_b64(32);
    let creator_key = hash_key(&poll_key);
    let now = crate::now_millis();
    let sess = Session {
        mode: req.mode.clone(),
        state: "waiting".into(),
        device_name: name,
        account,
        new_key: (req.mode == "new").then(|| creator_key.clone()),
        creator_key,
        payload: None,
        approver_device: None,
        link_token: String::new(),
        expires_at: now + PROVISIONING_TTL_MS,
        seen_at: now,
    };
    let id = hex::encode(ids::random_bytes(16));
    let expires_at = sess.expires_at;
    if !st.prov.lock().insert(id.clone(), sess, now) {
        return Err(rate_limited(Duration::from_secs(60)));
    }
    Ok(reply(
        StatusCode::OK,
        json!({"id": id, "poll_key": poll_key, "expires_at": expires_at}),
    ))
}

#[derive(Deserialize)]
struct ClaimRequest {
    #[serde(default)]
    device_name: String,
}

pub async fn claim(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("provision:ip:{}", st.client_ip(&headers, peer)),
        st.limits.login_ip,
    )?;
    let req: ClaimRequest = parse_json(body, MAX_PROVISIONING_BODY).await?;
    let name = valid_device_name(&req.device_name)?;
    let mut ps = st.prov.lock();
    let sess = ps.get(&id).ok_or_else(session_not_found)?;
    if sess.mode != "existing" || sess.state != "waiting" {
        return Err(conflict("link session cannot be claimed"));
    }
    let poll_key = random_b64(32);
    sess.new_key = Some(hash_key(&poll_key));
    sess.device_name = name;
    sess.state = "claimed".into();
    Ok(reply(StatusCode::OK, json!({"poll_key": poll_key})))
}

pub async fn get_session(
    State(st): State<AppState>,
    p: Principal,
    Path(id): Path<String>,
) -> ApiResult {
    let mut ps = st.prov.lock();
    match ps.get(&id) {
        Some(sess) if !(sess.mode == "existing" && sess.account != p.account) => {
            Ok(reply(StatusCode::OK, sess.view()))
        }
        _ => Err(session_not_found()),
    }
}

pub async fn poll(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> ApiResult {
    st.rate_limit(
        &format!("provision-poll:ip:{}", st.client_ip(&headers, peer)),
        st.limits.provision_poll_ip,
    )?;
    let key = q
        .and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "key")
                .map(|(_, v)| v.into_owned())
        })
        .unwrap_or_default();
    let mut ps = st.prov.lock();
    let sess = ps.get(&id).ok_or_else(session_not_found)?;
    if key.is_empty() {
        return Err(session_not_found());
    }
    let h = hash_key(&key);
    let is_new = sess
        .new_key
        .as_ref()
        .is_some_and(|k| bool::from(h.as_slice().ct_eq(k)));
    let is_creator = bool::from(h.as_slice().ct_eq(&sess.creator_key));
    if !is_new && !is_creator {
        return Err(session_not_found());
    }
    sess.seen_at = crate::now_millis();
    let mut out = sess.view();
    if is_new && sess.state == "approved" {
        let payload = sess.payload.take();
        out.insert(
            "payload".into(),
            payload
                .map(|p| Value::String(b64::encode(&p)))
                .unwrap_or(Value::Null),
        );
        out.insert(
            "link_token".into(),
            json!(std::mem::take(&mut sess.link_token)),
        );
        sess.state = "done".into();
    }
    Ok(reply(StatusCode::OK, out))
}

#[derive(Deserialize)]
struct ApproveRequest {
    #[serde(default, with = "b64")]
    payload: Vec<u8>,
}

pub async fn approve(
    State(st): State<AppState>,
    p: Principal,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult {
    let req: ApproveRequest = parse_json(body, MAX_PROVISIONING_BODY).await?;
    if req.payload.is_empty() || req.payload.len() > MAX_LINK_PAYLOAD {
        return Err(bad_request("payload must be 1-4096 bytes"));
    }
    // The approving device as it is now: link_device requires it to be unchanged.
    let approver_token_hash: Vec<u8> =
        sqlx::query_scalar("SELECT token_hash FROM devices WHERE account_id = ? AND device_id = ?")
            .bind(&p.account)
            .bind(p.device)
            .fetch_optional(&st.db)
            .await?
            .ok_or_else(|| unauthorized("missing or invalid token"))?;
    let mut ps = st.prov.lock();
    let token = random_b64(32);
    {
        let sess = match ps.get(&id) {
            Some(s) if !(s.mode == "existing" && s.account != p.account) => s,
            _ => return Err(session_not_found()),
        };
        let ready = (sess.mode == "new" && sess.state == "waiting")
            || (sess.mode == "existing" && sess.state == "claimed");
        if !ready {
            return Err(conflict("link session is not waiting for approval"));
        }
        sess.account = p.account.clone();
        sess.payload = Some(req.payload);
        sess.approver_device = Some(p.device);
        sess.link_token = token.clone();
        sess.state = "approved".into();
    }
    ps.tokens.insert(
        hex::encode(hash_key(&token)),
        LinkToken {
            account: p.account.clone(),
            approver_device: p.device,
            approver_token_hash,
            expires_at: crate::now_millis() + PROVISIONING_TTL_MS,
        },
    );
    Ok(no_content())
}

#[derive(Deserialize)]
struct LinkRequest {
    #[serde(default)]
    link_token: String,
    #[serde(default)]
    device: Option<DeviceInfo>,
}

/// POST /v1/auth/link body (keys in Go's sorted map order).
#[derive(Serialize)]
struct LinkResponse {
    account_id: String,
    device_id: i64,
    #[serde(with = "b64")]
    identity_key: Vec<u8>,
    kdf: Box<RawValue>,
    number: String,
    token: String,
    #[serde(with = "b64")]
    wrapped_account_key: Vec<u8>,
}

pub async fn link_device(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("login:ip:{}", st.client_ip(&headers, peer)),
        st.limits.login_ip,
    )?;
    let req: LinkRequest = parse_json(body, MAX_JSON_BODY).await?;
    let device = DeviceInfo::validate(req.device.as_ref())?;
    let key = hex::encode(hash_key(&req.link_token));
    let tok = st.prov.lock().tokens.remove(&key); // single use
    let tok = match tok {
        Some(t) if crate::now_millis() <= t.expires_at && !req.link_token.is_empty() => t,
        _ => return Err(unauthorized("invalid or expired link token")),
    };
    let account = tok.account.clone();

    // Retry only the transaction: the link token is already consumed (single use).
    let (row, device_id, token) = crate::db::retry_tx(|| async {
        let mut tx = st.db.begin().await?;
        let row = sqlx::query!("SELECT number AS `number: String`, wrapped_account_key, identity_key, kdf AS `kdf: String` FROM accounts WHERE id = ? FOR UPDATE", &account)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else {
            return Err(unauthorized("account no longer exists"));
        };
        // The device that approved this link was unlinked, or the account was recovered, in the
        // meantime: its approval is void (checked under the account lock, so a removal cannot
        // slip in between).
        let approver: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT token_hash FROM devices WHERE account_id = ? AND device_id = ? AND token_hash = ?")
                .bind(&account)
                .bind(tok.approver_device)
                .bind(&tok.approver_token_hash)
                .fetch_optional(&mut *tx)
                .await?;
        if approver.is_none() {
            return Err(unauthorized("invalid or expired link token"));
        }
        let (device_id, token) = create_device(&st, &mut tx, &account, device).await?;
        tx.commit().await?;
        Ok((row, device_id, token))
    })
    .await?;
    st.hub
        .send_event(&account, device_id, &json!({"kind": "devices_changed"}));
    let kdf = RawValue::from_string(row.kdf)
        .map_err(|e| internal_from("invalid stored kdf", e))?;
    Ok(reply(
        StatusCode::OK,
        LinkResponse {
            account_id: account,
            device_id,
            identity_key: row.identity_key,
            kdf,
            number: row.number,
            token,
            wrapped_account_key: row.wrapped_account_key,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(account: &str, device: i64) -> LinkToken {
        LinkToken {
            account: account.into(),
            approver_device: device,
            approver_token_hash: vec![device as u8; 32],
            expires_at: crate::now_millis() + PROVISIONING_TTL_MS,
        }
    }

    fn approved(account: &str) -> Session {
        Session {
            mode: "new".into(),
            state: "approved".into(),
            device_name: String::new(),
            account: account.into(),
            creator_key: Vec::new(),
            new_key: None,
            payload: None,
            approver_device: None,
            seen_at: 0,
            link_token: String::new(),
            expires_at: crate::now_millis() + PROVISIONING_TTL_MS,
        }
    }

    /// A link approved by a device does not outlive it: unlinking the device drops its links,
    /// recovery drops every link of the account, and other accounts are never touched.
    #[test]
    fn revoke_drops_the_grants_of_removed_devices() {
        let store = ProvisioningStore::default();
        {
            let mut ps = store.lock();
            ps.tokens.insert("a1".into(), token("acct-a", 1));
            ps.tokens.insert("a2".into(), token("acct-a", 2));
            ps.tokens.insert("b1".into(), token("acct-b", 1));
            ps.sessions.insert("sa".into(), approved("acct-a"));
            ps.sessions.insert("sb".into(), approved("acct-b"));
        }
        store.revoke("acct-a", Some(2));
        {
            let ps = store.lock();
            let mut left: Vec<_> = ps.tokens.keys().cloned().collect();
            left.sort();
            assert_eq!(left, ["a1", "b1"]);
            assert_eq!(ps.sessions.len(), 2);
        }
        store.revoke("acct-a", None);
        let ps = store.lock();
        assert_eq!(ps.tokens.keys().collect::<Vec<_>>(), ["b1"]);
        assert_eq!(ps.sessions.keys().collect::<Vec<_>>(), ["sb"]);
    }

    /// The payload with the account's keys is withdrawn with the device that handed it over.
    #[test]
    fn revoke_drops_the_sessions_a_removed_device_approved() {
        let store = ProvisioningStore::default();
        let by = |account: &str, device: i64| Session {
            approver_device: Some(device),
            payload: Some(vec![1, 2, 3]),
            ..approved(account)
        };
        {
            let mut ps = store.lock();
            ps.sessions.insert("a1".into(), by("acct-a", 1));
            ps.sessions.insert("a2".into(), by("acct-a", 2));
            ps.sessions.insert("b2".into(), by("acct-b", 2));
            // Not approved yet: nothing to withdraw.
            ps.sessions.insert("w".into(), Session { state: "waiting".into(), ..approved("acct-a") });
        }
        store.revoke("acct-a", Some(2));
        {
            let ps = store.lock();
            let mut left: Vec<_> = ps.sessions.keys().cloned().collect();
            left.sort();
            assert_eq!(left, ["a1", "b2", "w"]);
        }
        store.revoke("acct-a", None);
        let ps = store.lock();
        let mut left: Vec<_> = ps.sessions.keys().cloned().collect();
        left.sort();
        assert_eq!(left, ["b2", "w"]);
    }
}

#[cfg(test)]
mod room_tests {
    use super::*;

    fn session(mode: &str, state: &str, seen_at: i64) -> Session {
        Session {
            mode: mode.into(),
            state: state.into(),
            device_name: String::new(),
            account: String::new(),
            creator_key: Vec::new(),
            new_key: None,
            payload: None,
            approver_device: None,
            link_token: String::new(),
            expires_at: crate::now_millis() + PROVISIONING_TTL_MS,
            seen_at,
        }
    }

    #[test]
    fn abandoned_sessions_make_room_and_new_devices_do_not_take_it_all() {
        let now = crate::now_millis();
        let mut ps = Sessions::default();
        for i in 0..MAX_NEW_SESSIONS {
            assert!(ps.insert(format!("n{i}"), session("new", "waiting", now), now));
        }
        // All of them are being polled: no room for one more, but for a logged-in device.
        assert!(!ps.insert("late".into(), session("new", "waiting", now), now));
        assert!(ps.insert("mine".into(), session("existing", "waiting", now), now));
        // One that was approved stays, those nobody asks for go.
        ps.sessions.get_mut("n0").unwrap().state = "approved".into();
        ps.sessions.get_mut("n1").unwrap().seen_at = now + ABANDONED_AFTER_MS;
        let later = now + ABANDONED_AFTER_MS + 1;
        assert!(ps.insert("late".into(), session("new", "waiting", later), later));
        let mut left: Vec<&str> = ps.sessions.keys().map(String::as_str).collect();
        left.sort();
        assert_eq!(left, ["late", "mine", "n0", "n1"]);
    }
}
