//! Notifications of the admin app (docs/ADMIN-API.md, "Notifications"): an administrator turns
//! on the kinds of events to be told about, for each phone, and the server sends an ordinary
//! APNs alert when one happens.
//!
//! A push says which kind of event it was and nothing else (for new accounts, how many): no
//! account, no name, no text. The words are in the app; what happened is shown by the app,
//! after it was unlocked.
//!
//! Whatever causes an event only puts it in a queue ([`Handle::event`], never waits). One task
//! ([`Worker`]) takes them from there, holds back kinds that repeat too fast, and looks once a
//! minute at what has no moment of its own: the hourly number of new accounts, the abuse
//! limits that were reached and the troubles of the server.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::MySqlPool;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use super::{json_body, AdminKey};
use crate::api::{no_content, reply};
use crate::db::RowExt;
use crate::error::{bad_request, conflict, not_found, ApiError, ApiResult};
use crate::metrics;
use crate::push::apns::Apns;
use crate::push::{token_hash, PushError, MAX_VOIP_TOKEN_LEN};
use crate::state::AppState;

/// The random id an installation of the admin app made for itself. Not covered by the signature
/// and not an authorization: it only tells the devices of one admin key apart.
pub const HEADER_DEVICE: &str = "x-admin-device";

const QUEUE_SIZE: usize = 256;
const SEND_TIMEOUT: Duration = Duration::from_secs(90);
const TICK: Duration = Duration::from_secs(60);
const HOUR_MS: i64 = 3_600_000;
/// The same trouble of the server is told at most this often.
const HEALTH_EVERY_MS: i64 = 6 * HOUR_MS;
/// How often at most the last use of a device is written.
const SEEN_EVERY: Duration = Duration::from_secs(3600);
/// A device not used for this long is forgotten: it is a new one when it comes back.
const DEVICE_KEEP_MS: i64 = 90 * 86_400_000;
/// Failures in a row that make a trouble.
const PUSH_FAILURES_IN_A_ROW: u32 = 10;
const SMS_FAILURES_IN_A_ROW: u32 = 3;
/// Free space below this share (in percent) of the disk is a trouble.
const LOW_DISK_PERCENT: u64 = 10;

/// What an administrator can be told about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Someone reported an account.
    Report,
    /// Accounts were created in the last hour.
    Signup,
    /// A limit that only abuse reaches was reached (metrics::ABUSE_BUCKETS), or the server made
    /// registration harder because of a surge (adaptive_pow.rs).
    Abuse,
    /// An admin key was used from a device it was not used from before.
    AdminLogin,
    /// The server has a trouble (`Worker::troubles`).
    Health,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Report, Kind::Signup, Kind::Abuse, Kind::AdminLogin, Kind::Health];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Report => "report",
            Kind::Signup => "signup",
            Kind::Abuse => "abuse",
            Kind::AdminLogin => "admin_login",
            Kind::Health => "health",
        }
    }

    fn parse(name: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == name)
    }

    /// The text, as a key of the app's Localizable.strings.
    fn loc_key(self) -> &'static str {
        match self {
            Kind::Report => "ADMIN_PUSH_REPORT",
            Kind::Signup => "ADMIN_PUSH_SIGNUP",
            Kind::Abuse => "ADMIN_PUSH_ABUSE",
            Kind::AdminLogin => "ADMIN_PUSH_ADMIN_LOGIN",
            Kind::Health => "ADMIN_PUSH_HEALTH",
        }
    }

    /// Two pushes of the kind are at least this far apart. Events in between are told together,
    /// by one push at the end of it.
    fn interval(self) -> Duration {
        match self {
            Kind::Report | Kind::AdminLogin => Duration::from_secs(60),
            Kind::Abuse => Duration::from_secs(3600),
            // Paced by the database: `signup_hour` and `admin_push_marks`.
            Kind::Signup | Kind::Health => Duration::ZERO,
        }
    }
}

/// The whole payload. `count`: for new accounts only.
fn payload(kind: Kind, count: Option<i64>) -> String {
    let mut alert = json!({"loc-key": kind.loc_key()});
    if let Some(n) = count {
        alert["loc-args"] = json!([n.to_string()]);
    }
    json!({"aps": {"alert": alert, "sound": "default"}, "event": kind.name()}).to_string()
}

// --- sending -------------------------------------------------------------------------------

/// The two APNs services: a phone with a development build has a token of the sandbox.
pub struct Sender {
    pub production: Apns,
    pub sandbox: Apns,
}

const PRODUCTION: &str = "production";
const SANDBOX: &str = "sandbox";
const PLATFORM_IOS: &str = "ios";

enum Msg {
    Event(Kind),
    Seen { key: String, device: [u8; 32] },
}

/// What the rest of the server holds.
pub struct Handle {
    tx: mpsc::Sender<Msg>,
    available: bool,
}

impl Handle {
    /// Tells the administrators who asked for it. Never waits and never fails.
    pub fn event(&self, kind: Kind) {
        if self.available && self.tx.try_send(Msg::Event(kind)).is_err() {
            debug!(kind = kind.name(), "admin push queue closed or full, dropping event");
        }
    }

    /// A signed request came from `device` of the admin `key`. Never waits.
    pub fn seen(&self, key: &str, device: [u8; 32]) {
        let _ = self.tx.try_send(Msg::Seen { key: key.to_string(), device });
    }
}

/// `keys`: the fingerprints of the configured admin keys; nobody else is told anything.
/// Without a `sender` (no APNs key) no push is sent, but the devices are still remembered.
pub fn new(db: MySqlPool, sender: Option<Sender>, keys: Vec<String>) -> (Handle, Worker) {
    let (tx, rx) = mpsc::channel(QUEUE_SIZE);
    let worker = Worker {
        db,
        sender: sender.map(Arc::new),
        keys,
        rx,
        throttle: Throttle::default(),
        seen: HashMap::new(),
        abuse: metrics::ABUSE_SIGNALS.load(Ordering::Relaxed),
    };
    (Handle { tx, available: worker.sender.is_some() }, worker)
}

/// Holds back the kinds that repeat faster than their interval.
#[derive(Default)]
struct Throttle {
    sent: HashMap<Kind, Instant>,
    waiting: HashMap<Kind, Instant>,
}

impl Throttle {
    fn event(&mut self, kind: Kind, now: Instant) {
        let at = self.sent.get(&kind).map_or(now, |t| (*t + kind.interval()).max(now));
        self.waiting.entry(kind).or_insert(at);
    }

    fn next(&self) -> Option<Instant> {
        self.waiting.values().min().copied()
    }

    /// The kinds to tell now.
    fn take(&mut self, now: Instant) -> Vec<Kind> {
        let due: Vec<Kind> = Kind::ALL.into_iter().filter(|k| self.waiting.get(k).is_some_and(|at| *at <= now)).collect();
        for k in &due {
            self.waiting.remove(k);
            self.sent.insert(*k, now);
        }
        due
    }
}

/// A phone to tell.
#[derive(Clone)]
struct Target {
    key: String,
    device: Vec<u8>,
    token: String,
    environment: String,
    signup_hour: i64,
}

pub struct Worker {
    db: MySqlPool,
    sender: Option<Arc<Sender>>,
    keys: Vec<String>,
    rx: mpsc::Receiver<Msg>,
    throttle: Throttle,
    /// Devices whose use was written, and when.
    seen: HashMap<(String, [u8; 32]), Instant>,
    /// `metrics::ABUSE_SIGNALS` at the last look.
    abuse: u64,
}

impl Worker {
    pub async fn run(mut self) {
        if let Err(e) = self.forget_removed_keys().await {
            warn!(error = %e, "admin push: forget removed keys");
        }
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let next = self.throttle.next();
            tokio::select! {
                msg = self.rx.recv() => match msg {
                    Some(Msg::Event(kind)) => self.throttle.event(kind, Instant::now()),
                    Some(Msg::Seen { key, device }) => match self.new_device(&key, device, crate::now_millis()).await {
                        Ok(true) => {
                            info!(key = %key, "admin key used from a new device");
                            self.throttle.event(Kind::AdminLogin, Instant::now());
                        }
                        Ok(false) => {}
                        Err(e) => warn!(error = %e, "admin push: note device"),
                    },
                    None => return,
                },
                _ = tokio::time::sleep_until(next.unwrap_or_else(Instant::now).into()), if next.is_some() => {}
                _ = tick.tick() => self.look(crate::now_millis()).await,
            }
            for kind in self.throttle.take(Instant::now()) {
                if let Err(e) = self.tell(kind).await {
                    warn!(error = %e, kind = kind.name(), "admin push: load devices");
                }
            }
        }
    }

    /// What is looked at once a minute.
    async fn look(&mut self, now: i64) {
        let abuse = metrics::ABUSE_SIGNALS.load(Ordering::Relaxed);
        if abuse != self.abuse {
            self.abuse = abuse;
            self.throttle.event(Kind::Abuse, Instant::now());
        }
        if self.sender.is_some() {
            if let Err(e) = self.tell_signups(now).await {
                warn!(error = %e, "admin push: new accounts");
            }
            let troubles = Self::troubles(super::disk_space());
            if let Err(e) = self.tell_troubles(&troubles, now).await {
                warn!(error = %e, "admin push: troubles");
            }
        }
        self.seen.retain(|_, at| at.elapsed() < SEEN_EVERY);
        if let Err(e) = sqlx::query("DELETE FROM admin_devices WHERE last_seen_at < ?").bind(now - DEVICE_KEEP_MS).execute(&self.db).await {
            warn!(error = %e, "admin push: forget old devices");
        }
    }

    /// The phones of an admin key that is no longer configured are not told anything (`targets`)
    /// and need not be kept.
    async fn forget_removed_keys(&self) -> Result<(), sqlx::Error> {
        if self.keys.is_empty() {
            return Ok(());
        }
        // nosemgrep: dialog-sql-built-with-format -- only placeholders are joined in
        let sql = format!("DELETE FROM admin_push_devices WHERE key_id NOT IN ({})", crate::db::placeholders(self.keys.len()));
        let mut q = sqlx::query(&sql);
        for k in &self.keys {
            q = q.bind(k);
        }
        q.execute(&self.db).await.map(|_| ())
    }

    /// Notes the use of a device; whether it is the first one.
    async fn new_device(&mut self, key: &str, device: [u8; 32], now: i64) -> Result<bool, sqlx::Error> {
        let id = (key.to_string(), device);
        if self.seen.get(&id).is_some_and(|at| at.elapsed() < SEEN_EVERY) {
            return Ok(false);
        }
        // One row affected: inserted. Two (or none): it was there.
        let n = sqlx::query(
            "INSERT INTO admin_devices (key_id, device, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE last_seen_at = GREATEST(last_seen_at + 1, VALUES(last_seen_at))",
        )
        .bind(key)
        .bind(device.as_slice())
        .bind(now)
        .bind(now)
        .execute(&self.db)
        .await?
        .rows_affected();
        self.seen.insert(id, Instant::now());
        Ok(n == 1)
    }

    /// The phones that asked for `kind`.
    async fn targets(&self, kind: Kind) -> Result<Vec<Target>, sqlx::Error> {
        let rows = sqlx::query("SELECT key_id, device, token, environment, signup_hour FROM admin_push_devices WHERE FIND_IN_SET(?, kinds)")
            .bind(kind.name())
            .fetch_all(&self.db)
            .await?;
        Ok(rows
            .iter()
            .map(|r| Target {
                key: r.string("key_id"),
                device: r.bytes("device"),
                token: r.string("token"),
                environment: r.string("environment"),
                signup_hour: r.i64("signup_hour"),
            })
            .filter(|t| self.keys.contains(&t.key))
            .collect())
    }

    async fn tell(&self, kind: Kind) -> Result<(), sqlx::Error> {
        if self.sender.is_some() {
            self.send(kind, None, self.targets(kind).await?);
        }
        Ok(())
    }

    /// The number of accounts created in the last full hour, once an hour for each phone.
    async fn tell_signups(&self, now: i64) -> Result<(), sqlx::Error> {
        let hour = now.div_euclid(HOUR_MS) * HOUR_MS;
        let targets: Vec<Target> = self.targets(Kind::Signup).await?.into_iter().filter(|t| t.signup_hour < hour).collect();
        if targets.is_empty() {
            return Ok(());
        }
        let count = sqlx::query("SELECT COUNT(*) AS n FROM accounts WHERE created_at >= ? AND created_at < ?")
            .bind(hour - HOUR_MS)
            .bind(hour)
            .fetch_one(&self.db)
            .await?
            .i64("n");
        let mut claimed = Vec::new();
        for t in targets {
            // Claimed before it is sent: never twice, whatever happens in between.
            let n = sqlx::query("UPDATE admin_push_devices SET signup_hour = ? WHERE key_id = ? AND device = ? AND signup_hour < ?")
                .bind(hour)
                .bind(&t.key)
                .bind(&t.device)
                .bind(hour)
                .execute(&self.db)
                .await?
                .rows_affected();
            if n == 1 {
                claimed.push(t);
            }
        }
        if count > 0 {
            self.send(Kind::Signup, Some(count), claimed);
        }
        Ok(())
    }

    /// The troubles the server sees by itself. `disk`: total and available bytes.
    fn troubles(disk: Option<(u64, u64)>) -> Vec<&'static str> {
        let mut out = Vec::new();
        if disk.is_some_and(|(total, available)| total > 0 && available < total / 100 * LOW_DISK_PERCENT) {
            out.push("disk");
        }
        if metrics::PUSH_FAILURE_STREAK.reached(PUSH_FAILURES_IN_A_ROW) {
            out.push("push");
        }
        if metrics::SMS_FAILURE_STREAK.reached(SMS_FAILURES_IN_A_ROW) {
            out.push("sms");
        }
        out
    }

    /// One push for the troubles that were not told in the last HEALTH_EVERY_MS.
    async fn tell_troubles(&self, troubles: &[&str], now: i64) -> Result<(), sqlx::Error> {
        if troubles.is_empty() {
            return Ok(());
        }
        // Not marked as told while there is nobody to tell.
        let targets = self.targets(Kind::Health).await?;
        if targets.is_empty() {
            return Ok(());
        }
        let mut news = false;
        for name in troubles {
            sqlx::query("INSERT IGNORE INTO admin_push_marks (name, at) VALUES (?, 0)").bind(*name).execute(&self.db).await?;
            let n = sqlx::query("UPDATE admin_push_marks SET at = ? WHERE name = ? AND at <= ?")
                .bind(now)
                .bind(*name)
                .bind(now - HEALTH_EVERY_MS)
                .execute(&self.db)
                .await?
                .rows_affected();
            if n == 1 {
                // The push does not say which: it is in the log, which the admin app shows.
                warn!(trouble = *name, "server trouble, telling the administrators");
                news = true;
            }
        }
        if news {
            self.send(Kind::Health, None, targets);
        }
        Ok(())
    }

    /// Sends in the background: a slow provider does not hold the queue.
    fn send(&self, kind: Kind, count: Option<i64>, targets: Vec<Target>) {
        let Some(sender) = self.sender.clone() else { return };
        let body: Arc<str> = payload(kind, count).into();
        for t in targets {
            let (sender, db, body) = (sender.clone(), self.db.clone(), body.clone());
            tokio::spawn(async move {
                let apns = if t.environment == SANDBOX { &sender.sandbox } else { &sender.production };
                // Each hour's number stays; of the others, the newest replaces the one before.
                let collapse = (kind != Kind::Signup).then(|| kind.name());
                match tokio::time::timeout(SEND_TIMEOUT, apns.send_alert(&t.token, &body, collapse)).await {
                    Ok(Ok(())) => debug!(kind = kind.name(), "admin push sent"),
                    Ok(Err(PushError::InvalidToken(e))) => {
                        info!(key = %t.key, error = %e, "admin push token rejected by provider, removing the registration");
                        if let Err(e) = sqlx::query("DELETE FROM admin_push_devices WHERE token_hash = ?").bind(token_hash(&t.token)).execute(&db).await {
                            error!(error = %e, "admin push: remove registration");
                        }
                    }
                    Ok(Err(PushError::Other(e))) => warn!(kind = kind.name(), error = %e, "admin push failed"),
                    Err(_) => warn!(kind = kind.name(), "admin push timed out"),
                }
            });
        }
    }
}

// --- the API -------------------------------------------------------------------------------

/// The id a request names its device with; None when it names none (or not a well-formed one).
fn device_header(headers: &HeaderMap) -> Option<&str> {
    headers.get(HEADER_DEVICE).and_then(|v| v.to_str().ok()).filter(|v| super::auth::valid_nonce(v))
}

/// The device of any signed request, as it is kept: requests that name none are one device.
pub fn device_of(headers: &HeaderMap) -> [u8; 32] {
    Sha256::digest(device_header(headers).unwrap_or("").as_bytes()).into()
}

/// The device a registration belongs to.
fn own_device(headers: &HeaderMap) -> Result<[u8; 32], ApiError> {
    device_header(headers).ok_or_else(|| bad_request("X-Admin-Device must be 16 to 64 letters, digits, - or _"))?;
    Ok(device_of(headers))
}

/// GET /v1/admin/push: the registration of the calling device.
pub async fn get(State(st): State<AppState>, Extension(AdminKey(key)): Extension<AdminKey>, headers: HeaderMap) -> ApiResult {
    let device = own_device(&headers)?;
    let row = sqlx::query("SELECT token_hash, environment, kinds FROM admin_push_devices WHERE key_id = ? AND device = ?")
        .bind(&key)
        .bind(device.as_slice())
        .fetch_optional(&st.db)
        .await?;
    let kinds = row.as_ref().map(|r| r.string("kinds")).unwrap_or_default();
    let kinds: Vec<&str> = kinds.split(',').filter(|k| !k.is_empty()).collect();
    Ok(reply(
        StatusCode::OK,
        json!({
            "available": st.admin_push.available,
            "registered": row.is_some(),
            "kinds": kinds,
            "all_kinds": Kind::ALL.map(Kind::name),
            "environment": row.as_ref().map(|r| r.string("environment")),
            // So that the app sends its token only when it changed.
            "token_sha256": row.as_ref().map(|r| hex::encode(r.bytes("token_hash"))),
        }),
    ))
}

#[derive(Deserialize)]
struct Registration {
    token: String,
    platform: String,
    environment: String,
}

/// PUT /v1/admin/push: registers the calling device or replaces its token. The chosen kinds stay
/// (none for a new one).
pub async fn register(State(st): State<AppState>, Extension(AdminKey(key)): Extension<AdminKey>, headers: HeaderMap, body: Body) -> ApiResult {
    let device = own_device(&headers)?;
    let req: Registration = json_body(body).await?;
    if req.token.len() < 32 || req.token.len() > MAX_VOIP_TOKEN_LEN || !req.token.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad_request("token must be a hex APNs device token"));
    }
    if req.platform != PLATFORM_IOS {
        return Err(bad_request("platform must be ios"));
    }
    if req.environment != PRODUCTION && req.environment != SANDBOX {
        return Err(bad_request("environment must be production or sandbox"));
    }
    if !st.admin_push.available {
        return Err(conflict("this server has no APNs key"));
    }
    let now = crate::now_millis();
    let hash = token_hash(&req.token);
    let mut tx = st.db.begin().await?;
    // The token is this phone's: what it registered before under another key or id is over.
    sqlx::query("DELETE FROM admin_push_devices WHERE token_hash = ? AND NOT (key_id = ? AND device = ?)")
        .bind(&hash)
        .bind(&key)
        .bind(device.as_slice())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO admin_push_devices (key_id, device, token, token_hash, platform, environment, kinds, signup_hour, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?)
         ON DUPLICATE KEY UPDATE token = VALUES(token), token_hash = VALUES(token_hash), platform = VALUES(platform),
             environment = VALUES(environment), updated_at = VALUES(updated_at)",
    )
    .bind(&key)
    .bind(device.as_slice())
    .bind(&req.token)
    .bind(&hash)
    .bind(&req.platform)
    .bind(&req.environment)
    .bind(now.div_euclid(HOUR_MS) * HOUR_MS)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct Choice {
    kinds: Vec<String>,
}

/// The chosen kinds as they are stored: known ones, each once, in the order of `Kind::ALL`.
fn stored_kinds(kinds: &[String]) -> Result<String, ApiError> {
    let chosen = kinds
        .iter()
        .map(|k| Kind::parse(k).ok_or_else(|| bad_request("kinds must be some of report, signup, abuse, admin_login, health")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Kind::ALL.into_iter().filter(|k| chosen.contains(k)).map(Kind::name).collect::<Vec<_>>().join(","))
}

/// PUT /v1/admin/push/kinds: what the calling device is told about.
pub async fn set_kinds(State(st): State<AppState>, Extension(AdminKey(key)): Extension<AdminKey>, headers: HeaderMap, body: Body) -> ApiResult {
    let device = own_device(&headers)?;
    let req: Choice = json_body(body).await?;
    let kinds = stored_kinds(&req.kinds)?;
    let mut tx = st.db.begin().await?;
    let known = sqlx::query("SELECT 1 AS one FROM admin_push_devices WHERE key_id = ? AND device = ? FOR UPDATE")
        .bind(&key)
        .bind(device.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
    if known.is_none() {
        return Err(not_found("this device is not registered"));
    }
    sqlx::query("UPDATE admin_push_devices SET kinds = ?, updated_at = ? WHERE key_id = ? AND device = ?")
        .bind(&kinds)
        .bind(crate::now_millis())
        .bind(&key)
        .bind(device.as_slice())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(no_content())
}

/// POST /v1/admin/push/unregister: forgets the calling device's token and choices.
pub async fn unregister(State(st): State<AppState>, Extension(AdminKey(key)): Extension<AdminKey>, headers: HeaderMap) -> ApiResult {
    let device = own_device(&headers)?;
    sqlx::query("DELETE FROM admin_push_devices WHERE key_id = ? AND device = ?")
        .bind(&key)
        .bind(device.as_slice())
        .execute(&st.db)
        .await?;
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::testutil::{serve, Seen};
    use std::sync::Mutex;

    const APNS_KEY: &[u8] = include_bytes!("../push/testdata/test-apns.p8");

    fn client(base: &str) -> Apns {
        Apns::with_endpoint(APNS_KEY, "ABC123DEFG", "ABCDE12345", "pm.dialog.admin", base).unwrap()
    }

    #[test]
    fn a_push_names_the_kind_and_nothing_else() {
        for kind in Kind::ALL {
            let body: serde_json::Value = serde_json::from_str(&payload(kind, None)).unwrap();
            assert_eq!(body, json!({"aps": {"alert": {"loc-key": kind.loc_key()}, "sound": "default"}, "event": kind.name()}));
            assert_eq!(Kind::parse(kind.name()), Some(kind));
        }
        let body: serde_json::Value = serde_json::from_str(&payload(Kind::Signup, Some(7))).unwrap();
        assert_eq!(
            body,
            json!({"aps": {"alert": {"loc-key": "ADMIN_PUSH_SIGNUP", "loc-args": ["7"]}, "sound": "default"}, "event": "signup"})
        );
        assert_eq!(Kind::parse("other"), None);
    }

    #[test]
    fn repeated_events_are_told_together() {
        let t0 = Instant::now();
        let s = |n: u64| t0 + Duration::from_secs(n);
        let mut t = Throttle::default();
        assert_eq!(t.next(), None);
        t.event(Kind::Report, t0);
        assert_eq!(t.take(t0), [Kind::Report]);
        // Two more within the minute: one push, when it ends. None is lost.
        t.event(Kind::Report, s(5));
        t.event(Kind::Report, s(20));
        assert!(t.take(s(20)).is_empty());
        assert_eq!(t.next(), Some(s(60)));
        // Other kinds do not wait for it.
        t.event(Kind::AdminLogin, s(21));
        assert_eq!(t.take(s(21)), [Kind::AdminLogin]);
        assert_eq!(t.take(s(60)), [Kind::Report]);
        assert_eq!(t.next(), None);
        // Abuse: once an hour.
        t.event(Kind::Abuse, s(100));
        assert_eq!(t.take(s(100)), [Kind::Abuse]);
        t.event(Kind::Abuse, s(200));
        assert!(t.take(s(3699)).is_empty());
        assert_eq!(t.take(s(3700)), [Kind::Abuse]);
    }

    #[test]
    fn kinds_are_checked_and_ordered() {
        let v = |k: &[&str]| k.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(stored_kinds(&v(&["health", "report", "health"])).unwrap(), "report,health");
        assert_eq!(stored_kinds(&[]).unwrap(), "");
        assert!(stored_kinds(&v(&["report,health"])).is_err());
        assert!(stored_kinds(&v(&["Report"])).is_err());
        // They fit the column.
        assert!(Kind::ALL.map(Kind::name).join(",").len() <= 128);
    }

    #[test]
    fn devices_are_told_apart_by_their_header() {
        let with = |v: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(HEADER_DEVICE, axum::http::HeaderValue::from_static(v));
            h
        };
        let none = device_of(&HeaderMap::new());
        assert_eq!(device_of(&with("short")), none, "a malformed id is no id");
        assert_ne!(device_of(&with("0123456789abcdef")), none);
        assert_ne!(device_of(&with("0123456789abcdef")), device_of(&with("0123456789abcdeF")));
        assert!(own_device(&HeaderMap::new()).is_err());
        assert!(own_device(&with("0123456789abcdef")).is_ok());
    }

    #[test]
    fn troubles() {
        let gb = 1u64 << 30;
        assert_eq!(Worker::troubles(Some((100 * gb, 5 * gb))), ["disk"]);
        assert!(Worker::troubles(Some((100 * gb, 50 * gb))).is_empty());
        assert!(Worker::troubles(None).is_empty());
        let s = metrics::Streak::new();
        for _ in 0..9 {
            s.failed();
        }
        assert!(!s.reached(10));
        s.failed();
        assert!(s.reached(10));
        assert!(!s.reached(10), "counted from the beginning again");
        for _ in 0..9 {
            s.failed();
        }
        s.ok();
        s.failed();
        assert!(!s.reached(10));
    }

    #[tokio::test]
    async fn alerts_go_to_the_admin_topic() {
        let (base, seen) = serve(vec![(200, "")]).await;
        let token = "ab".repeat(32);
        client(&base).send_alert(&token, &payload(Kind::Report, None), Some("report")).await.unwrap();
        client(&base).send_alert(&token, &payload(Kind::Signup, Some(2)), None).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0].path, format!("/3/device/{token}"));
        assert_eq!(seen[0].headers["apns-topic"], "pm.dialog.admin");
        assert_eq!(seen[0].headers["apns-push-type"], "alert");
        assert_eq!(seen[0].headers["apns-collapse-id"], "report");
        assert!(!seen[1].headers.contains_key("apns-collapse-id"));
        assert!(matches!(client(&base).send_alert("../x", "{}", None).await, Err(PushError::InvalidToken(_))));
    }

    // The tests below go through the router and a real MySQL. Not run by default:
    //   CHATAPP_TEST_MYSQL=mysql://root@127.0.0.1:3306 cargo test admin::push -- --ignored
    // Each one creates a database of its own and drops it. scripts/test-e2e.sh runs them.

    use axum::http::Request;
    use ed25519_dalek::SigningKey;
    use tower::ServiceExt;

    struct Server {
        st: AppState,
        db: MySqlPool,
        name: String,
        production: Arc<Mutex<Vec<Seen>>>,
        sandbox: Arc<Mutex<Vec<Seen>>>,
        /// Not running: the tests move it by hand.
        worker: Worker,
    }

    type Script = Vec<(u16, &'static str)>;

    fn admin(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn mysql_url(database: &str) -> String {
        let base = std::env::var("CHATAPP_TEST_MYSQL").expect("CHATAPP_TEST_MYSQL=mysql://user:password@host:port");
        format!("{}/{database}", base.trim_end_matches('/'))
    }

    impl Server {
        async fn start(production: Script) -> Server {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let name = format!("chatserver_test_{}_{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
            let root = crate::db::open(&mysql_url("mysql")).await.unwrap();
            sqlx::query(&format!("CREATE DATABASE {name}")).execute(&root).await.unwrap();
            let db = crate::db::open(&mysql_url(&name)).await.unwrap();
            crate::db::migrate(&db).await.unwrap();
            let (production_url, production) = serve(production).await;
            let (sandbox_url, sandbox) = serve(vec![(200, "")]).await;
            let keys: Vec<[u8; 32]> = [1, 2].map(|n| admin(n).verifying_key().to_bytes()).to_vec();
            let fingerprints = keys.iter().map(crate::admin::auth::fingerprint).collect();
            let sender = Sender { production: client(&production_url), sandbox: client(&sandbox_url) };
            let (handle, worker) = new(db.clone(), Some(sender), fingerprints);
            let env = |k: &str| match k {
                "CHATAPP_MYSQL_DSN" => Some("unused"),
                "CHATAPP_SERVER_SECRET" => Some("0123456789abcdef0123456789abcdef"),
                "CHATAPP_MINIO_ACCESS_KEY" | "CHATAPP_MINIO_SECRET_KEY" => Some("x"),
                _ => None,
            };
            let mut cfg = crate::config::Config::load(|k| env(k).map(str::to_string)).unwrap();
            cfg.admin_public_keys = keys;
            let st = crate::state::test_state(cfg, db.clone(), handle);
            Server { st, db, name, production, sandbox, worker }
        }

        async fn call(&self, method: &str, path: &str, headers: &[(&str, String)], body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
            let mut req = Request::builder().method(method).uri(path).header("content-type", "application/json");
            for (k, v) in headers {
                req = req.header(*k, v);
            }
            let mut req = req.body(Body::from(body.map(|b| b.to_string()).unwrap_or_default())).unwrap();
            let peer: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
            req.extensions_mut().insert(axum::extract::ConnectInfo(peer));
            let resp = crate::api::router(self.st.clone()).oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap_or_default())
        }

        /// A request signed by admin `n` from `device`.
        async fn signed(&self, n: u8, device: Option<&str>, method: &str, path: &str, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD;
            let sk = admin(n);
            let (ts, nonce) = (crate::now_millis(), hex::encode(crate::ids::random_bytes(12)));
            let bytes = body.as_ref().map(|b| b.to_string()).unwrap_or_default();
            let mut headers = vec![
                ("x-admin-key", b64.encode(sk.verifying_key().to_bytes())),
                ("x-admin-timestamp", ts.to_string()),
                ("x-admin-signature", crate::admin::auth::sign_admin_request(&sk, method, path, ts, &nonce, bytes.as_bytes())),
                ("x-admin-nonce", nonce),
            ];
            if let Some(d) = device {
                headers.push((HEADER_DEVICE, d.to_string()));
            }
            self.call(method, path, &headers, body).await
        }

        /// Registers a phone of admin `n` for `kinds`; its id and its token are derived from `n`.
        async fn subscribe(&self, n: u8, environment: &str, kinds: &[&str]) {
            let body = json!({"token": token(n), "platform": "ios", "environment": environment});
            assert_eq!(self.signed(n, Some(&device(n)), "PUT", "/v1/admin/push", Some(body)).await.0, 204);
            assert_eq!(self.signed(n, Some(&device(n)), "PUT", "/v1/admin/push/kinds", Some(json!({"kinds": kinds}))).await.0, 204);
        }

        async fn account(&self, created_at: i64) -> String {
            let id = uuid::Uuid::new_v4().to_string();
            // Only what the queries here read; the other columns are NOT NULL without a default.
            let mut c = self.db.acquire().await.unwrap();
            sqlx::raw_sql("SET SESSION sql_mode = '', foreign_key_checks = 0").execute(&mut *c).await.unwrap();
            sqlx::query("INSERT INTO accounts (id, number, created_at) VALUES (?, ?, ?)")
                .bind(&id)
                .bind(&id.replace('-', "")[..16])
                .bind(created_at)
                .execute(&mut *c)
                .await
                .unwrap();
            c.close_on_drop();
            id
        }

        /// Takes what is in the queue, like `Worker::run`, and tells what is due.
        async fn work(&mut self, now: Instant) {
            while let Ok(msg) = self.worker.rx.try_recv() {
                match msg {
                    Msg::Event(kind) => self.worker.throttle.event(kind, now),
                    Msg::Seen { key, device } => {
                        if self.worker.new_device(&key, device, crate::now_millis()).await.unwrap() {
                            self.worker.throttle.event(Kind::AdminLogin, now);
                        }
                    }
                }
            }
            for kind in self.worker.throttle.take(now) {
                self.worker.tell(kind).await.unwrap();
            }
        }

        async fn end(self) {
            sqlx::query(&format!("DROP DATABASE {}", self.name)).execute(&self.db).await.unwrap();
        }
    }

    fn token(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn device(n: u8) -> String {
        format!("device-of-admin-{n}")
    }

    /// The pushes a service got, as (token, body), once it has `n` of them; and no more come.
    async fn pushes(seen: &Arc<Mutex<Vec<Seen>>>, n: usize) -> Vec<(String, serde_json::Value)> {
        for _ in 0..200 {
            if seen.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got: Vec<_> = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(got.len(), n, "{got:?}");
        got.iter()
            .map(|s| (s.path.trim_start_matches("/3/device/").to_string(), serde_json::from_str(&s.body).unwrap()))
            .collect()
    }

    fn alert(kind: Kind) -> serde_json::Value {
        json!({"aps": {"alert": {"loc-key": kind.loc_key()}, "sound": "default"}, "event": kind.name()})
    }

    #[tokio::test]
    #[ignore]
    async fn registration_is_each_admins_own() {
        let s = Server::start(vec![(200, "")]).await;
        let body = json!({"token": token(1), "platform": "ios", "environment": "production"});
        // Not without a signature, nor with the key of someone who is no admin.
        for (method, path) in [("GET", ""), ("PUT", ""), ("PUT", "/kinds"), ("POST", "/unregister")] {
            let path = format!("/v1/admin/push{path}");
            assert_eq!(s.call(method, &path, &[(HEADER_DEVICE, device(1))], Some(body.clone())).await.0, 401, "{method} {path}");
            assert_eq!(s.signed(9, Some(&device(1)), method, &path, Some(body.clone())).await.0, 401, "{method} {path}");
        }
        // Nor without naming the device.
        assert_eq!(s.signed(1, None, "GET", "/v1/admin/push", None).await.0, 400);
        let (status, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!(status, 200);
        assert_eq!(
            js,
            json!({"available": true, "registered": false, "kinds": [], "all_kinds": ["report", "signup", "abuse", "admin_login", "health"],
                   "environment": null, "token_sha256": null})
        );
        // Kinds need a registration; a registration starts with none.
        let kinds = Some(json!({"kinds": ["report"]}));
        assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push/kinds", kinds.clone()).await.0, 404);
        for bad in [
            json!({"token": "zz".repeat(32), "platform": "ios", "environment": "production"}),
            json!({"token": token(1), "platform": "other", "environment": "production"}),
            json!({"token": token(1), "platform": "ios", "environment": "test"}),
        ] {
            assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push", Some(bad)).await.0, 400);
        }
        assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push", Some(body)).await.0, 204);
        let (_, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!((&js["registered"], &js["kinds"], &js["environment"]), (&json!(true), &json!([]), &json!("production")));
        assert_eq!(js["token_sha256"], hex::encode(token_hash(&token(1))));
        assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push/kinds", Some(json!({"kinds": ["other"]}))).await.0, 400);
        assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push/kinds", kinds).await.0, 204);

        // Another admin who names the same device reaches a registration of their own only.
        s.subscribe(2, "sandbox", &["health"]).await;
        for path in ["/v1/admin/push/kinds", "/v1/admin/push/unregister"] {
            let method = if path.ends_with("kinds") { "PUT" } else { "POST" };
            s.signed(2, Some(&device(1)), method, path, Some(json!({"kinds": []}))).await;
        }
        let (_, js) = s.signed(2, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!(js["registered"], false);
        let (_, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!((&js["registered"], &js["kinds"]), (&json!(true), &json!(["report"])));

        // A new token keeps the choices.
        let body = json!({"token": token(7), "platform": "ios", "environment": "sandbox"});
        assert_eq!(s.signed(1, Some(&device(1)), "PUT", "/v1/admin/push", Some(body)).await.0, 204);
        let (_, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!((&js["kinds"], &js["environment"]), (&json!(["report"]), &json!("sandbox")));
        assert_eq!(s.signed(1, Some(&device(1)), "POST", "/v1/admin/push/unregister", None).await.0, 204);
        let (_, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!(js["registered"], false);
        let (_, js) = s.signed(2, Some(&device(2)), "GET", "/v1/admin/push", None).await;
        assert_eq!(js["kinds"], json!(["health"]));
        s.end().await;
    }

    #[tokio::test]
    #[ignore]
    async fn each_event_reaches_only_who_asked_for_it() {
        let mut s = Server::start(vec![(200, "")]).await;
        // Admin 1 asked for all but admin_login, on a production build; admin 2 for admin_login,
        // on a development build.
        s.subscribe(1, "production", &["report", "signup", "abuse", "health"]).await;
        s.subscribe(2, "sandbox", &["admin_login"]).await;
        // Those requests were the first ones of both devices: told together, to who asked.
        s.work(Instant::now()).await;
        assert_eq!(pushes(&s.sandbox, 1).await, [(token(2), alert(Kind::AdminLogin))]);
        pushes(&s.production, 0).await;

        // report: through the messenger's own endpoint.
        let now = crate::now_millis();
        let (reporter, reported) = (s.account(now).await, s.account(now).await);
        let (user_token, hash) = crate::ids::new_token();
        let mut c = s.db.acquire().await.unwrap();
        sqlx::raw_sql("SET SESSION sql_mode = '', foreign_key_checks = 0").execute(&mut *c).await.unwrap();
        sqlx::query("INSERT INTO devices (account_id, device_id, token_hash, created_at, last_seen_at) VALUES (?, 1, ?, ?, ?)")
            .bind(&reporter)
            .bind(&hash)
            .bind(now)
            .bind(now)
            .execute(&mut *c)
            .await
            .unwrap();
        c.close_on_drop();
        let report = json!({"account_id": reported, "reason": "spam", "comment": "a private comment"});
        let auth = [("authorization", format!("Bearer {user_token}"))];
        assert_eq!(s.call("POST", "/v1/report", &auth, Some(report)).await.0, 204);
        s.work(Instant::now()).await;
        let raw = s.production.lock().unwrap().clone();
        let got = pushes(&s.production, 1).await;
        assert_eq!(got, [(token(1), alert(Kind::Report))]);
        // Nothing of the report, whoever reads the push on its way.
        for secret in [&reported, &reporter, &"private".to_string(), &"spam".to_string()] {
            assert!(!format!("{raw:?}{got:?}").contains(secret.as_str()), "{secret}");
        }

        // abuse and admin_login, each to its own admin.
        metrics::inc(&metrics::ABUSE_SIGNALS);
        s.worker.look(now).await;
        s.work(Instant::now()).await;
        assert_eq!(pushes(&s.production, 1).await, [(token(1), alert(Kind::Abuse))]);
        // A known device is not told again; another one is, and so is a request that names none.
        let later = Instant::now() + Duration::from_secs(61);
        s.signed(1, Some(&device(1)), "GET", "/v1/admin/security", None).await;
        s.work(later).await;
        pushes(&s.sandbox, 0).await;
        s.signed(1, Some("another-device-0"), "GET", "/v1/admin/security", None).await;
        s.work(later).await;
        assert_eq!(pushes(&s.sandbox, 1).await, [(token(2), alert(Kind::AdminLogin))]);
        s.signed(1, None, "GET", "/v1/admin/security", None).await;
        s.work(later + Duration::from_secs(61)).await;
        assert_eq!(pushes(&s.sandbox, 1).await, [(token(2), alert(Kind::AdminLogin))]);
        // A bad signature is no use of the key.
        s.signed(9, Some("another-device-1"), "GET", "/v1/admin/security", None).await;
        s.work(later + Duration::from_secs(200)).await;
        pushes(&s.sandbox, 0).await;
        pushes(&s.production, 0).await;

        // An admin whose key was taken off the server is told nothing and is forgotten.
        s.worker.keys.retain(|k| *k == crate::admin::auth::fingerprint(&admin(2).verifying_key().to_bytes()));
        s.worker.tell(Kind::Report).await.unwrap();
        pushes(&s.production, 0).await;
        s.worker.forget_removed_keys().await.unwrap();
        let left = sqlx::query("SELECT token FROM admin_push_devices").fetch_all(&s.db).await.unwrap();
        assert_eq!(left.iter().map(|r| r.string("token")).collect::<Vec<_>>(), [token(2)]);
        s.end().await;
    }

    /// The task itself, not moved by hand.
    #[tokio::test]
    #[ignore]
    async fn the_task_sends_what_is_put_in_the_queue() {
        let s = Server::start(vec![(200, "")]).await;
        s.subscribe(1, "production", &["report", "admin_login"]).await;
        let Server { st, db, name, production, worker, .. } = s;
        let task = tokio::spawn(worker.run());
        // The device that registered was a new one.
        assert_eq!(pushes(&production, 1).await[0].1, alert(Kind::AdminLogin));
        st.admin_push.event(Kind::Report);
        st.admin_push.event(Kind::Report);
        assert_eq!(pushes(&production, 1).await[0].1, alert(Kind::Report));
        // It ends with the server's state.
        drop(st);
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        sqlx::query(&format!("DROP DATABASE {name}")).execute(&db).await.unwrap();
    }

    #[tokio::test]
    #[ignore]
    async fn new_accounts_are_told_once_an_hour() {
        let s = Server::start(vec![(200, "")]).await;
        s.subscribe(1, "production", &["signup"]).await;
        s.subscribe(2, "sandbox", &["report"]).await;
        let hour = crate::now_millis().div_euclid(HOUR_MS) * HOUR_MS;
        for at in [hour + 1, hour + 5, hour + HOUR_MS - 1, hour + HOUR_MS + 1] {
            s.account(at).await;
        }
        // Within the hour of the registration: nothing yet, whatever happens.
        s.worker.tell_signups(hour + HOUR_MS - 1).await.unwrap();
        pushes(&s.production, 0).await;
        // The hour ends: its three accounts, once.
        for minute in [0, 1, 30, 59] {
            s.worker.tell_signups(hour + HOUR_MS + minute * 60_000).await.unwrap();
        }
        let got = pushes(&s.production, 1).await;
        assert_eq!(
            got,
            [(token(1), json!({"aps": {"alert": {"loc-key": "ADMIN_PUSH_SIGNUP", "loc-args": ["3"]}, "sound": "default"}, "event": "signup"}))]
        );
        // The next one has one, the one after that none: no push.
        s.worker.tell_signups(hour + 2 * HOUR_MS).await.unwrap();
        assert_eq!(pushes(&s.production, 1).await[0].1["aps"]["alert"]["loc-args"], json!(["1"]));
        s.worker.tell_signups(hour + 3 * HOUR_MS).await.unwrap();
        pushes(&s.production, 0).await;
        pushes(&s.sandbox, 0).await;
        s.end().await;
    }

    #[tokio::test]
    #[ignore]
    async fn a_trouble_is_told_every_six_hours_at_most() {
        let s = Server::start(vec![(200, "")]).await;
        let now = crate::now_millis();
        // Nobody asked: not used up.
        s.worker.tell_troubles(&["disk"], now).await.unwrap();
        s.subscribe(1, "production", &["health"]).await;
        s.subscribe(2, "sandbox", &["report"]).await;
        s.worker.tell_troubles(&[], now).await.unwrap();
        pushes(&s.production, 0).await;
        s.worker.tell_troubles(&["disk"], now).await.unwrap();
        assert_eq!(pushes(&s.production, 1).await, [(token(1), alert(Kind::Health))]);
        s.worker.tell_troubles(&["disk"], now + 5 * HOUR_MS).await.unwrap();
        pushes(&s.production, 0).await;
        // Another trouble is news; two at once are one push.
        s.worker.tell_troubles(&["disk", "push", "sms"], now + 5 * HOUR_MS).await.unwrap();
        pushes(&s.production, 1).await;
        s.worker.tell_troubles(&["disk"], now + 6 * HOUR_MS).await.unwrap();
        pushes(&s.production, 1).await;
        pushes(&s.sandbox, 0).await;
        s.end().await;
    }

    #[tokio::test]
    #[ignore]
    async fn a_token_apple_no_longer_knows_is_removed() {
        let s = Server::start(vec![(400, r#"{"reason":"DeviceTokenNotForTopic"}"#), (410, r#"{"reason":"Unregistered"}"#)]).await;
        s.subscribe(1, "production", &["report"]).await;
        s.subscribe(2, "sandbox", &["report"]).await;
        let count = || async { sqlx::query("SELECT COUNT(*) AS n FROM admin_push_devices").fetch_one(&s.db).await.unwrap().i64("n") };
        // A mistake of the server's settings is not the token's fault.
        s.worker.tell(Kind::Report).await.unwrap();
        pushes(&s.production, 1).await;
        assert_eq!(count().await, 2);
        s.worker.tell(Kind::Report).await.unwrap();
        pushes(&s.production, 1).await;
        assert_eq!(count().await, 1);
        let (_, js) = s.signed(1, Some(&device(1)), "GET", "/v1/admin/push", None).await;
        assert_eq!(js["registered"], false);
        s.end().await;
    }
}
