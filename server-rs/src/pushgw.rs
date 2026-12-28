//! The push gateway (docs/PUSH-GATEWAY.md): run with the server binary instead of the server,
//!
//! ```text
//! chatserver push-gateway                              serves POST /v1/push (and a page at /)
//! chatserver push-gateway keys add <name> [--per-minute N] [--per-day N]
//! chatserver push-gateway keys list
//! chatserver push-gateway keys disable|enable|remove|approve|reject <name>
//! ```
//!
//! It lets servers run by other people wake the phones of their own users. Only the publisher
//! of the apps holds the push credentials, so a self-hosted server asks the gateway, which
//! sends the wake-up with them (see `push::gateway` for the request). Each server has a key of
//! its own, with a quota, that can be turned off.
//!
//! The gateway keeps no database and no record of the devices: a push token is used for the
//! one request and forgotten, and is never logged. Its only state is the keys file (names,
//! hashes of the keys and quotas) and, in memory, how many pushes each key asked for.
//!
//! With CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN it also serves the pages where a key is asked for,
//! accepted by the operator and replaced by its owner (panel.rs).
//!
//! Environment: CHATAPP_FCM_CREDENTIALS_FILE (required), CHATAPP_PUSH_GATEWAY_KEYS_FILE
//! (required), CHATAPP_LISTEN_ADDR (default ":8080"), CHATAPP_MAX_CONNECTIONS (default 2000),
//! CHATAPP_LOG_LEVEL, CHATAPP_LOG_FORMAT. CHATAPP_TRUSTED_PROXY_HEADER (e.g. X-Forwarded-For)
//! and CHATAPP_TRUSTED_PROXIES, as for the server: without the header everyone behind the
//! reverse proxy shares the limits of the pages.
//! With CHATAPP_APNS_KEY_FILE, CHATAPP_APNS_KEY_ID and CHATAPP_APNS_TEAM_ID (and
//! CHATAPP_APNS_TOPIC, CHATAPP_APNS_SANDBOX; as for the server) it also sends the calls of
//! iPhones as VoIP pushes: POST /v1/push/voip.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tracing::{debug, info, warn};

use crate::push::apns::Apns;
use crate::push::fcm::Fcm;
use crate::push::gateway::valid_key;
mod panel;

use crate::push::{valid_call_id, valid_tag, AttemptError, PushError, Wake, MAX_TOKEN_LEN, MAX_VOIP_TOKEN_LEN};

pub const USAGE: &str = "usage:
  chatserver push-gateway
  chatserver push-gateway keys add <name> [--per-minute N] [--per-day N]
  chatserver push-gateway keys list
  chatserver push-gateway keys disable <name>
  chatserver push-gateway keys enable <name>
  chatserver push-gateway keys remove <name>
  chatserver push-gateway keys approve <name>
  chatserver push-gateway keys reject <name>";

/// Quota of a new key unless given: enough for a server of a few hundred people (the server
/// already sends at most one message push per device every ten seconds).
const DEFAULT_PER_MINUTE: u32 = 120;
const DEFAULT_PER_DAY: u32 = 20_000;
const MAX_NAME_LEN: usize = 40;
const MAX_BODY: usize = 8 << 10;
const KEY_PREFIX: &str = "dpg_";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    Add { name: String, per_minute: u32, per_day: u32 },
    List,
    Disable { name: String },
    Enable { name: String },
    Remove { name: String },
    /// Accepts a request made on the gateway's pages (panel.rs).
    Approve { name: String },
    Reject { name: String },
}

/// A key's name: 1..40 of lowercase letters, digits, '-', '_' and '.'.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.'))
}

/// Parses the arguments after the program name. `Ok(None)`: not a gateway command.
pub fn parse(args: &[String]) -> Result<Option<Command>, String> {
    if args.first().map(String::as_str) != Some("push-gateway") {
        return Ok(None);
    }
    let rest: Vec<&str> = args[1..].iter().map(String::as_str).collect();
    let name = |v: Option<&&str>| -> Result<String, String> {
        let n = v.ok_or("a key name is required")?;
        if !valid_name(n) {
            return Err(format!("invalid key name {n:?} (lowercase letters, digits, '-', '_', '.'; at most {MAX_NAME_LEN})"));
        }
        Ok(n.to_string())
    };
    match rest.as_slice() {
        [] => Ok(Some(Command::Serve)),
        ["keys", "list"] => Ok(Some(Command::List)),
        ["keys", "disable", n] => Ok(Some(Command::Disable { name: name(Some(n))? })),
        ["keys", "enable", n] => Ok(Some(Command::Enable { name: name(Some(n))? })),
        ["keys", "remove", n] => Ok(Some(Command::Remove { name: name(Some(n))? })),
        ["keys", "approve", n] => Ok(Some(Command::Approve { name: name(Some(n))? })),
        ["keys", "reject", n] => Ok(Some(Command::Reject { name: name(Some(n))? })),
        ["keys", "add", more @ ..] => {
            let (mut per_minute, mut per_day) = (DEFAULT_PER_MINUTE, DEFAULT_PER_DAY);
            let mut key_name: Option<String> = None;
            let mut it = more.iter();
            while let Some(a) = it.next() {
                let (flag, inline) = match a.split_once('=') {
                    Some((f, v)) => (f, Some(v)),
                    None => (*a, None),
                };
                if flag == "--per-minute" || flag == "--per-day" {
                    let v = inline.or_else(|| it.next().copied()).ok_or(format!("{flag} needs a value"))?;
                    let n = v
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or(format!("{flag}: {v:?} is not a positive number"))?;
                    if flag == "--per-minute" {
                        per_minute = n;
                    } else {
                        per_day = n;
                    }
                } else if flag.starts_with('-') {
                    return Err(format!("unknown option {a:?}"));
                } else if key_name.is_none() {
                    key_name = Some(name(Some(a))?);
                } else {
                    return Err(format!("unexpected argument {a:?}"));
                }
            }
            let name = key_name.ok_or("a key name is required")?;
            Ok(Some(Command::Add { name, per_minute, per_day }))
        }
        _ => Err("unknown push-gateway command".into()),
    }
}

// ---------------------------------------------------------------------------------------
// The keys file

/// Where an entry stands with the operator. Keys made on the command line are active from
/// the start; a request made on the gateway's pages waits until it is accepted.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    #[default]
    Active,
    Pending,
    Rejected,
}

impl Status {
    fn is_active(&self) -> bool {
        *self == Status::Active
    }
}

/// One server allowed to use the gateway, or one that asked to be. The key itself is not
/// kept, only its SHA-256.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct KeyEntry {
    name: String,
    /// SHA-256 of the key, hex. Empty while there is no key: a request that waits, or one
    /// that was accepted and whose owner did not create the key yet.
    #[serde(default)]
    hash: String,
    per_minute: u32,
    per_day: u32,
    #[serde(default)]
    disabled: bool,
    /// Unix seconds.
    #[serde(default)]
    created: u64,
    #[serde(default, skip_serializing_if = "Status::is_active")]
    status: Status,
    /// SHA-256 of the management code of whoever asked for the key on the gateway's pages
    /// (hex); empty for a key made on the command line.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    manage: String,
    /// What the person wrote when asking: the server, a note for the operator, a contact.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    server: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    contact: String,
}

impl KeyEntry {
    fn state(&self) -> &'static str {
        match self.status {
            Status::Pending => "pending",
            Status::Rejected => "rejected",
            Status::Active if self.disabled => "disabled",
            Status::Active if self.hash.is_empty() => "accepted, no key yet",
            Status::Active => "active",
        }
    }

    /// Whether pushes may be asked for with this entry's key.
    fn usable(&self) -> bool {
        self.status == Status::Active && !self.hash.is_empty()
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn key_hash(key: &str) -> String {
    hex::encode(sha2::Sha256::digest(key.as_bytes()))
}

fn read_keys(path: &Path) -> Result<Vec<KeyEntry>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<KeyEntry> =
        serde_json::from_str(&text).map_err(|e| format!("{}: invalid keys file: {e}", path.display()))?;
    let mut names = std::collections::HashSet::new();
    for k in &keys {
        if !valid_name(&k.name) || !names.insert(k.name.as_str()) {
            return Err(format!("{}: invalid or repeated key name {:?}", path.display(), k.name));
        }
        if (!k.hash.is_empty() && !is_sha256_hex(&k.hash)) || (!k.manage.is_empty() && !is_sha256_hex(&k.manage)) {
            return Err(format!("{}: key {:?} has a malformed hash", path.display(), k.name));
        }
        // Only an accepted entry has a key.
        if !k.hash.is_empty() && k.status != Status::Active {
            return Err(format!("{}: key {:?} is not accepted and has a key", path.display(), k.name));
        }
        // An entry without a key belongs to someone who can create it, or it is dead weight.
        if k.hash.is_empty() && k.manage.is_empty() {
            return Err(format!("{}: key {:?} has neither a key nor an owner", path.display(), k.name));
        }
    }
    Ok(keys)
}

/// Replaces the file in one step (a running gateway never reads half of it), readable by
/// its owner only.
fn write_keys(path: &Path, keys: &[KeyEntry]) -> Result<(), String> {
    use std::io::Write;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("write {}: {e}", path.display()))?;
    let text = serde_json::to_string_pretty(keys).map_err(|e| e.to_string())?;
    tmp.write_all(text.as_bytes())
        .and_then(|_| tmp.write_all(b"\n"))
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    tmp.persist(path).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

/// A secret of 256 random bits behind `prefix`.
fn new_secret(prefix: &str) -> String {
    use base64::Engine;
    let bytes: [u8; 32] = rand::random();
    format!("{prefix}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn new_key() -> String {
    new_secret(KEY_PREFIX)
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Applies a `keys ...` command to the file and returns what to print.
fn edit_keys(path: &Path, cmd: &Command) -> Result<String, String> {
    let mut keys = read_keys(path)?;
    let find = |keys: &mut Vec<KeyEntry>, name: &str| -> Result<usize, String> {
        keys.iter().position(|k| k.name == name).ok_or(format!("no key named {name:?}"))
    };
    let out = match cmd {
        Command::List => {
            if keys.is_empty() {
                return Ok("no keys".into());
            }
            let mut out = format!("{:<28} {:>10} {:>10}  {}", "NAME", "PER MINUTE", "PER DAY", "STATE");
            for k in &keys {
                out += &format!(
                    "\n{:<28} {:>10} {:>10}  {}",
                    k.name,
                    k.per_minute,
                    k.per_day,
                    k.state()
                );
            }
            return Ok(out);
        }
        Command::Add { name, per_minute, per_day } => {
            if keys.iter().any(|k| &k.name == name) {
                return Err(format!("a key named {name:?} exists already"));
            }
            let key = new_key();
            keys.push(KeyEntry {
                name: name.clone(),
                hash: key_hash(&key),
                per_minute: *per_minute,
                per_day: *per_day,
                created: unix_now(),
                ..KeyEntry::default()
            });
            format!(
                "key for {name} ({per_minute} pushes a minute, {per_day} a day), shown only now:\n{key}\n\
                 Its server sets CHATAPP_PUSH_GATEWAY_URL to this gateway and CHATAPP_PUSH_GATEWAY_KEY to the key."
            )
        }
        Command::Disable { name } => {
            let i = find(&mut keys, name)?;
            keys[i].disabled = true;
            format!("{name} disabled")
        }
        Command::Enable { name } => {
            let i = find(&mut keys, name)?;
            keys[i].disabled = false;
            format!("{name} enabled")
        }
        Command::Remove { name } => {
            let i = find(&mut keys, name)?;
            keys.remove(i);
            format!("{name} removed")
        }
        Command::Approve { name } => {
            let i = find(&mut keys, name)?;
            if keys[i].status == Status::Active {
                return Err(format!("{name} is accepted already"));
            }
            keys[i].status = Status::Active;
            format!("{name} accepted: its owner creates the key with the management code")
        }
        Command::Reject { name } => {
            let i = find(&mut keys, name)?;
            if keys[i].manage.is_empty() {
                return Err(format!("{name} was made on the command line: disable or remove it instead"));
            }
            keys[i].status = Status::Rejected;
            keys[i].hash.clear();
            format!("{name} rejected")
        }
        Command::Serve => return Err("not a keys command".into()),
    };
    write_keys(path, &keys)?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------
// The service

/// The keys as last read, by hash; read again when the file changes.
struct Loaded {
    stamp: Option<(SystemTime, u64)>,
    by_hash: HashMap<String, KeyEntry>,
    /// Hashes of the management codes of all entries.
    codes: HashSet<String>,
}

/// Pushes one key asked for: the running minute and the running day, plus totals for the log.
#[derive(Default)]
struct Usage {
    minute_start: Option<Instant>,
    minute: u32,
    day: u64,
    day_count: u32,
    sent: u64,
    failed: u64,
    limited: u64,
}

pub(crate) struct Gateway {
    fcm: Fcm,
    /// Apple's VoIP service, when the gateway has the apps' APNs key.
    voip: Option<Apns>,
    keys_file: PathBuf,
    loaded: Mutex<Loaded>,
    usage: Mutex<HashMap<String, Usage>>,
    /// One edit of the keys file at a time from this process.
    edit_lock: Mutex<()>,
    /// The pages where a key is asked for, managed and accepted; none unless configured.
    panel: Option<panel::Panel>,
    /// How a client's address reaches the gateway behind its reverse proxy (state.rs
    /// `client_ip_from`): CHATAPP_TRUSTED_PROXY_HEADER, CHATAPP_TRUSTED_PROXIES.
    proxy: Proxy,
}

/// As the settings of the same names of the server.
#[derive(Default)]
struct Proxy {
    header: String,
    trusted: Vec<crate::state::Cidr>,
}

impl Proxy {
    fn from_env() -> Result<Proxy, String> {
        let mut trusted = Vec::new();
        for part in env("CHATAPP_TRUSTED_PROXIES").split(',').map(str::trim).filter(|p| !p.is_empty()) {
            trusted.push(crate::state::Cidr::parse(part).ok_or_else(|| format!("CHATAPP_TRUSTED_PROXIES: {part:?} is not an address or a CIDR block"))?);
        }
        Ok(Proxy { header: env("CHATAPP_TRUSTED_PROXY_HEADER"), trusted })
    }
}

enum Admit {
    Ok,
    /// Over the quota; seconds until the request may be tried again.
    Limited(u64),
}

impl Gateway {
    #[cfg(test)]
    pub(crate) fn new(fcm: Fcm, voip: Option<Apns>, keys_file: &Path) -> Result<Arc<Gateway>, String> {
        Gateway::with_panel(fcm, voip, keys_file, None, Proxy::default())
    }

    fn with_panel(fcm: Fcm, voip: Option<Apns>, keys_file: &Path, panel: Option<panel::Panel>, proxy: Proxy) -> Result<Arc<Gateway>, String> {
        let gw = Gateway {
            fcm,
            voip,
            keys_file: keys_file.to_path_buf(),
            loaded: Mutex::new(Loaded { stamp: None, by_hash: HashMap::new(), codes: HashSet::new() }),
            usage: Mutex::new(HashMap::new()),
            edit_lock: Mutex::new(()),
            panel,
            proxy,
        };
        // A broken file stops the start; later a broken edit keeps the keys read before it.
        gw.reload(true)?;
        Ok(Arc::new(gw))
    }

    /// Reads the keys file again if it changed since the last read.
    fn reload(&self, first: bool) -> Result<usize, String> {
        let stamp = std::fs::metadata(&self.keys_file)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        let mut loaded = self.loaded.lock().unwrap();
        if !first && loaded.stamp == stamp {
            return Ok(loaded.by_hash.len());
        }
        let keys = read_keys(&self.keys_file)?;
        loaded.stamp = stamp;
        loaded.codes = keys.iter().filter(|k| !k.manage.is_empty()).map(|k| k.manage.clone()).collect();
        loaded.by_hash = keys.into_iter().filter(KeyEntry::usable).map(|k| (k.hash.to_ascii_lowercase(), k)).collect();
        Ok(loaded.by_hash.len())
    }

    /// Changes the keys file: `f` gets the entries and says whether it changed them.
    fn edit<R>(&self, f: impl FnOnce(&mut Vec<KeyEntry>) -> (R, bool)) -> Result<R, String> {
        let _one = self.edit_lock.lock().unwrap();
        let mut keys = read_keys(&self.keys_file)?;
        let (out, changed) = f(&mut keys);
        if changed {
            write_keys(&self.keys_file, &keys)?;
        }
        Ok(out)
    }

    /// Pushes asked for with this key today.
    fn used_today(&self, name: &str) -> u32 {
        let today = unix_now() / 86_400;
        self.usage.lock().unwrap().get(name).filter(|u| u.day == today).map(|u| u.day_count).unwrap_or(0)
    }

    /// `reload`, keeping what was read before when the file is broken.
    fn refresh(&self) {
        if let Err(e) = self.reload(false) {
            warn!(error = %e, "push gateway: keys file not read, keeping the previous keys");
            // Not read again until it changes once more.
            let stamp = std::fs::metadata(&self.keys_file).ok().and_then(|m| Some((m.modified().ok()?, m.len())));
            self.loaded.lock().unwrap().stamp = stamp;
        }
    }

    /// Whether an entry has the management code with this hash, without reading the keys file
    /// again unless it changed.
    fn has_code(&self, manage: &str) -> bool {
        self.refresh();
        self.loaded.lock().unwrap().codes.contains(manage)
    }

    fn key(&self, presented: &str) -> Option<KeyEntry> {
        self.refresh();
        // The lookup is by the hash of a 256-bit random key: nothing to learn from its timing.
        self.loaded.lock().unwrap().by_hash.get(&key_hash(presented)).cloned()
    }

    fn admit(&self, key: &KeyEntry, now: Instant, today: u64) -> Admit {
        let mut usage = self.usage.lock().unwrap();
        let u = usage.entry(key.name.clone()).or_default();
        if u.minute_start.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(60)) {
            u.minute_start = Some(now);
            u.minute = 0;
        }
        if u.day != today {
            u.day = today;
            u.day_count = 0;
        }
        if u.day_count >= key.per_day {
            u.limited += 1;
            return Admit::Limited(86_400 - unix_now() % 86_400);
        }
        if u.minute >= key.per_minute {
            u.limited += 1;
            let left = Duration::from_secs(60).saturating_sub(now.duration_since(u.minute_start.unwrap_or(now)));
            return Admit::Limited(left.as_secs().max(1));
        }
        u.minute += 1;
        u.day_count += 1;
        Admit::Ok
    }

    fn count(&self, name: &str, sent: bool) {
        let mut usage = self.usage.lock().unwrap();
        let u = usage.entry(name.to_string()).or_default();
        if sent {
            u.sent += 1;
        } else {
            u.failed += 1;
        }
    }

    /// Writes each key's totals since the last call to the log and starts them again.
    fn log_totals(&self) {
        let mut usage = self.usage.lock().unwrap();
        for (name, u) in usage.iter_mut() {
            if u.sent + u.failed + u.limited > 0 {
                info!(key = %name, sent = u.sent, failed = u.failed, over_quota = u.limited, "push gateway: last hour");
                (u.sent, u.failed, u.limited) = (0, 0, 0);
            }
        }
    }
}

#[derive(Deserialize)]
struct PushRequest {
    token: String,
    #[serde(default)]
    tag: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    call_id: String,
    /// A message sent without sound (absent from servers that do not know it).
    #[serde(default)]
    quiet: bool,
}

fn answer(status: StatusCode, error: &str) -> Response {
    (status, axum::Json(serde_json::json!({"error": error}))).into_response()
}

fn retry_later(status: StatusCode, error: &str, secs: u64) -> Response {
    let mut resp = answer(status, error);
    if secs > 0 {
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
    }
    resp
}

/// How long a request's body (at most [`MAX_BODY`]) may take to arrive. Only the time to read
/// the headers is bounded otherwise (see [`serve_connections`]), so without it a client could
/// hold a connection by sending a body very slowly.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Reads the whole body: 413 above [`MAX_BODY`], 408 when it does not arrive within `deadline`.
async fn read_body(body: Body, deadline: Duration) -> Result<Bytes, Response> {
    match tokio::time::timeout(deadline, axum::body::to_bytes(body, MAX_BODY)).await {
        Err(_) => Err(answer(StatusCode::REQUEST_TIMEOUT, "the request body took too long to arrive")),
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(e)) if e.to_string().contains("length limit") => Err(answer(StatusCode::PAYLOAD_TOO_LARGE, "the request body is too large")),
        Ok(Err(_)) => Err(answer(StatusCode::BAD_REQUEST, "could not read the request body")),
    }
}

/// For the routes whose handlers take the body themselves (the pages of panel.rs): the body is
/// read here, within [`BODY_READ_TIMEOUT`], and handed on whole.
async fn body_in_time(req: Request, next: axum::middleware::Next) -> Response {
    let (parts, body) = req.into_parts();
    match read_body(body, BODY_READ_TIMEOUT).await {
        Ok(bytes) => next.run(Request::from_parts(parts, Body::from(bytes))).await,
        Err(resp) => resp,
    }
}

async fn push(State(gw): State<Arc<Gateway>>, req: Request) -> Response {
    handle(&gw, req, false).await
}

/// A call for an iPhone, as a VoIP push: "token" is the device's VoIP (PushKit) token.
async fn push_voip(State(gw): State<Arc<Gateway>>, req: Request) -> Response {
    handle(&gw, req, true).await
}

async fn handle(gw: &Gateway, req: Request, voip: bool) -> Response {
    let (parts, body) = req.into_parts();
    // The key is checked before the body is read: who has no key sends us nothing to wait for.
    let presented = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|k| valid_key(k));
    let Some(key) = presented.and_then(|k| gw.key(k)) else {
        return answer(StatusCode::UNAUTHORIZED, "unknown key");
    };
    if key.disabled {
        return answer(StatusCode::FORBIDDEN, "this key is turned off");
    }
    // Said before the request is read: a server learns it with its first call.
    if voip && gw.voip.is_none() {
        return answer(StatusCode::NOT_IMPLEMENTED, "this gateway sends no VoIP pushes");
    }
    let body = match read_body(body, BODY_READ_TIMEOUT).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(req) = serde_json::from_slice::<PushRequest>(&body) else {
        return answer(StatusCode::BAD_REQUEST, "malformed request");
    };
    let token_ok = if voip {
        // An APNs device token is hex.
        req.token.len() <= MAX_VOIP_TOKEN_LEN && req.token.bytes().all(|c| c.is_ascii_hexdigit())
    } else {
        req.token.len() <= MAX_TOKEN_LEN && req.token.bytes().all(|c| c.is_ascii_graphic())
    };
    if req.token.is_empty() || !token_ok {
        return answer(StatusCode::BAD_REQUEST, "malformed token");
    }
    if !req.tag.is_empty() && !valid_tag(&req.tag) {
        return answer(StatusCode::BAD_REQUEST, "malformed tag");
    }
    let wake = match req.kind.as_str() {
        "message" if req.call_id.is_empty() => Wake::message(req.quiet),
        "call" if valid_call_id(&req.call_id) => Wake::Call { call_id: req.call_id },
        _ => return answer(StatusCode::BAD_REQUEST, "type must be \"message\", or \"call\" with a call_id"),
    };
    // Apple ends VoIP delivery to an app that gets VoIP pushes which are not calls.
    if voip && !matches!(wake, Wake::Call { .. }) {
        return answer(StatusCode::BAD_REQUEST, "a VoIP push is for a call only");
    }
    if let Admit::Limited(secs) = gw.admit(&key, Instant::now(), unix_now() / 86_400) {
        return retry_later(StatusCode::TOO_MANY_REQUESTS, "over this key's quota", secs);
    }
    // One attempt: the asking server retries a temporary failure itself.
    let sent: Result<(), AttemptError> = match gw.voip.as_ref().filter(|_| voip) {
        Some(apns) => apns.try_send(&req.token, &req.tag, &wake).await,
        None => gw.fcm.try_send(&req.token, &req.tag, &wake).await,
    };
    match sent {
        Ok(()) => {
            gw.count(&key.name, true);
            debug!(key = %key.name, voip, "push gateway: sent");
            StatusCode::NO_CONTENT.into_response()
        }
        Err((_, _, PushError::InvalidToken(_))) => {
            gw.count(&key.name, false);
            answer(StatusCode::GONE, "the token is no longer valid")
        }
        Err((temporary, retry_after, PushError::Other(e))) => {
            gw.count(&key.name, false);
            // The provider's error names neither the token nor the device.
            warn!(key = %key.name, voip, error = %e, "push gateway: push failed");
            if temporary {
                retry_later(StatusCode::SERVICE_UNAVAILABLE, "temporary failure", retry_after.as_secs())
            } else {
                answer(StatusCode::BAD_GATEWAY, "the push provider refused the push")
            }
        }
    }
}

/// What a person who opens the gateway's address sees: that it runs, and what it is. Nothing
/// about its keys or its traffic.
const FRONT_PAGE: &str = "<!doctype html>
<html lang=\"en\">
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<meta name=\"robots\" content=\"noindex\">
<title>Dialog push gateway</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 34em; margin: 12vh auto; padding: 0 1.2em; color: #1c1c1e; background: #fff; }
@media (prefers-color-scheme: dark) { body { color: #e9e9ec; background: #121214; } a { color: #8ab4ff; } }
h1 { font-size: 1.3em; }
.ok { color: #1a8f4c; font-weight: 600; }
</style>
<h1>Dialog push gateway</h1>
<p class=\"ok\">&#9679; Online</p>
<p>This service wakes the phones of people who use the Dialog apps with a server of their own.
A push says only &ldquo;new message&rdquo; or &ldquo;incoming call&rdquo;: no content, no sender, no account.
Nothing about the devices is kept.</p>
<p><a href=\"https://github.com/DialogPM/backend/blob/main/docs/PUSH-GATEWAY.md\">How it works, and how to use it with your server</a></p>
";

/// Added to the front page when keys can be asked for here.
const FRONT_PAGE_KEYS: &str = "<p><a href=\"/register\">Ask for a key for your server</a> &middot; <a href=\"/manage\">I have a management code</a></p>
";

async fn front_page(State(gw): State<Arc<Gateway>>) -> Response {
    let mut html = FRONT_PAGE.to_string();
    if gw.panel.is_some() {
        html += FRONT_PAGE_KEYS;
    }
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
            ),
        ],
        html,
    )
        .into_response()
}

pub(crate) fn router(gw: Arc<Gateway>) -> Router {
    let mut router = Router::new()
        .route("/", get(front_page))
        .route("/v1/push", post(push))
        .route("/v1/push/voip", post(push_voip))
        .route("/healthz", get(|| async { "ok" }));
    if gw.panel.is_some() {
        router = router.merge(panel::routes().layer(axum::middleware::from_fn(body_in_time)));
    }
    router.layer(DefaultBodyLimit::max(MAX_BODY)).with_state(gw)
}

fn env(name: &str) -> String {
    std::env::var(name).map(|v| v.trim().to_string()).unwrap_or_default()
}

fn init_logging() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;
    let level = Some(env("CHATAPP_LOG_LEVEL")).filter(|l| !l.is_empty()).unwrap_or_else(|| "info".into());
    let filter = tracing_subscriber::EnvFilter::try_new(&level).unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let fmt = if env("CHATAPP_LOG_FORMAT") == "json" {
        tracing_subscriber::fmt::layer().json().with_target(false).boxed()
    } else {
        tracing_subscriber::fmt::layer().with_target(false).boxed()
    };
    tracing_subscriber::registry().with(fmt.with_filter(filter)).init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn keys_file() -> Result<PathBuf, String> {
    let path = env("CHATAPP_PUSH_GATEWAY_KEYS_FILE");
    if path.is_empty() {
        return Err("CHATAPP_PUSH_GATEWAY_KEYS_FILE is required (the file that holds the keys of the servers)".into());
    }
    Ok(PathBuf::from(path))
}

/// The apps' APNs key, with the settings of the server (config.rs): none without
/// CHATAPP_APNS_KEY_FILE.
fn apns_from_env() -> Result<Option<Apns>, String> {
    let file = env("CHATAPP_APNS_KEY_FILE");
    if file.is_empty() {
        return Ok(None);
    }
    let (key_id, team_id) = (env("CHATAPP_APNS_KEY_ID"), env("CHATAPP_APNS_TEAM_ID"));
    let id_ok = |v: &str| v.len() == 10 && v.bytes().all(|b| b.is_ascii_alphanumeric());
    if !id_ok(&key_id) || !id_ok(&team_id) {
        return Err("CHATAPP_APNS_KEY_FILE requires CHATAPP_APNS_KEY_ID and CHATAPP_APNS_TEAM_ID (10 characters each)".into());
    }
    let topic = Some(env("CHATAPP_APNS_TOPIC")).filter(|t| !t.is_empty()).unwrap_or_else(|| "pm.dialog.chat.voip".into());
    if !topic.ends_with(".voip") || topic.len() <= 5 {
        return Err(format!("CHATAPP_APNS_TOPIC: {topic:?} must be the bundle id followed by \".voip\""));
    }
    let sandbox = matches!(env("CHATAPP_APNS_SANDBOX").to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
    let key = std::fs::read(&file).map_err(|e| format!("read CHATAPP_APNS_KEY_FILE: {e}"))?;
    Apns::new(&key, &key_id, &team_id, &topic, sandbox).map(Some)
}

/// As for the server (main.rs): the time to read a request's headers, which also bounds idle
/// keep-alive connections.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Connections served at once unless CHATAPP_MAX_CONNECTIONS says otherwise. The gateway's
/// clients are servers, each with a few kept-alive connections.
const DEFAULT_MAX_CONNECTIONS: usize = 2_000;

/// The HTTP server, with the connection limits of the server's own (main.rs): `header_timeout`
/// to read a request's headers, 64 KiB of headers, and at most `max_connections` connections
/// served at once (beyond that, new ones wait in the listen backlog). Request bodies have their
/// own deadline ([`BODY_READ_TIMEOUT`]). After `shutdown`: stops accepting and waits up to 20 s
/// for the requests in flight.
async fn serve_connections(
    listener: tokio::net::TcpListener,
    app: Router,
    max_connections: usize,
    header_timeout: Duration,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;
    use tower::ServiceExt;

    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new()).header_read_timeout(header_timeout).max_buf_size(64 << 10).keep_alive(true);
    builder.http2().timer(TokioTimer::new()).keep_alive_interval(Some(Duration::from_secs(60)));
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    tokio::pin!(shutdown);
    let slots = Arc::new(tokio::sync::Semaphore::new(max_connections.max(1)));
    let mut warned_full: Option<tokio::time::Instant> = None;
    loop {
        if slots.available_permits() == 0 && warned_full.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            warn!(max_connections, "connection limit reached; new connections wait");
            warned_full = Some(tokio::time::Instant::now());
        }
        let permit = tokio::select! {
            p = slots.clone().acquire_owned() => p.expect("connection semaphore is never closed"),
            _ = &mut shutdown => break,
        };
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let svc = {
            let asked = asked.clone();
            hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer));
                asked.store(true, std::sync::atomic::Ordering::Relaxed);
                app.clone().oneshot(req.map(Body::new))
            })
        };
        let conn = graceful.watch(builder.serve_connection(TokioIo::new(stream), svc).into_owned());
        tokio::spawn(async move {
            let _permit = permit;
            tokio::pin!(conn);
            // The time for the headers starts only once the builder knows the protocol, from
            // the connection's first bytes: one that sends none (or the start of the HTTP/2
            // preface and no more) would keep its place for ever. So the first request has to
            // arrive within that time too.
            let done = tokio::select! {
                r = &mut conn => Some(r),
                _ = tokio::time::sleep(header_timeout) => None,
            };
            let done = match done {
                Some(r) => r,
                None if asked.load(std::sync::atomic::Ordering::Relaxed) => conn.await,
                None => {
                    debug!("connection closed: no request in time");
                    return;
                }
            };
            if let Err(e) = done {
                debug!(error = %e, "connection error");
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(Duration::from_secs(20), graceful.shutdown()).await.is_err() {
        warn!("shutdown: in-flight requests did not finish within 20 s");
    }
}

async fn serve() -> Result<(), String> {
    init_logging();
    let creds_file = env("CHATAPP_FCM_CREDENTIALS_FILE");
    if creds_file.is_empty() {
        return Err("CHATAPP_FCM_CREDENTIALS_FILE is required (the gateway sends the pushes with it)".into());
    }
    let creds = std::fs::read(&creds_file).map_err(|e| format!("read CHATAPP_FCM_CREDENTIALS_FILE: {e}"))?;
    let fcm = Fcm::new(&creds).map_err(|e| format!("push notifications: {e}"))?;
    let project = fcm.project_id().to_string();
    let voip = apns_from_env()?;
    let voip_topic = voip.as_ref().map(|a| a.topic().to_string()).unwrap_or_default();
    let keys_file = keys_file()?;
    let panel = panel::Panel::from_env()?;
    let (keys_pages, mail) = (panel.is_some(), panel.as_ref().is_some_and(|p| p.sends_mail()));
    let gw = Gateway::with_panel(fcm, voip, &keys_file, panel, Proxy::from_env()?)?;
    let listen = Some(env("CHATAPP_LISTEN_ADDR")).filter(|a| !a.is_empty()).unwrap_or_else(|| ":8080".into());
    let addr = crate::listen_addr(&listen);
    let listener = crate::bind(&addr).map_err(|e| format!("listen {addr}: {e}"))?;
    let max_connections = match env("CHATAPP_MAX_CONNECTIONS") {
        v if v.is_empty() => DEFAULT_MAX_CONNECTIONS,
        v => v.parse::<usize>().ok().filter(|n| (16..=1_000_000).contains(n)).ok_or("CHATAPP_MAX_CONNECTIONS: must be a number from 16 to 1000000")?,
    };
    let totals = {
        let gw = gw.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            tick.tick().await;
            loop {
                tick.tick().await;
                gw.log_totals();
                if let Some(p) = &gw.panel {
                    p.cleanup();
                }
            }
        })
    };
    if voip_topic.is_empty() {
        info!("VoIP call pushes disabled (CHATAPP_APNS_KEY_FILE not set): iPhone calls arrive as a notification");
    } else {
        info!(topic = %voip_topic, "VoIP call pushes enabled");
    }
    if keys_pages {
        info!(mail, "key requests enabled: /register, /manage and /admin");
    } else {
        info!("key requests disabled (CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN not set): keys are made on the command line");
    }
    info!(addr = %listen, project_id = %project, keys = gw.reload(false).unwrap_or(0), "push gateway listening");
    serve_connections(listener, router(gw.clone()), max_connections, HEADER_READ_TIMEOUT, shutdown_signal()).await;
    totals.abort();
    gw.log_totals();
    info!("stopped");
    Ok(())
}

pub async fn run(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Serve => serve().await,
        cmd => {
            println!("{}", edit_keys(&keys_file()?, &cmd)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::gateway::{GatewayClient, GatewayVoip};
    use crate::push::testutil::{serve as fake, Seen};
    use crate::push::Notifier;
    use serde_json::json;

    const TEST_KEY: &str = include_str!("push/testdata/test-rsa.pem");

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn parses_commands() {
        assert_eq!(parse(&args("reports list")).unwrap(), None);
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(parse(&args("push-gateway")).unwrap(), Some(Command::Serve));
        assert_eq!(parse(&args("push-gateway keys list")).unwrap(), Some(Command::List));
        assert_eq!(
            parse(&args("push-gateway keys add chris")).unwrap(),
            Some(Command::Add { name: "chris".into(), per_minute: DEFAULT_PER_MINUTE, per_day: DEFAULT_PER_DAY })
        );
        assert_eq!(
            parse(&args("push-gateway keys add --per-minute 5 big.example --per-day=70")).unwrap(),
            Some(Command::Add { name: "big.example".into(), per_minute: 5, per_day: 70 })
        );
        assert_eq!(parse(&args("push-gateway keys disable chris")).unwrap(), Some(Command::Disable { name: "chris".into() }));
        assert_eq!(parse(&args("push-gateway keys enable chris")).unwrap(), Some(Command::Enable { name: "chris".into() }));
        assert_eq!(parse(&args("push-gateway keys remove chris")).unwrap(), Some(Command::Remove { name: "chris".into() }));
        for bad in [
            "push-gateway keys",
            "push-gateway keys add",
            "push-gateway keys add Chris",
            "push-gateway keys add a b",
            "push-gateway keys add a --per-minute",
            "push-gateway keys add a --per-minute 0",
            "push-gateway keys add a --quota 5",
            "push-gateway keys disable",
            "push-gateway serve",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    fn extract_key(printed: &str) -> String {
        printed.lines().find(|l| l.starts_with(KEY_PREFIX)).expect("the key is printed").to_string()
    }

    #[test]
    fn keys_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        assert_eq!(edit_keys(&path, &Command::List).unwrap(), "no keys");
        let printed = edit_keys(&path, &Command::Add { name: "chris".into(), per_minute: 3, per_day: 9 }).unwrap();
        let key = extract_key(&printed);
        assert!(valid_key(&key) && key.len() > 40);
        // The file holds the hash, never the key.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&key) && text.contains(&key_hash(&key)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0, "readable by its owner only");
        }
        assert!(edit_keys(&path, &Command::Add { name: "chris".into(), per_minute: 1, per_day: 1 }).is_err());
        edit_keys(&path, &Command::Add { name: "other".into(), per_minute: 1, per_day: 1 }).unwrap();
        edit_keys(&path, &Command::Disable { name: "chris".into() }).unwrap();
        let keys = read_keys(&path).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys[0].disabled && !keys[1].disabled);
        assert_eq!((keys[0].per_minute, keys[0].per_day), (3, 9));
        let list = edit_keys(&path, &Command::List).unwrap();
        assert!(list.contains("chris") && list.contains("disabled") && list.contains("active"));
        edit_keys(&path, &Command::Enable { name: "chris".into() }).unwrap();
        edit_keys(&path, &Command::Remove { name: "other".into() }).unwrap();
        assert!(edit_keys(&path, &Command::Remove { name: "other".into() }).is_err());
        let keys = read_keys(&path).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(!keys[0].disabled);
        // A damaged file is an error, not an empty list.
        std::fs::write(&path, "{not json").unwrap();
        assert!(read_keys(&path).is_err());
        std::fs::write(&path, r#"[{"name":"a","hash":"zz","per_minute":1,"per_day":1}]"#).unwrap();
        assert!(read_keys(&path).is_err());
    }

    struct Setup {
        _dir: tempfile::TempDir,
        keys: PathBuf,
        url: String,
        fcm_seen: Arc<Mutex<Vec<Seen>>>,
        apns_seen: Arc<Mutex<Vec<Seen>>>,
        gw: Arc<Gateway>,
    }

    const APNS_KEY: &[u8] = include_bytes!("push/testdata/test-apns.p8");
    const VOIP_TOKEN: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    /// A gateway on a local port in front of a scripted stand-in for FCM.
    async fn setup(fcm_script: Vec<(u16, &'static str)>) -> Setup {
        setup_with(fcm_script, None).await
    }

    /// With `apns_script`, the gateway also has an APNs key, in front of a stand-in for APNs.
    async fn setup_with(fcm_script: Vec<(u16, &'static str)>, apns_script: Option<Vec<(u16, &'static str)>>) -> Setup {
        let (fcm_base, fcm_seen) = fake(fcm_script).await;
        let mut apns_seen = Arc::new(Mutex::new(Vec::new()));
        let mut apns = None;
        if let Some(script) = apns_script {
            let (base, seen) = fake(script).await;
            apns_seen = seen;
            apns = Some(Apns::with_endpoint(APNS_KEY, "ABC123DEFG", "ABCDE12345", "pm.dialog.chat.voip", &base).unwrap());
        }
        let creds = json!({
            "type": "service_account",
            "project_id": "dialog-test",
            "client_email": "push@dialog-test.iam.gserviceaccount.com",
            "private_key": TEST_KEY,
            "private_key_id": "kid-1",
            "token_uri": format!("{fcm_base}/token"),
        })
        .to_string();
        let fcm = Fcm::with_endpoint(creds.as_bytes(), &fcm_base).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys.json");
        let gw = Gateway::new(fcm, apns, &keys).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = router(gw.clone());
        tokio::spawn(serve_connections(listener, app, 64, HEADER_READ_TIMEOUT, std::future::pending()));
        Setup { _dir: dir, keys, url, fcm_seen, apns_seen, gw }
    }

    fn add(s: &Setup, name: &str, per_minute: u32, per_day: u32) -> String {
        extract_key(&edit_keys(&s.keys, &Command::Add { name: name.into(), per_minute, per_day }).unwrap())
    }

    /// The bodies of the pushes FCM was asked to send.
    fn fcm_pushes(s: &Setup) -> Vec<serde_json::Value> {
        s.fcm_seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path.ends_with("/messages:send"))
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .collect()
    }

    async fn post(s: &Setup, key: &str, body: &str) -> (u16, String, Option<String>) {
        post_to(s, "/v1/push", key, body).await
    }

    async fn post_to(s: &Setup, path: &str, key: &str, body: &str) -> (u16, String, Option<String>) {
        let resp = reqwest::Client::new()
            .post(format!("{}{path}", s.url))
            .bearer_auth(key)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let retry = resp.headers().get("retry-after").map(|v| v.to_str().unwrap().to_string());
        (status, resp.text().await.unwrap(), retry)
    }

    /// A server's notifier, through the gateway, to the push provider: the same push the
    /// server would have sent with credentials of its own.
    #[tokio::test]
    async fn a_server_pushes_through_the_gateway() {
        let s = setup(vec![(200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        let client = GatewayClient::new(&s.url, &key).unwrap();
        client.send("device-token-1", "tag1", &Wake::Message).await.unwrap();
        client.send("device-token-1", "", &Wake::Call { call_id: "c-1".into() }).await.unwrap();
        let pushes = fcm_pushes(&s);
        assert_eq!(pushes.len(), 2);
        let now = crate::now_millis() as u64 / 1000;
        let direct = crate::push::fcm::message_body("device-token-1", "tag1", &Wake::Message, now);
        assert_eq!(pushes[0], direct);
        client.send("device-token-1", "tag1", &Wake::QuietMessage).await.unwrap();
        assert_eq!(fcm_pushes(&s)[2], crate::push::fcm::message_body("device-token-1", "tag1", &Wake::QuietMessage, now));
        assert_eq!(pushes[1]["message"]["token"], "device-token-1");
        assert_eq!(pushes[1]["message"]["data"], json!({"type": "call", "call_id": "c-1"}));
        assert_eq!(pushes[1]["message"]["apns"]["payload"]["aps"]["alert"], json!({"loc-key": "INCOMING_CALL"}));
    }

    #[tokio::test]
    async fn only_known_and_active_keys() {
        let s = setup(vec![(200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        let body = r#"{"token":"tok","type":"message"}"#;
        assert_eq!(post(&s, "dpg_not-a-key", body).await.0, 401);
        assert_eq!(post(&s, "", body).await.0, 401);
        // The key's hash is not a key.
        assert_eq!(post(&s, &key_hash(&key), body).await.0, 401);
        assert_eq!(post(&s, &key, body).await.0, 204);
        // Turned off, on again, removed: the running gateway follows the file.
        edit_keys(&s.keys, &Command::Disable { name: "chris".into() }).unwrap();
        let (status, text, _) = post(&s, &key, body).await;
        assert_eq!(status, 403);
        assert!(text.contains("turned off"));
        edit_keys(&s.keys, &Command::Enable { name: "chris".into() }).unwrap();
        assert_eq!(post(&s, &key, body).await.0, 204);
        edit_keys(&s.keys, &Command::Remove { name: "chris".into() }).unwrap();
        assert_eq!(post(&s, &key, body).await.0, 401);
        assert_eq!(fcm_pushes(&s).len(), 2, "nothing reaches the provider without a valid key");
        // A damaged file keeps the keys read before it.
        let key2 = add(&s, "second", 100, 100);
        assert_eq!(post(&s, &key2, body).await.0, 204);
        std::fs::write(&s.keys, "{damaged").unwrap();
        assert_eq!(post(&s, &key2, body).await.0, 204);
    }

    /// What the gateway answers, within `wait`, to `bytes` sent on a connection of their own
    /// that stays open (empty: nothing yet).
    async fn answer_to(s: &Setup, bytes: &str, wait: Duration) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut conn = tokio::net::TcpStream::connect(s.url.trim_start_matches("http://")).await.unwrap();
        conn.write_all(bytes.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(wait, conn.read(&mut buf)).await {
            Ok(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
            _ => String::new(),
        }
    }

    /// Without a known key the gateway answers at once, and does not wait for the body.
    #[tokio::test]
    async fn the_key_is_checked_before_the_body_is_read() {
        let s = setup(vec![(200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        // A request whose body never arrives whole.
        let request = |key: &str| format!("POST /v1/push HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{");
        let got = answer_to(&s, &request("dpg_not-a-key"), Duration::from_secs(5)).await;
        assert!(got.starts_with("HTTP/1.1 401"), "{got}");
        // With a key, the rest of the body is waited for.
        assert_eq!(answer_to(&s, &request(&key), Duration::from_millis(300)).await, "");
        assert!(fcm_pushes(&s).is_empty());
    }

    /// A body that does not arrive in time, or is larger than any push request, is not waited for.
    #[tokio::test]
    async fn bodies_have_a_deadline_and_a_size() {
        let never = Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        assert_eq!(read_body(never, Duration::from_millis(50)).await.unwrap_err().status(), StatusCode::REQUEST_TIMEOUT);
        let large = Body::from(vec![b'a'; MAX_BODY + 1]);
        assert_eq!(read_body(large, Duration::from_secs(5)).await.unwrap_err().status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(read_body(Body::from("{}"), Duration::from_secs(5)).await.unwrap(), "{}");
    }

    /// At most `max_connections` connections are served at once, and one that sends no request
    /// is closed after the time allowed for the headers.
    #[tokio::test]
    async fn connections_are_limited_in_number_and_time() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        tokio::spawn(serve_connections(listener, app, 1, Duration::from_millis(800), std::future::pending()));
        // The only place is taken by a connection that says nothing.
        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let get_health = |timeout: Duration| reqwest::Client::new().get(format!("http://{addr}/healthz")).timeout(timeout).send();
        assert!(get_health(Duration::from_millis(200)).await.is_err(), "a second connection waits");
        // It is closed when its time for the headers is over, and the next one is served.
        let mut buf = [0u8; 256];
        let closed = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match idle.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the idle connection is closed");
        assert_eq!(get_health(Duration::from_secs(10)).await.unwrap().text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn refuses_malformed_requests() {
        let s = setup(vec![(200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        let long = format!(r#"{{"token":"{}","type":"message"}}"#, "a".repeat(MAX_TOKEN_LEN + 1));
        for body in [
            "",
            "not json",
            r#"{"type":"message"}"#,
            r#"{"token":"","type":"message"}"#,
            r#"{"token":"a b","type":"message"}"#,
            r#"{"token":"tok"}"#,
            r#"{"token":"tok","type":"other"}"#,
            r#"{"token":"tok","type":"call"}"#,
            r#"{"token":"tok","type":"call","call_id":"a b"}"#,
            r#"{"token":"tok","type":"message","call_id":"c"}"#,
            r#"{"token":"tok","type":"message","tag":"a/b"}"#,
            long.as_str(),
        ] {
            assert_eq!(post(&s, &key, body).await.0, 400, "{body}");
        }
        // Larger than any push request.
        let huge = format!(r#"{{"token":"tok","type":"message","x":"{}"}}"#, "a".repeat(MAX_BODY));
        assert_eq!(post(&s, &key, &huge).await.0, 413);
        assert!(fcm_pushes(&s).is_empty());
        // Other paths and methods do not exist.
        let c = reqwest::Client::new();
        assert_eq!(c.get(format!("{}/v1/push", s.url)).send().await.unwrap().status().as_u16(), 405);
        assert_eq!(c.get(format!("{}/v1/info", s.url)).send().await.unwrap().status().as_u16(), 404);
        assert_eq!(c.get(format!("{}/healthz", s.url)).send().await.unwrap().text().await.unwrap(), "ok");
        // The address itself says that the gateway runs, and nothing about its keys.
        let page = c.get(format!("{}/", s.url)).send().await.unwrap();
        assert_eq!(page.status().as_u16(), 200);
        assert!(page.headers()["content-type"].to_str().unwrap().starts_with("text/html"));
        let text = page.text().await.unwrap();
        assert!(text.contains("Online") && !text.contains("chris"));
    }

    #[tokio::test]
    async fn quotas_per_key() {
        let s = setup(vec![(200, "{}")]).await;
        let small = add(&s, "small", 2, 100);
        let other = add(&s, "other", 100, 3);
        let body = r#"{"token":"tok","type":"message"}"#;
        assert_eq!(post(&s, &small, body).await.0, 204);
        assert_eq!(post(&s, &small, body).await.0, 204);
        let (status, _, retry) = post(&s, &small, body).await;
        assert_eq!(status, 429);
        let secs: u64 = retry.expect("says when to try again").parse().unwrap();
        assert!((1..=60).contains(&secs));
        // One key's quota is not another's.
        for _ in 0..3 {
            assert_eq!(post(&s, &other, body).await.0, 204);
        }
        // The day's quota, with the wait until the day ends.
        let (status, _, retry) = post(&s, &other, body).await;
        assert_eq!(status, 429);
        assert!(retry.unwrap().parse::<u64>().unwrap() <= 86_400);
        assert_eq!(fcm_pushes(&s).len(), 5);
        // A new minute and a new day start the counts again.
        let entry = |name: &str| read_keys(&s.keys).unwrap().into_iter().find(|k| k.name == name).unwrap();
        let today = unix_now() / 86_400;
        let later = Instant::now() + Duration::from_secs(61);
        assert!(matches!(s.gw.admit(&entry("small"), later, today), Admit::Ok));
        assert!(matches!(s.gw.admit(&entry("other"), later, today), Admit::Limited(_)));
        assert!(matches!(s.gw.admit(&entry("other"), later, today + 1), Admit::Ok));
        // A malformed request does not use up the quota.
        let third = add(&s, "third", 1, 100);
        assert_eq!(post(&s, &third, "not json").await.0, 400);
        assert_eq!(post(&s, &third, body).await.0, 204);
    }

    #[tokio::test]
    async fn provider_answers_reach_the_server() {
        // A token the provider no longer knows: the server is told to forget it.
        let s = setup(vec![(
            404,
            r#"{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}"#,
        )])
        .await;
        let key = add(&s, "chris", 100, 100);
        let client = GatewayClient::new(&s.url, &key).unwrap();
        match client.send("secret-device-token", "", &Wake::Message).await {
            Err(PushError::InvalidToken(m)) => assert!(!m.contains("secret-device-token")),
            other => panic!("unexpected {other:?}"),
        }
        let (status, text, _) = post(&s, &key, r#"{"token":"secret-device-token","type":"message"}"#).await;
        assert_eq!(status, 410);
        assert!(!text.contains("secret-device-token"));

        // The provider refuses the gateway's own credentials: not the server's to retry.
        let s = setup(vec![(403, r#"{"error":{"status":"PERMISSION_DENIED"}}"#)]).await;
        let key = add(&s, "chris", 100, 100);
        assert_eq!(post(&s, &key, r#"{"token":"tok","type":"message"}"#).await.0, 502);
        assert_eq!(fcm_pushes(&s).len(), 1);

        // A temporary failure is passed on with the provider's wait, and the server's retry
        // gets through.
        let s = setup(vec![(503, "{}"), (200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        let client = GatewayClient::new(&s.url, &key).unwrap();
        client.send("tok", "", &Wake::Message).await.unwrap();
        assert_eq!(fcm_pushes(&s).len(), 2, "one attempt per request at the gateway");
    }

    /// A call for an iPhone: the server's VoIP notifier, through the gateway, to APNs, as
    /// the same VoIP push a server with an APNs key of its own sends.
    #[tokio::test]
    async fn iphone_calls_ring_through_the_gateway() {
        let s = setup_with(vec![(200, "{}")], Some(vec![(200, ""), (410, r#"{"reason":"Unregistered"}"#)])).await;
        let key = add(&s, "chris", 100, 100);
        let voip = GatewayVoip::new(Arc::new(GatewayClient::new(&s.url, &key).unwrap()));
        let call = Wake::Call { call_id: "c-1".into() };
        voip.send(VOIP_TOKEN, "tag1", &call).await.unwrap();
        {
            let seen = s.apns_seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].path, format!("/3/device/{VOIP_TOKEN}"));
            assert_eq!(seen[0].headers["apns-push-type"], "voip");
            assert_eq!(seen[0].headers["apns-topic"], "pm.dialog.chat.voip");
            let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
            assert_eq!(body, json!({"aps": {}, "type": "call", "call_id": "c-1", "p": "tag1"}));
        }
        // A token Apple no longer knows: the server is told to forget it, without the token.
        match voip.send(VOIP_TOKEN, "", &call).await {
            Err(PushError::InvalidToken(m)) => assert!(!m.contains(VOIP_TOKEN)),
            other => panic!("unexpected {other:?}"),
        }
        assert!(fcm_pushes(&s).is_empty(), "a VoIP push never goes to the other provider");
    }

    #[tokio::test]
    async fn voip_requests_are_checked_like_the_others() {
        let s = setup_with(vec![(200, "{}")], Some(vec![(200, "")])).await;
        let key = add(&s, "chris", 1, 100);
        let call = format!(r#"{{"token":"{VOIP_TOKEN}","type":"call","call_id":"c-1"}}"#);
        assert_eq!(post_to(&s, "/v1/push/voip", "dpg_not-a-key", &call).await.0, 401);
        let long = format!(r#"{{"token":"{}","type":"call","call_id":"c"}}"#, "a".repeat(MAX_VOIP_TOKEN_LEN + 1));
        for body in [
            // Not a call: Apple ends VoIP delivery to an app that gets such pushes.
            format!(r#"{{"token":"{VOIP_TOKEN}","type":"message"}}"#),
            format!(r#"{{"token":"{VOIP_TOKEN}","type":"call"}}"#),
            // Not an APNs token (it would become part of the address asked from Apple).
            r#"{"token":"../x","type":"call","call_id":"c"}"#.to_string(),
            r#"{"token":"fcm:token_1","type":"call","call_id":"c"}"#.to_string(),
            long,
        ] {
            assert_eq!(post_to(&s, "/v1/push/voip", &key, &body).await.0, 400, "{body}");
        }
        assert!(s.apns_seen.lock().unwrap().is_empty());
        // The same quota as the other pushes of the key.
        assert_eq!(post_to(&s, "/v1/push/voip", &key, &call).await.0, 204);
        assert_eq!(post_to(&s, "/v1/push/voip", &key, &call).await.0, 429);
        assert_eq!(post(&s, &key, r#"{"token":"tok","type":"message"}"#).await.0, 429);
        assert_eq!(s.apns_seen.lock().unwrap().len(), 1);
    }

    /// A gateway without an APNs key says so, and the server stops asking: its calls go out
    /// as ordinary pushes.
    #[tokio::test]
    async fn a_gateway_without_an_apns_key_sends_no_voip() {
        let s = setup(vec![(200, "{}")]).await;
        let key = add(&s, "chris", 100, 100);
        let call = format!(r#"{{"token":"{VOIP_TOKEN}","type":"call","call_id":"c-1"}}"#);
        let (status, text, _) = post_to(&s, "/v1/push/voip", &key, &call).await;
        assert_eq!(status, 501);
        assert!(text.contains("no VoIP"));
        assert_eq!(post_to(&s, "/v1/push/voip", "dpg_not-a-key", &call).await.0, 401);
        let voip = GatewayVoip::new(Arc::new(GatewayClient::new(&s.url, &key).unwrap()));
        assert!(matches!(voip.send(VOIP_TOKEN, "", &Wake::Call { call_id: "c".into() }).await, Err(PushError::Other(_))));
        assert!(fcm_pushes(&s).is_empty());
    }
    // -----------------------------------------------------------------------------------
    // The pages for keys (panel.rs)

    const ADMIN: &str = "test-admin-token-of-enough-length";

    async fn setup_panel() -> Setup {
        let (fcm_base, fcm_seen) = fake(vec![(200, "{}")]).await;
        let creds = json!({
            "type": "service_account",
            "project_id": "dialog-test",
            "client_email": "push@dialog-test.iam.gserviceaccount.com",
            "private_key": TEST_KEY,
            "private_key_id": "kid-1",
            "token_uri": format!("{fcm_base}/token"),
        })
        .to_string();
        let fcm = Fcm::with_endpoint(creds.as_bytes(), &fcm_base).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys.json");
        let gw = Gateway::with_panel(fcm, None, &keys, Some(panel::Panel::for_test(ADMIN)), Proxy { header: "x-forwarded-for".into(), trusted: Vec::new() }).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = router(gw.clone());
        tokio::spawn(serve_connections(listener, app, 64, HEADER_READ_TIMEOUT, std::future::pending()));
        Setup { _dir: dir, keys, url, fcm_seen, apns_seen: Arc::new(Mutex::new(Vec::new())), gw }
    }

    /// Sends a form as a browser does; the status and the page.
    async fn form(s: &Setup, path: &str, fields: &[(&str, &str)]) -> (u16, String) {
        form_from(s, "198.51.100.1", path, fields).await
    }

    /// As the reverse proxy passes on a request of the client at `ip`.
    async fn form_from(s: &Setup, ip: &str, path: &str, fields: &[(&str, &str)]) -> (u16, String) {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
        let resp = reqwest::Client::new()
            .post(format!("{}{path}", s.url))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-forwarded-for", ip)
            .body(body)
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    async fn page(s: &Setup, path: &str) -> (u16, String) {
        let resp = reqwest::get(format!("{}{path}", s.url)).await.unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }

    /// The first secret with `prefix` on a page.
    fn secret(html: &str, prefix: &str) -> Option<String> {
        let at = html.find(prefix)?;
        Some(html[at..].chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')).collect())
    }

    async fn ask(s: &Setup, server: &str) -> String {
        let (status, html) = form(s, "/register", &[("server", server), ("note", "Five friends."), ("contact", "")]).await;
        assert_eq!(status, 200, "{html}");
        secret(&html, "dpm_").expect("the management code is shown")
    }

    const PUSH: &str = r#"{"token":"tok","type":"message"}"#;

    #[tokio::test]
    async fn without_an_admin_token_there_are_no_key_pages() {
        let s = setup(vec![]).await;
        for path in ["/register", "/manage", "/admin"] {
            assert_eq!(page(&s, path).await.0, 404, "{path}");
            assert_eq!(form(&s, path, &[("server", "x"), ("note", "y")]).await.0, 404, "{path}");
        }
        assert!(!page(&s, "/").await.1.contains("/register"));
        assert!(read_keys(&s.keys).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_key_is_asked_for_accepted_created_and_replaced() {
        let s = setup_panel().await;
        assert!(page(&s, "/").await.1.contains("/register"));
        assert_eq!(page(&s, "/register").await.0, 200);
        let code = ask(&s, "https://chat.example.org").await;
        assert!(code.len() > 40);

        // The file holds what was asked and the code's hash, never the code; no key exists.
        let text = std::fs::read_to_string(&s.keys).unwrap();
        assert!(!text.contains(&code) && text.contains(&key_hash(&code)));
        let keys = read_keys(&s.keys).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!((keys[0].name.as_str(), keys[0].status, keys[0].hash.as_str()), ("chat.example.org", Status::Pending, ""));
        assert_eq!((keys[0].per_minute, keys[0].per_day), (DEFAULT_PER_MINUTE, DEFAULT_PER_DAY));

        // Before the operator accepts: the owner sees that it waits and cannot create a key.
        let (status, html) = form(&s, "/manage", &[("code", &code)]).await;
        assert!(status == 200 && html.contains("Waiting for the operator") && !html.contains("Create my key"), "{html}");
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "key")]).await;
        assert!(html.contains("not accepted") && secret(&html, KEY_PREFIX).is_none(), "{html}");
        assert_eq!(read_keys(&s.keys).unwrap()[0].hash, "");
        // The management code is not a key, and a wrong code opens nothing.
        assert_eq!(post(&s, &code, PUSH).await.0, 401);
        let (status, html) = form(&s, "/manage", &[("code", "dpm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]).await;
        assert!(status == 401 && !html.contains("chat.example.org"));
        assert_eq!(form(&s, "/manage", &[("code", "chat.example.org")]).await.0, 401);

        // The operator: nothing without the token, the request with it.
        assert_eq!(page(&s, "/admin").await.0, 200);
        let (status, html) = form(&s, "/admin", &[("token", "wrong-token-wrong-token-wrong")]).await;
        assert!(status == 401 && !html.contains("chat.example.org"));
        let (status, html) = form(&s, "/admin", &[("token", ADMIN), ("action", "approve"), ("name", "chat.example.org")]).await;
        assert_eq!(status, 200, "{html}");
        assert!(html.contains("chat.example.org accepted"));
        // A wrong token changes nothing, whatever it asks for.
        form(&s, "/admin", &[("token", "wrong-token-wrong-token-wrong"), ("action", "remove"), ("name", "chat.example.org")]).await;
        let keys = read_keys(&s.keys).unwrap();
        assert_eq!((keys.len(), keys[0].status, keys[0].hash.as_str()), (1, Status::Active, ""));

        // Accepted: the owner creates the key, which is shown once and works.
        let (_, html) = form(&s, "/manage", &[("code", &code)]).await;
        assert!(html.contains("Create my key") && secret(&html, KEY_PREFIX).is_none());
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "key")]).await;
        let key = secret(&html, KEY_PREFIX).expect("the key is shown");
        assert!(valid_key(&key) && html.contains("CHATAPP_PUSH_GATEWAY_KEY="));
        let text = std::fs::read_to_string(&s.keys).unwrap();
        assert!(!text.contains(&key) && text.contains(&key_hash(&key)));
        assert_eq!(post(&s, &key, PUSH).await.0, 204);
        let (_, html) = form(&s, "/manage", &[("code", &code)]).await;
        assert!(html.contains("Replace my key") && secret(&html, KEY_PREFIX).is_none(), "the key is not shown again");

        // Replaced: the old key stops at once.
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "key")]).await;
        let key2 = secret(&html, KEY_PREFIX).unwrap();
        assert_ne!(key, key2);
        assert_eq!(post(&s, &key, PUSH).await.0, 401);
        assert_eq!(post(&s, &key2, PUSH).await.0, 204);

        // Turned off by the operator: no pushes, and no way around it with a new key.
        form(&s, "/admin", &[("token", ADMIN), ("action", "disable"), ("name", "chat.example.org")]).await;
        assert_eq!(post(&s, &key2, PUSH).await.0, 403);
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "key")]).await;
        assert!(html.contains("turned this key off") && secret(&html, KEY_PREFIX).is_none());
        assert_eq!(post(&s, &key2, PUSH).await.0, 403);
        form(&s, "/admin", &[("token", ADMIN), ("action", "enable"), ("name", "chat.example.org")]).await;
        assert_eq!(post(&s, &key2, PUSH).await.0, 204);

        // The quota is the operator's.
        let quota = [("token", ADMIN), ("action", "quota"), ("name", "chat.example.org"), ("per_minute", "7"), ("per_day", "0")];
        assert!(form(&s, "/admin", &quota).await.1.contains("A quota is a number"));
        let quota = [("token", ADMIN), ("action", "quota"), ("name", "chat.example.org"), ("per_minute", "7"), ("per_day", "70")];
        form(&s, "/admin", &quota).await;
        let k = read_keys(&s.keys).unwrap().remove(0);
        assert_eq!((k.per_minute, k.per_day), (7, 70));

        // Refused after all: the key is gone, and the owner cannot make another.
        form(&s, "/admin", &[("token", ADMIN), ("action", "reject"), ("name", "chat.example.org")]).await;
        assert_eq!(post(&s, &key2, PUSH).await.0, 401);
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "key")]).await;
        assert!(html.contains("did not accept") && secret(&html, KEY_PREFIX).is_none());

        // The owner ends the entry: only with the box ticked.
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "delete")]).await;
        assert!(html.contains("Tick the box"));
        assert_eq!(read_keys(&s.keys).unwrap().len(), 1);
        let (_, html) = form(&s, "/manage", &[("code", &code), ("action", "delete"), ("confirm", "yes")]).await;
        assert!(html.contains("Your entry is gone"));
        assert!(read_keys(&s.keys).unwrap().is_empty());
        assert_eq!(form(&s, "/manage", &[("code", &code)]).await.0, 401);
        assert_eq!(fcm_pushes(&s).len(), 3, "only the pushes of a working key reached the provider");
    }

    #[tokio::test]
    async fn what_people_write_is_shown_as_text_and_requests_are_limited() {
        let s = setup_panel().await;
        let (status, html) =
            form(&s, "/register", &[("server", "<script>alert(1)</script>"), ("note", "<b>hi</b> & \"bye\""), ("contact", "<i>me</i>")]).await;
        assert_eq!(status, 200);
        assert!(!html.contains("<script>"));
        let (_, html) = form(&s, "/admin", &[("token", ADMIN)]).await;
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && html.contains("&lt;b&gt;hi&lt;/b&gt; &amp; &quot;bye&quot;"));
        assert!(html.contains("&lt;i&gt;me&lt;/i&gt;") && !html.contains("<script>") && !html.contains("<b>hi"));
        assert!(html.contains("Waiting for you (1)"));

        // Missing or oversized fields, and a filled trap, make no entry.
        assert_eq!(form(&s, "/register", &[("server", ""), ("note", "x")]).await.0, 400);
        assert_eq!(form(&s, "/register", &[("server", "x"), ("note", "")]).await.0, 400);
        let long = "x".repeat(81);
        assert_eq!(form(&s, "/register", &[("server", long.as_str()), ("note", "x")]).await.0, 400);
        assert_eq!(form(&s, "/register", &[("server", "x"), ("note", "y"), ("website", "http://spam")]).await.0, 429);
        assert_eq!(read_keys(&s.keys).unwrap().len(), 1);

        // Two servers of the same name get two entries, each with a code of its own.
        let (a, b) = (ask(&s, "chat.example.org").await, ask(&s, "chat.example.org").await);
        assert_ne!(a, b);
        let names: Vec<String> = read_keys(&s.keys).unwrap().into_iter().map(|k| k.name).collect();
        assert_eq!(names, ["script-alert-1", "chat.example.org", "chat.example.org-2"]);
        form(&s, "/admin", &[("token", ADMIN), ("action", "approve"), ("name", "chat.example.org-2")]).await;
        assert!(form(&s, "/manage", &[("code", &a)]).await.1.contains("Waiting for the operator"));
        assert!(form(&s, "/manage", &[("code", &b)]).await.1.contains("Create my key"));

        // Five requests an hour from everyone together; the sixth waits.
        ask(&s, "four.example").await;
        ask(&s, "five.example").await;
        let (status, html) = form(&s, "/register", &[("server", "six.example"), ("note", "x")]).await;
        assert!(status == 429 && html.contains("Too many requests"), "{html}");
        assert_eq!(read_keys(&s.keys).unwrap().len(), 5);
    }

    #[tokio::test]
    async fn wrong_admin_tokens_are_slowed_down() {
        let s = setup_panel().await;
        for _ in 0..10 {
            assert_eq!(form(&s, "/admin", &[("token", "wrong-token-wrong-token-wrong")]).await.0, 401);
        }
        assert_eq!(form(&s, "/admin", &[("token", "wrong-token-wrong-token-wrong")]).await.0, 429);
        // Another address has a budget of its own, and the operator is never locked out: the
        // token is too long to be found by trying.
        assert_eq!(form_from(&s, "203.0.113.9", "/admin", &[("token", "wrong-token-wrong-token-wrong")]).await.0, 401);
        assert_eq!(form(&s, "/admin", &[("token", ADMIN)]).await.0, 200);
    }

    #[tokio::test]
    async fn management_codes_are_limited_per_address_and_per_code() {
        let s = setup_panel().await;
        let code = ask(&s, "chat.example.org").await;
        for _ in 0..20 {
            assert_eq!(form(&s, "/manage", &[("code", "dpm_unknown")]).await.0, 401);
        }
        assert_eq!(form(&s, "/manage", &[("code", "dpm_unknown")]).await.0, 429);
        assert_eq!(form_from(&s, "203.0.113.9", "/manage", &[("code", "dpm_unknown")]).await.0, 401);
        // A right code still opens its entry, up to its own limit.
        for _ in 0..30 {
            assert_eq!(form(&s, "/manage", &[("code", &code)]).await.0, 200);
        }
        assert_eq!(form(&s, "/manage", &[("code", &code)]).await.0, 429);
    }

    #[tokio::test]
    async fn one_address_does_not_use_up_the_requests_of_others() {
        let s = setup_panel().await;
        let from = |ip: &'static str| form_from(&s, ip, "/register", &[("server", "x"), ("note", "y"), ("contact", "")]);
        for _ in 0..5 {
            assert_eq!(from("203.0.113.1").await.0, 200);
        }
        assert_eq!(from("203.0.113.1").await.0, 429);
        assert_eq!(from("203.0.113.2").await.0, 200);
    }

    #[test]
    fn requests_on_the_command_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.json");
        let made = extract_key(&edit_keys(&path, &Command::Add { name: "chris".into(), per_minute: 1, per_day: 1 }).unwrap());
        let mut keys = read_keys(&path).unwrap();
        keys.push(KeyEntry {
            name: "asked".into(),
            per_minute: 1,
            per_day: 1,
            status: Status::Pending,
            manage: key_hash("dpm_code"),
            server: "chat.example.org".into(),
            ..KeyEntry::default()
        });
        write_keys(&path, &keys).unwrap();
        // A key made before the pages existed reads as before, and is written as before.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("\"status\"").count(), 1);
        assert!(text.contains(&key_hash(&made)));
        let list = edit_keys(&path, &Command::List).unwrap();
        assert!(list.contains("pending") && list.contains("active"));
        assert_eq!(parse(&args("push-gateway keys approve asked")).unwrap(), Some(Command::Approve { name: "asked".into() }));
        assert_eq!(parse(&args("push-gateway keys reject asked")).unwrap(), Some(Command::Reject { name: "asked".into() }));
        edit_keys(&path, &Command::Approve { name: "asked".into() }).unwrap();
        assert!(edit_keys(&path, &Command::List).unwrap().contains("accepted, no key yet"));
        assert!(edit_keys(&path, &Command::Approve { name: "asked".into() }).is_err());
        edit_keys(&path, &Command::Reject { name: "asked".into() }).unwrap();
        assert!(edit_keys(&path, &Command::List).unwrap().contains("rejected"));
        // A key made on the command line has no owner to hand it back to.
        assert!(edit_keys(&path, &Command::Reject { name: "chris".into() }).is_err());
        // A file with a key on an entry that is not accepted, or an entry nobody can use, is refused.
        let h = key_hash("x");
        std::fs::write(&path, format!(r#"[{{"name":"a","hash":"{h}","per_minute":1,"per_day":1,"status":"pending","manage":"{h}"}}]"#)).unwrap();
        assert!(read_keys(&path).is_err());
        std::fs::write(&path, r#"[{"name":"a","per_minute":1,"per_day":1}]"#).unwrap();
        assert!(read_keys(&path).is_err());
    }

}
