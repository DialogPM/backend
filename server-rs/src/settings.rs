//! Settings an admin can change at runtime (PUT /v1/admin/settings, docs/ADMIN-API.md).
//! Defaults come from the environment (`Config`); overrides are stored in `admin_settings`
//! and applied at startup, so they survive restarts. Handlers read the current values with
//! `st.settings.get()`.

use std::sync::{Arc, RwLock};

use serde_json::{json, Map, Value};
use sqlx::MySqlPool;

use crate::call_rules::{self, VideoModel};
use crate::config::Config;
use crate::validate::valid_phone;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub registration_enabled: bool,
    /// Leading zero bits required by the registration proof-of-work; 0 disables it.
    pub pow_bits: i64,
    pub max_devices: i64,
    pub attachment_max_bytes: i64,
    /// Linked devices not seen for this many days are unlinked; 0 disables.
    pub inactive_device_days: i64,
    /// A login to an account at its device limit takes the place of the device idle the longest,
    /// if it was not used for this many hours; 0 = such a login is refused.
    pub login_replaces_idle_device_hours: i64,
    /// Undelivered messages (queued envelopes) are deleted after this many days.
    pub message_ttl_days: i64,
    /// Raise the proof-of-work automatically during a registration surge (adaptive_pow.rs).
    pub pow_adaptive: bool,
    /// Registrations per hour above which the difficulty goes up.
    pub pow_adaptive_threshold: i64,
    /// Ceiling of the adaptive difficulty (bits).
    pub pow_adaptive_max_bits: i64,
    /// Client versions announced in `/v1/info` (`client_versions`), in the order of
    /// [`VERSION_NAMES`], packed by [`parse_version`]; 0 = not announced. An app older than
    /// "latest" offers the update, one older than "min" requires it.
    pub client_versions: [i64; 6],
    /// Calls with someone who is not a contact go through the TURN relay only, so that a
    /// stranger never learns a user's IP address; costs the relay's bandwidth. Announced in
    /// `/v1/info` (`calls_relay_strangers`) and applied by the apps. Off unless an admin
    /// turns it on.
    pub calls_relay_strangers: bool,
    /// Whether the users' own "relay only" choice for calls counts. Announced in `/v1/info`
    /// (`calls_relay_policy`) and applied by the apps. [`RelayPolicy::User`] unless an admin
    /// changes it.
    pub calls_relay_policy: RelayPolicy,
    /// Large group calls go through the media server (server-sfu, `CHATAPP_SFU_URL`). Off
    /// unless turned on: `/v1/info` then says `sfu_enabled: false` and no admission token is
    /// issued, so every group call stays peer to peer. On has no effect without a media
    /// server configured ([`Settings::large_calls`]).
    pub calls_large_enabled: bool,
    /// Stories: announced in `/v1/info` (`stories_enabled`); while off the apps show nothing of
    /// them and no photo of a story is taken (api/attachments.rs). Off unless turned on.
    pub stories_enabled: bool,
    /// Phone numbers can be confirmed by a message the user sends (api/phone_confirm.rs). Off
    /// unless turned on; without effect while it is not configured ([`Settings::phone_confirm`]).
    pub phone_confirm_enabled: bool,
    /// The operator's number those messages are sent to, packed by [`parse_phone`]; 0 = none.
    pub phone_confirm_number: i64,
    /// Defaults of two per-device call settings of the mobile apps, announced in `/v1/info`
    /// (`defaults`); an app follows them until its user chooses for themself. Whether the
    /// phone's call screen and call notifications show who is calling (off: only the app's
    /// name). On unless an admin turns it off.
    pub default_call_show_caller: bool,
    /// Whether calls appear in the phone's own call history, from where they can be called
    /// back. On unless an admin turns it off.
    pub default_call_system_history: bool,
    /// How the apps behave in calls, announced in `/v1/info` (`call_rules`). A phone that is
    /// called gets its connection ready while it rings. On unless an admin turns it off.
    pub calls_prepare_ringing: bool,
    /// The caller sends its addresses while the other side rings, not after the answer. On unless
    /// an admin turns it off.
    pub calls_early_candidates: bool,
    /// Phones that send video with restrictions, by model (call_rules.rs). None by default.
    pub calls_video_models: Arc<[VideoModel]>,
    /// Phones that take the echo out in software, by model. None by default.
    pub calls_echo_models: Arc<[String]>,
    /// The apps offer calls without captures. On unless an admin turns it off.
    pub calls_no_capture: bool,
    /// Seconds someone in a conference has to agree to be recorded.
    pub calls_consent_seconds: i64,
}

/// Who decides whether calls go through the TURN relay only (`calls_relay_policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayPolicy {
    /// Each user's "relay only" setting is respected.
    User,
    /// That setting is ignored: every call tries the direct path, and the relay carries it only
    /// when there is none (TURN servers are still handed out).
    Direct,
    /// Every call goes through the relay only, whatever the user chose.
    Relay,
}

impl RelayPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayPolicy::User => "user",
            RelayPolicy::Direct => "direct",
            RelayPolicy::Relay => "relay",
        }
    }

    pub fn parse(v: &str) -> Option<RelayPolicy> {
        [RelayPolicy::User, RelayPolicy::Direct, RelayPolicy::Relay].into_iter().find(|p| p.as_str() == v)
    }
}

/// Version settings (strings "major.minor.patch", "" = not announced), per platform.
pub const VERSION_NAMES: [&str; 6] = [
    "client_latest_desktop",
    "client_min_desktop",
    "client_latest_android",
    "client_min_android",
    "client_latest_ios",
    "client_min_ios",
];

/// "1.2.3" as a comparable number (each part 0..=9999); "" is 0. None when malformed.
pub fn parse_version(v: &str) -> Option<i64> {
    if v.is_empty() {
        return Some(0);
    }
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut n = 0i64;
    for p in parts {
        if p.is_empty() || p.len() > 4 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        n = n * 10_000 + p.parse::<i64>().ok()?;
    }
    Some(n)
}

/// The inverse of [`parse_version`].
pub fn format_version(n: i64) -> String {
    if n <= 0 {
        return String::new();
    }
    format!("{}.{}.{}", n / 100_000_000, n / 10_000 % 10_000, n % 10_000)
}

/// An E.164 number ("+15550000000") as its digits; "" is 0. None when malformed.
pub fn parse_phone(v: &str) -> Option<i64> {
    if v.is_empty() {
        return Some(0);
    }
    if !valid_phone(v) {
        return None;
    }
    v[1..].parse().ok()
}

/// The inverse of [`parse_phone`].
pub fn format_phone(n: i64) -> String {
    if n <= 0 {
        return String::new();
    }
    format!("+{n}")
}

impl Settings {
    /// `client_versions` of `/v1/info`: {platform: {"latest", "min"}} with only what is set,
    /// None when nothing is announced.
    pub fn client_versions_json(&self) -> Option<Value> {
        let mut out = Map::new();
        for (i, platform) in ["desktop", "android", "ios"].into_iter().enumerate() {
            let mut m = Map::new();
            for (j, key) in ["latest", "min"].into_iter().enumerate() {
                let v = self.client_versions[i * 2 + j];
                if v > 0 {
                    m.insert(key.into(), Value::String(format_version(v)));
                }
            }
            if !m.is_empty() {
                out.insert(platform.into(), Value::Object(m));
            }
        }
        (!out.is_empty()).then_some(Value::Object(out))
    }
}

impl Settings {
    /// Whether large calls are offered: the media server is configured and the setting is on.
    /// What `/v1/info` announces as `sfu_enabled` and what the token endpoint checks.
    pub fn large_calls(&self, cfg: &Config) -> bool {
        self.calls_large_enabled && !cfg.sfu_url.is_empty()
    }

    /// Whether everything a confirmation by message needs is set: the number, here or in the
    /// environment, and the provider's secrets, in the environment only.
    pub fn phone_confirm_configured(&self, cfg: &Config) -> bool {
        self.phone_confirm_number > 0 && cfg.phone_confirm_secrets()
    }

    /// Whether confirming a phone number by message is offered: configured, and turned on.
    pub fn phone_confirm(&self, cfg: &Config) -> bool {
        self.phone_confirm_enabled && self.phone_confirm_configured(cfg)
    }

    /// `defaults` of `/v1/info`: the defaults of the apps' per-device settings. Always
    /// present, every key included.
    pub fn app_defaults_json(&self) -> Value {
        json!({
            "call_show_caller": self.default_call_show_caller,
            "call_system_history": self.default_call_system_history,
        })
    }

    /// `call_rules` of `/v1/info`. Always present, every key included.
    pub fn call_rules_json(&self) -> Value {
        json!({
            "prepare_ringing": self.calls_prepare_ringing,
            "early_candidates": self.calls_early_candidates,
            "video_models": call_rules::video_models_json(&self.calls_video_models),
            "echo_models": *self.calls_echo_models,
            "no_capture": self.calls_no_capture,
            "consent_seconds": self.calls_consent_seconds,
        })
    }

    pub fn from_config(c: &Config) -> Settings {
        Settings {
            registration_enabled: c.registration_enabled,
            pow_bits: c.registration_pow_bits,
            max_devices: c.max_devices,
            attachment_max_bytes: c.attachment_max_bytes,
            inactive_device_days: c.inactive_device_days,
            login_replaces_idle_device_hours: c.login_replaces_idle_device_hours,
            message_ttl_days: c.message_ttl_days,
            pow_adaptive: true,
            pow_adaptive_threshold: 100,
            // ~10 s on a phone (each bit doubles the work of the default 20 bits).
            pow_adaptive_max_bits: 23,
            client_versions: [0; 6],
            calls_relay_strangers: false,
            calls_relay_policy: RelayPolicy::User,
            calls_large_enabled: c.calls_large_enabled,
            stories_enabled: c.stories_enabled,
            phone_confirm_enabled: c.phone_confirm_enabled,
            // Checked when the configuration was read.
            phone_confirm_number: parse_phone(&c.phone_confirm_number).unwrap_or(0),
            default_call_show_caller: true,
            default_call_system_history: true,
            calls_prepare_ringing: true,
            calls_early_candidates: true,
            calls_video_models: Arc::new([]),
            calls_echo_models: Arc::new([]),
            calls_no_capture: true,
            calls_consent_seconds: 30,
        }
    }
}

pub const NAMES: [&str; 30] = [
    "registration_enabled",
    "pow_bits",
    "max_devices",
    "attachment_max_bytes",
    "inactive_device_days",
    "login_replaces_idle_device_hours",
    "message_ttl_days",
    "pow_adaptive",
    "pow_adaptive_threshold",
    "pow_adaptive_max_bits",
    "client_latest_desktop",
    "client_min_desktop",
    "client_latest_android",
    "client_min_android",
    "client_latest_ios",
    "client_min_ios",
    "calls_relay_strangers",
    "calls_relay_policy",
    "calls_large_enabled",
    "stories_enabled",
    "phone_confirm_enabled",
    "phone_confirm_number",
    "default_call_show_caller",
    "default_call_system_history",
    "calls_prepare_ringing",
    "calls_early_candidates",
    "calls_video_models",
    "calls_echo_models",
    "calls_no_capture",
    "calls_consent_seconds",
];

/// Inclusive range of the integer settings an admin may set.
pub fn range(name: &str) -> Option<(i64, i64)> {
    Some(match name {
        "pow_bits" => (0, 28),
        "max_devices" => (1, 20),
        "attachment_max_bytes" => (1 << 20, 2 << 30),
        "inactive_device_days" => (7, 365),
        "login_replaces_idle_device_hours" => (0, 8760),
        "message_ttl_days" => (1, 365),
        "pow_adaptive_threshold" => (10, 100_000),
        "pow_adaptive_max_bits" => (0, 28),
        "calls_consent_seconds" => (10, 120),
        _ => return None,
    })
}

/// A validated change: Some(value) sets an override, None removes it (back to the env value).
pub type Change = (&'static str, Option<Value>);

/// Validates a PUT body (any subset of the settings; `null` resets one to its env value).
pub fn validate_changes(body: &Value) -> Result<Vec<Change>, String> {
    let obj = body.as_object().ok_or("body must be a JSON object")?;
    if obj.is_empty() {
        return Err("no settings given".into());
    }
    let mut out = Vec::new();
    for (k, v) in obj {
        let Some(name) = NAMES.iter().copied().find(|n| *n == k.as_str()) else {
            return Err(format!("unknown setting {k:?}"));
        };
        if v.is_null() {
            out.push((name, None));
            continue;
        }
        if VERSION_NAMES.contains(&name) {
            let text = v.as_str().map(str::trim).ok_or_else(|| format!("{name} must be a string"))?;
            let n = parse_version(text).ok_or_else(|| format!("{name} must be a version like 1.2.3, or empty"))?;
            out.push((name, Some(Value::String(format_version(n)))));
            continue;
        }
        if name == "phone_confirm_number" {
            let text = v.as_str().map(str::trim).ok_or_else(|| format!("{name} must be a string"))?;
            let n = parse_phone(text).ok_or_else(|| format!("{name} must be in E.164 format (+15550000000), or empty"))?;
            // Empty is a reset: there is no "no number" on top of the env value.
            out.push((name, (n > 0).then(|| Value::String(format_phone(n)))));
            continue;
        }
        if name == "calls_relay_policy" {
            let p = v.as_str().and_then(RelayPolicy::parse).ok_or_else(|| format!("{name} must be \"user\", \"direct\" or \"relay\""))?;
            out.push((name, Some(Value::String(p.as_str().into()))));
            continue;
        }
        if name == "calls_video_models" {
            out.push((name, Some(call_rules::video_models_json(&call_rules::parse_video_models(v)?))));
            continue;
        }
        if name == "calls_echo_models" {
            out.push((name, Some(call_rules::parse_echo_models(v)?.into())));
            continue;
        }
        let value = match range(name) {
            None => Value::Bool(v.as_bool().ok_or_else(|| format!("{name} must be a boolean"))?),
            Some((min, max)) => {
                let n = v
                    .as_i64()
                    .filter(|n| (min..=max).contains(n))
                    .ok_or_else(|| format!("{name} must be an integer in {min}..{max}"))?;
                Value::from(n)
            }
        };
        out.push((name, Some(value)));
    }
    Ok(out)
}

fn apply(s: &mut Settings, name: &str, v: &Value) -> bool {
    match (name, v) {
        ("registration_enabled", Value::Bool(b)) => s.registration_enabled = *b,
        ("pow_bits", v) if v.is_i64() => s.pow_bits = v.as_i64().unwrap_or_default(),
        ("max_devices", v) if v.is_i64() => s.max_devices = v.as_i64().unwrap_or_default(),
        ("attachment_max_bytes", v) if v.is_i64() => s.attachment_max_bytes = v.as_i64().unwrap_or_default(),
        ("inactive_device_days", v) if v.is_i64() => s.inactive_device_days = v.as_i64().unwrap_or_default(),
        ("login_replaces_idle_device_hours", v) if v.is_i64() => s.login_replaces_idle_device_hours = v.as_i64().unwrap_or_default(),
        ("message_ttl_days", v) if v.is_i64() => s.message_ttl_days = v.as_i64().unwrap_or_default(),
        ("pow_adaptive", Value::Bool(b)) => s.pow_adaptive = *b,
        ("calls_relay_strangers", Value::Bool(b)) => s.calls_relay_strangers = *b,
        ("calls_large_enabled", Value::Bool(b)) => s.calls_large_enabled = *b,
        ("stories_enabled", Value::Bool(b)) => s.stories_enabled = *b,
        ("phone_confirm_enabled", Value::Bool(b)) => s.phone_confirm_enabled = *b,
        ("default_call_show_caller", Value::Bool(b)) => s.default_call_show_caller = *b,
        ("default_call_system_history", Value::Bool(b)) => s.default_call_system_history = *b,
        ("pow_adaptive_threshold", v) if v.is_i64() => s.pow_adaptive_threshold = v.as_i64().unwrap_or_default(),
        ("pow_adaptive_max_bits", v) if v.is_i64() => s.pow_adaptive_max_bits = v.as_i64().unwrap_or_default(),
        ("calls_prepare_ringing", Value::Bool(b)) => s.calls_prepare_ringing = *b,
        ("calls_early_candidates", Value::Bool(b)) => s.calls_early_candidates = *b,
        ("calls_no_capture", Value::Bool(b)) => s.calls_no_capture = *b,
        ("calls_consent_seconds", v) if v.is_i64() => s.calls_consent_seconds = v.as_i64().unwrap_or_default(),
        ("calls_video_models", v) => match call_rules::parse_video_models(v) {
            Ok(models) => s.calls_video_models = models.into(),
            Err(_) => return false,
        },
        ("calls_echo_models", v) => match call_rules::parse_echo_models(v) {
            Ok(models) => s.calls_echo_models = models.into(),
            Err(_) => return false,
        },
        ("calls_relay_policy", Value::String(text)) => match RelayPolicy::parse(text) {
            Some(p) => s.calls_relay_policy = p,
            None => return false,
        },
        ("phone_confirm_number", Value::String(text)) => match parse_phone(text) {
            Some(n) => s.phone_confirm_number = n,
            None => return false,
        },
        (name, Value::String(text)) => match (VERSION_NAMES.iter().position(|n| *n == name), parse_version(text)) {
            (Some(i), Some(n)) => s.client_versions[i] = n,
            _ => return false,
        },
        _ => return false,
    }
    true
}

struct Current {
    values: Settings,
    /// Names whose value comes from admin_settings.
    overridden: Vec<&'static str>,
}

pub struct Runtime {
    env: Settings,
    cur: RwLock<Current>,
}

impl Runtime {
    pub fn new(env: Settings) -> Runtime {
        Runtime { env: env.clone(), cur: RwLock::new(Current { values: env, overridden: Vec::new() }) }
    }

    /// The current values (copy).
    pub fn get(&self) -> Settings {
        self.cur.read().unwrap().values.clone()
    }

    /// Applies validated changes in memory (after they were stored).
    pub fn apply_changes(&self, changes: &[Change]) {
        let mut cur = self.cur.write().unwrap();
        for (name, v) in changes {
            cur.overridden.retain(|n| n != name);
            match v {
                Some(v) => {
                    if apply(&mut cur.values, name, v) {
                        cur.overridden.push(name);
                    }
                }
                None => {
                    let env = self.env_value(name);
                    apply(&mut cur.values, name, &env);
                }
            }
        }
    }

    fn env_value(&self, name: &str) -> Value {
        value_of(&self.env, name)
    }

    /// {name: {value, source: "env"|"override"}} for every setting.
    pub fn describe(&self) -> Value {
        let cur = self.cur.read().unwrap();
        let mut m = Map::new();
        for name in NAMES {
            let source = if cur.overridden.contains(&name) { "override" } else { "env" };
            m.insert(name.into(), json!({"value": value_of(&cur.values, name), "source": source}));
        }
        Value::Object(m)
    }

    /// Loads the stored overrides (startup). Invalid stored values are ignored with a warning.
    pub async fn load(&self, db: &MySqlPool) -> Result<(), sqlx::Error> {
        let rows = sqlx::query!("SELECT name AS `name: String`, value AS `value: String` FROM admin_settings")
            .fetch_all(db)
            .await?;
        let mut changes = Vec::new();
        for r in rows {
            let (name, raw) = (r.name, r.value);
            let parsed = serde_json::from_str::<Value>(&raw).ok().map(|v| {
                let mut m = Map::new();
                m.insert(name.clone(), v);
                Value::Object(m)
            });
            match parsed.as_ref().map(validate_changes) {
                Some(Ok(mut c)) => changes.append(&mut c),
                _ => tracing::warn!(setting = %name, "ignoring invalid stored admin setting"),
            }
        }
        if !changes.is_empty() {
            tracing::info!(count = changes.len(), "applied admin setting overrides");
        }
        self.apply_changes(&changes);
        Ok(())
    }

    /// Stores and applies validated changes.
    pub async fn save(&self, db: &MySqlPool, changes: &[Change]) -> Result<(), sqlx::Error> {
        let mut tx = db.begin().await?;
        for (name, v) in changes {
            match v {
                Some(v) => {
                    let value = v.to_string();
                    let now = crate::now_millis();
                    sqlx::query!("REPLACE INTO admin_settings (name, value, updated_at) VALUES (?, ?, ?)", name, value, now)
                        .execute(&mut *tx)
                        .await?;
                }
                None => {
                    sqlx::query!("DELETE FROM admin_settings WHERE name = ?", name).execute(&mut *tx).await?;
                }
            }
        }
        tx.commit().await?;
        self.apply_changes(changes);
        Ok(())
    }
}

fn value_of(s: &Settings, name: &str) -> Value {
    match name {
        "registration_enabled" => Value::Bool(s.registration_enabled),
        "pow_bits" => s.pow_bits.into(),
        "max_devices" => s.max_devices.into(),
        "attachment_max_bytes" => s.attachment_max_bytes.into(),
        "inactive_device_days" => s.inactive_device_days.into(),
        "login_replaces_idle_device_hours" => s.login_replaces_idle_device_hours.into(),
        "message_ttl_days" => s.message_ttl_days.into(),
        "pow_adaptive" => Value::Bool(s.pow_adaptive),
        "calls_relay_strangers" => Value::Bool(s.calls_relay_strangers),
        "calls_relay_policy" => Value::String(s.calls_relay_policy.as_str().into()),
        "calls_large_enabled" => Value::Bool(s.calls_large_enabled),
        "stories_enabled" => Value::Bool(s.stories_enabled),
        "phone_confirm_enabled" => Value::Bool(s.phone_confirm_enabled),
        "phone_confirm_number" => Value::String(format_phone(s.phone_confirm_number)),
        "default_call_show_caller" => Value::Bool(s.default_call_show_caller),
        "default_call_system_history" => Value::Bool(s.default_call_system_history),
        "calls_prepare_ringing" => Value::Bool(s.calls_prepare_ringing),
        "calls_early_candidates" => Value::Bool(s.calls_early_candidates),
        "calls_video_models" => call_rules::video_models_json(&s.calls_video_models),
        "calls_echo_models" => json!(*s.calls_echo_models),
        "calls_no_capture" => Value::Bool(s.calls_no_capture),
        "calls_consent_seconds" => s.calls_consent_seconds.into(),
        "pow_adaptive_threshold" => s.pow_adaptive_threshold.into(),
        "pow_adaptive_max_bits" => s.pow_adaptive_max_bits.into(),
        name => match VERSION_NAMES.iter().position(|n| *n == name) {
            Some(i) => Value::String(format_version(s.client_versions[i])),
            None => Value::Null,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Settings {
        Settings::from_config(&Config::default())
    }

    #[test]
    fn validation_ranges() {
        let ok = |v: Value| validate_changes(&v).is_ok();
        assert!(ok(json!({"pow_bits": 0})));
        assert!(ok(json!({"pow_bits": 28})));
        assert!(!ok(json!({"pow_bits": 29})));
        assert!(!ok(json!({"pow_bits": -1})));
        assert!(!ok(json!({"pow_bits": 20.5})));
        assert!(!ok(json!({"pow_bits": "20"})));
        assert!(ok(json!({"max_devices": 1})));
        assert!(ok(json!({"max_devices": 20})));
        assert!(!ok(json!({"max_devices": 0})));
        assert!(!ok(json!({"max_devices": 21})));
        assert!(ok(json!({"attachment_max_bytes": 1 << 20})));
        assert!(ok(json!({"attachment_max_bytes": 2i64 << 30})));
        assert!(!ok(json!({"attachment_max_bytes": (1 << 20) - 1})));
        assert!(!ok(json!({"attachment_max_bytes": (2i64 << 30) + 1})));
        assert!(ok(json!({"inactive_device_days": 7})));
        assert!(ok(json!({"inactive_device_days": 365})));
        assert!(!ok(json!({"inactive_device_days": 6})));
        assert!(!ok(json!({"inactive_device_days": 366})));
        assert!(ok(json!({"login_replaces_idle_device_hours": 0})));
        assert!(ok(json!({"login_replaces_idle_device_hours": 8760})));
        assert!(!ok(json!({"login_replaces_idle_device_hours": -1})));
        assert!(!ok(json!({"login_replaces_idle_device_hours": 8761})));
        assert!(!ok(json!({"login_replaces_idle_device_hours": true})));
        assert!(ok(json!({"registration_enabled": false})));
        assert!(!ok(json!({"registration_enabled": 0})));
        assert!(!ok(json!({"unknown": 1})));
        assert!(!ok(json!({})));
        assert!(!ok(json!([1])));
        assert!(ok(json!({"max_devices": null})));
    }

    #[test]
    fn overrides_and_reset() {
        let rt = Runtime::new(env());
        let c = validate_changes(&json!({"max_devices": 3, "registration_enabled": false})).unwrap();
        rt.apply_changes(&c);
        assert_eq!(rt.get().max_devices, 3);
        assert!(!rt.get().registration_enabled);
        let d = rt.describe();
        assert_eq!(d["max_devices"], json!({"value": 3, "source": "override"}));
        assert_eq!(d["pow_bits"], json!({"value": 20, "source": "env"}));
        rt.apply_changes(&validate_changes(&json!({"max_devices": null})).unwrap());
        assert_eq!(rt.get().max_devices, 6);
        assert_eq!(rt.describe()["max_devices"]["source"], "env");
        assert_eq!(rt.describe()["registration_enabled"]["source"], "override");
    }

    /// On (24 hours) until an admin changes it; 0 turns it off and is a value, not a reset.
    #[test]
    fn login_replaces_idle_device_hours() {
        let rt = Runtime::new(env());
        assert_eq!(rt.describe()["login_replaces_idle_device_hours"], json!({"value": 24, "source": "env"}));
        rt.apply_changes(&validate_changes(&json!({"login_replaces_idle_device_hours": 0})).unwrap());
        assert_eq!(rt.get().login_replaces_idle_device_hours, 0);
        assert_eq!(rt.describe()["login_replaces_idle_device_hours"], json!({"value": 0, "source": "override"}));
        rt.apply_changes(&validate_changes(&json!({"login_replaces_idle_device_hours": null})).unwrap());
        assert_eq!(rt.get().login_replaces_idle_device_hours, 24);
    }

    #[test]
    fn client_versions() {
        assert_eq!(parse_version(""), Some(0));
        assert_eq!(parse_version("1.0.1"), Some(100_000_001));
        assert!(parse_version("0.1.10") > parse_version("0.1.9"));
        assert!(parse_version("1.0.0") > parse_version("0.99.99"));
        for bad in ["1.0", "1.0.0.0", "1.0.x", "v1.0.0", "1..0", "1.0.12345", " 1.0.0"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert_eq!(format_version(parse_version("12.3.45").unwrap()), "12.3.45");
        let ok = |v: Value| validate_changes(&v).is_ok();
        assert!(ok(json!({"client_latest_ios": "1.0.1"})));
        assert!(ok(json!({"client_min_ios": ""})));
        assert!(!ok(json!({"client_latest_ios": "1.0"})));
        assert!(!ok(json!({"client_latest_ios": 101})));

        let rt = Runtime::new(env());
        assert_eq!(rt.get().client_versions_json(), None);
        assert_eq!(rt.describe()["client_latest_desktop"], json!({"value": "", "source": "env"}));
        rt.apply_changes(&validate_changes(&json!({"client_latest_desktop": "0.1.2", "client_min_desktop": "0.1.0", "client_latest_ios": " 1.0.1 "})).unwrap());
        assert_eq!(
            rt.get().client_versions_json(),
            Some(json!({"desktop": {"latest": "0.1.2", "min": "0.1.0"}, "ios": {"latest": "1.0.1"}}))
        );
        assert_eq!(rt.describe()["client_latest_ios"], json!({"value": "1.0.1", "source": "override"}));
        rt.apply_changes(&validate_changes(&json!({"client_latest_ios": null, "client_min_desktop": ""})).unwrap());
        assert_eq!(rt.get().client_versions_json(), Some(json!({"desktop": {"latest": "0.1.2"}})));
    }

    /// Relaying the calls with people who are not contacts is off until an admin turns it
    /// on, and resetting it turns it off again.
    #[test]
    fn calls_relay_strangers() {
        let rt = Runtime::new(env());
        assert!(!rt.get().calls_relay_strangers, "off by default");
        assert_eq!(rt.describe()["calls_relay_strangers"], json!({"value": false, "source": "env"}));
        let ok = |v: Value| validate_changes(&v).is_ok();
        assert!(ok(json!({"calls_relay_strangers": true})));
        assert!(ok(json!({"calls_relay_strangers": false})));
        assert!(ok(json!({"calls_relay_strangers": null})));
        for bad in [json!(1), json!("true"), json!("on"), json!([true])] {
            assert!(!ok(json!({"calls_relay_strangers": bad})), "{bad}");
        }

        rt.apply_changes(&validate_changes(&json!({"calls_relay_strangers": true})).unwrap());
        assert!(rt.get().calls_relay_strangers);
        assert_eq!(rt.describe()["calls_relay_strangers"], json!({"value": true, "source": "override"}));
        // The other settings are untouched.
        assert_eq!(Settings { calls_relay_strangers: false, ..rt.get() }, env());
        rt.apply_changes(&validate_changes(&json!({"calls_relay_strangers": false})).unwrap());
        assert!(!rt.get().calls_relay_strangers);
        assert_eq!(rt.describe()["calls_relay_strangers"]["source"], "override");
        rt.apply_changes(&validate_changes(&json!({"calls_relay_strangers": true})).unwrap());
        rt.apply_changes(&validate_changes(&json!({"calls_relay_strangers": null})).unwrap());
        assert!(!rt.get().calls_relay_strangers, "reset goes back to off");
        assert_eq!(rt.describe()["calls_relay_strangers"], json!({"value": false, "source": "env"}));
    }

    /// Each user's "relay only" choice counts until an admin says otherwise, only the three
    /// known values are accepted, and a reset goes back to the users' choice.
    #[test]
    fn calls_relay_policy() {
        let rt = Runtime::new(env());
        assert_eq!(rt.get().calls_relay_policy, RelayPolicy::User, "the users decide by default");
        assert_eq!(rt.describe()["calls_relay_policy"], json!({"value": "user", "source": "env"}));
        let ok = |v: Value| validate_changes(&v).is_ok();
        for bad in [json!("never"), json!(""), json!("Direct"), json!(" direct"), json!(true), json!(1), json!(["direct"])] {
            assert!(!ok(json!({"calls_relay_policy": bad})), "{bad}");
        }
        for (value, policy) in [("direct", RelayPolicy::Direct), ("relay", RelayPolicy::Relay), ("user", RelayPolicy::User)] {
            rt.apply_changes(&validate_changes(&json!({"calls_relay_policy": value})).unwrap());
            assert_eq!(rt.get().calls_relay_policy, policy);
            assert_eq!(rt.describe()["calls_relay_policy"], json!({"value": value, "source": "override"}));
            // The other settings are untouched.
            assert_eq!(Settings { calls_relay_policy: RelayPolicy::User, ..rt.get() }, env());
        }
        rt.apply_changes(&validate_changes(&json!({"calls_relay_policy": "direct"})).unwrap());
        rt.apply_changes(&validate_changes(&json!({"calls_relay_policy": null})).unwrap());
        assert_eq!(rt.describe()["calls_relay_policy"], json!({"value": "user", "source": "env"}), "reset goes back to the users' choice");
    }

    /// The rules of calls are what the apps do by themselves until an admin changes them, and
    /// `/v1/info` has every one of them.
    #[test]
    fn call_rules() {
        let rt = Runtime::new(env());
        let defaults = json!({"prepare_ringing": true, "early_candidates": true, "video_models": [], "echo_models": [], "no_capture": true, "consent_seconds": 30});
        assert_eq!(rt.get().call_rules_json(), defaults);
        assert_eq!(rt.describe()["calls_video_models"], json!({"value": [], "source": "env"}));
        assert_eq!(rt.describe()["calls_consent_seconds"], json!({"value": 30, "source": "env"}));

        let ok = |v: Value| validate_changes(&v).is_ok();
        for name in ["calls_prepare_ringing", "calls_early_candidates", "calls_no_capture"] {
            assert!(ok(json!({ name: false })) && ok(json!({ name: null })));
            assert!(!ok(json!({ name: 0 })) && !ok(json!({ name: "off" })));
        }
        assert!(ok(json!({"calls_consent_seconds": 10})) && ok(json!({"calls_consent_seconds": 120})));
        for bad in [json!(9), json!(121), json!(30.5), json!("30")] {
            assert!(!ok(json!({"calls_consent_seconds": bad})), "{bad}");
        }
        assert!(!ok(json!({"calls_video_models": ["x"]})) && !ok(json!({"calls_echo_models": "x"})));
        assert!(!ok(json!({"calls_no_capture": false, "calls_echo_models": ["a*b"]})), "one wrong value refuses the change");

        let change = json!({
            "calls_prepare_ringing": false, "calls_early_candidates": false, "calls_no_capture": false, "calls_consent_seconds": 60,
            "calls_video_models": [{"model": "SM-A12*", "no_vp9": true}], "calls_echo_models": [" Pixel 8 "],
        });
        rt.apply_changes(&validate_changes(&change).unwrap());
        assert_eq!(
            rt.get().call_rules_json(),
            json!({"prepare_ringing": false, "early_candidates": false, "video_models": [{"model": "SM-A12*", "no_vp9": true, "start": null}], "echo_models": ["Pixel 8"], "no_capture": false, "consent_seconds": 60})
        );
        assert_eq!(rt.describe()["calls_echo_models"], json!({"value": ["Pixel 8"], "source": "override"}));
        let reset: Map<String, Value> = change.as_object().unwrap().keys().map(|k| (k.clone(), Value::Null)).collect();
        rt.apply_changes(&validate_changes(&Value::Object(reset)).unwrap());
        assert_eq!(rt.get(), env());
    }

    /// Large calls are off until an admin turns them on, and are never offered without a
    /// media server, whatever the setting says.
    #[test]
    fn calls_large_enabled() {
        let none = Config::default();
        let with_sfu = Config { sfu_url: "https://sfu.example.com".into(), sfu_secret: "0123456789abcdef0123456789abcdef".into(), ..Config::default() };
        let rt = Runtime::new(env());
        assert!(!rt.get().calls_large_enabled, "off by default");
        assert_eq!(rt.describe()["calls_large_enabled"], json!({"value": false, "source": "env"}));
        assert!(!rt.get().large_calls(&with_sfu), "a configured media server is not used while the setting is off");
        assert!(!rt.get().large_calls(&none));
        let ok = |v: Value| validate_changes(&v).is_ok();
        assert!(ok(json!({"calls_large_enabled": true})));
        assert!(ok(json!({"calls_large_enabled": null})));
        for bad in [json!(1), json!("true"), json!([true])] {
            assert!(!ok(json!({"calls_large_enabled": bad})), "{bad}");
        }

        rt.apply_changes(&validate_changes(&json!({"calls_large_enabled": true})).unwrap());
        assert!(rt.get().calls_large_enabled);
        assert_eq!(rt.describe()["calls_large_enabled"], json!({"value": true, "source": "override"}));
        assert!(rt.get().large_calls(&with_sfu));
        assert!(!rt.get().large_calls(&none), "on, but no media server: not offered");
        assert!(!rt.get().calls_relay_strangers, "the other call setting is separate");
        rt.apply_changes(&validate_changes(&json!({"calls_large_enabled": false})).unwrap());
        assert!(!rt.get().large_calls(&with_sfu));
        assert_eq!(rt.describe()["calls_large_enabled"]["source"], "override");
        rt.apply_changes(&validate_changes(&json!({"calls_large_enabled": true})).unwrap());
        rt.apply_changes(&validate_changes(&json!({"calls_large_enabled": null})).unwrap());
        assert!(!rt.get().calls_large_enabled && !rt.get().large_calls(&with_sfu), "reset goes back to off");
        assert_eq!(rt.describe()["calls_large_enabled"], json!({"value": false, "source": "env"}));

        // The environment can turn it on for an installation (the admin can still turn it off).
        let rt = Runtime::new(Settings::from_config(&Config { calls_large_enabled: true, ..with_sfu.clone() }));
        assert!(rt.get().large_calls(&with_sfu));
        assert_eq!(rt.describe()["calls_large_enabled"], json!({"value": true, "source": "env"}));
        rt.apply_changes(&validate_changes(&json!({"calls_large_enabled": false})).unwrap());
        assert!(!rt.get().large_calls(&with_sfu));
    }

    /// Stories are off until turned on, by the environment or by an admin, whose word wins.
    #[test]
    fn stories() {
        let change = |v: Value| validate_changes(&json!({"stories_enabled": v}));
        assert!(change(json!("true")).is_err() && change(json!(1)).is_err());
        for env in [false, true] {
            let rt = Runtime::new(Settings::from_config(&Config { stories_enabled: env, ..Config::default() }));
            assert_eq!(rt.describe()["stories_enabled"], json!({"value": env, "source": "env"}));
            rt.apply_changes(&change(json!(!env)).unwrap());
            assert_eq!(rt.get().stories_enabled, !env);
            assert_eq!(rt.describe()["stories_enabled"], json!({"value": !env, "source": "override"}));
            rt.apply_changes(&change(Value::Null).unwrap());
            assert_eq!(rt.get().stories_enabled, env);
        }
        assert!(!Settings::from_config(&Config::default()).stories_enabled);
    }

    /// Confirming a number by message is off until turned on, and never offered unconfigured.
    #[test]
    fn phone_confirm() {
        let set = Config {
            phone_confirm_number: "+15550000000".into(),
            phone_confirm_verify_token: "t".into(),
            phone_confirm_app_secret: "s".into(),
            ..Config::default()
        };
        let rt = Runtime::new(Settings::from_config(&set));
        assert!(!rt.get().phone_confirm(&set));
        rt.apply_changes(&validate_changes(&json!({"phone_confirm_enabled": true})).unwrap());
        assert!(rt.get().phone_confirm(&set));
        assert!(!rt.get().phone_confirm(&Config::default()), "no secrets");
        assert_eq!(rt.describe()["phone_confirm_enabled"], json!({"value": true, "source": "override"}));
        rt.apply_changes(&validate_changes(&json!({"phone_confirm_enabled": null})).unwrap());
        assert!(!rt.get().phone_confirm(&set));
    }

    /// The number is an E.164 number; an admin's takes the place of the environment's, and
    /// null or "" goes back to that one, or to none.
    #[test]
    fn phone_confirm_number() {
        let change = |v: Value| validate_changes(&json!({"phone_confirm_number": v}));
        for bad in [json!("0755123456"), json!("15550000001"), json!("+0555000001"), json!("+123456"), json!("+1234567890123456"), json!("+1555 000 0001"), json!("+1555000000a"), json!("+"), json!(15550000001i64), json!(true), json!(["+15550000001"])] {
            assert!(change(bad.clone()).is_err(), "{bad}");
        }
        assert_eq!(change(json!(" +15550000001 ")).unwrap(), [("phone_confirm_number", Some(json!("+15550000001")))]);
        for reset in [Value::Null, json!(""), json!("  ")] {
            assert_eq!(change(reset).unwrap(), [("phone_confirm_number", None)]);
        }
        for n in ["", "+1234567", "+999999999999999"] {
            assert_eq!(format_phone(parse_phone(n).unwrap()), n);
        }

        let secrets = Config { phone_confirm_enabled: true, phone_confirm_verify_token: "t".into(), phone_confirm_app_secret: "s".into(), ..Config::default() };
        for env_number in ["", "+15550000000"] {
            let cfg = Config { phone_confirm_number: env_number.into(), ..secrets.clone() };
            let rt = Runtime::new(Settings::from_config(&cfg));
            assert_eq!(rt.describe()["phone_confirm_number"], json!({"value": env_number, "source": "env"}));
            assert_eq!(rt.get().phone_confirm(&cfg), !env_number.is_empty(), "not offered without a number");
            for reset in [Value::Null, json!("")] {
                rt.apply_changes(&change(json!("+15550000001")).unwrap());
                assert_eq!(rt.describe()["phone_confirm_number"], json!({"value": "+15550000001", "source": "override"}));
                assert!(rt.get().phone_confirm(&cfg), "the admin's number is enough");
                rt.apply_changes(&change(reset).unwrap());
                assert_eq!(rt.describe()["phone_confirm_number"], json!({"value": env_number, "source": "env"}));
            }
        }
    }

    /// The defaults announced to the apps are on until an admin turns them off, follow the
    /// stored value, and go back to on when reset.
    #[test]
    fn app_defaults() {
        let rt = Runtime::new(env());
        assert_eq!(rt.get().app_defaults_json(), json!({"call_show_caller": true, "call_system_history": true}));
        for name in ["default_call_show_caller", "default_call_system_history"] {
            assert_eq!(rt.describe()[name], json!({"value": true, "source": "env"}), "{name}");
            let ok = |v: Value| validate_changes(&v).is_ok();
            assert!(ok(json!({ name: false })));
            assert!(ok(json!({ name: null })));
            for bad in [json!(0), json!("false"), json!([false])] {
                assert!(!ok(json!({ name: bad })), "{name} {bad}");
            }
        }

        rt.apply_changes(&validate_changes(&json!({"default_call_show_caller": false})).unwrap());
        assert_eq!(rt.get().app_defaults_json(), json!({"call_show_caller": false, "call_system_history": true}));
        assert_eq!(rt.describe()["default_call_show_caller"], json!({"value": false, "source": "override"}));
        // The other settings are untouched.
        assert_eq!(Settings { default_call_show_caller: true, ..rt.get() }, env());
        rt.apply_changes(&validate_changes(&json!({"default_call_system_history": false})).unwrap());
        assert_eq!(rt.get().app_defaults_json(), json!({"call_show_caller": false, "call_system_history": false}));
        rt.apply_changes(&validate_changes(&json!({"default_call_show_caller": null, "default_call_system_history": true})).unwrap());
        assert_eq!(rt.get().app_defaults_json(), json!({"call_show_caller": true, "call_system_history": true}));
        assert_eq!(rt.describe()["default_call_show_caller"], json!({"value": true, "source": "env"}), "reset goes back to on");
        assert_eq!(rt.describe()["default_call_system_history"]["source"], "override");
    }
}
