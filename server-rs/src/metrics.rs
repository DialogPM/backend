//! In-memory operational counters for the admin API (docs/ADMIN-API.md): security events since
//! the server started, rolling 24-hour counters, and daily aggregates that are flushed to the
//! `daily_stats` table. Only numbers: nothing here says who did what, and no IP addresses.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

use sqlx::MySqlPool;

const DAY_MS: i64 = 86_400_000;
const HOUR_MS: i64 = 3_600_000;

/// Unix ms when the server started (set by `init`).
static STARTED_AT: AtomicI64 = AtomicI64::new(0);

pub fn init() {
    let _ = STARTED_AT.compare_exchange(0, crate::now_millis(), Ordering::Relaxed, Ordering::Relaxed);
}

pub fn started_at() -> i64 {
    match STARTED_AT.load(Ordering::Relaxed) {
        0 => crate::now_millis(),
        t => t,
    }
}

// --- security counters (since start) -----------------------------------------------------------

pub static FAILED_AUTH_LOGINS: AtomicU64 = AtomicU64::new(0);
pub static FAILED_TOTP: AtomicU64 = AtomicU64::new(0);
pub static FAILED_ADMIN_AUTH: AtomicU64 = AtomicU64::new(0);
pub static POW_REJECTED: AtomicU64 = AtomicU64::new(0);

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// Requests refused by a rate limit, per bucket (the rate-limit key up to its first ':',
/// e.g. "login", "dev", "register"; never the rest of the key, which holds IPs or ids).
static RATE_LIMITED: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
const MAX_BUCKETS: usize = 64;

pub fn rate_limited(key: &str) {
    let bucket = key.split(':').next().unwrap_or("");
    let bucket = if !bucket.is_empty() && bucket.len() <= 32 && bucket.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bucket
    } else {
        "other"
    };
    let mut m = RATE_LIMITED.lock().unwrap();
    if let Some(n) = m.get_mut(bucket) {
        *n += 1;
    } else if m.len() < MAX_BUCKETS {
        m.insert(bucket.to_string(), 1);
    } else {
        *m.entry("other".into()).or_default() += 1;
    }
}

pub fn rate_limited_snapshot() -> BTreeMap<String, u64> {
    RATE_LIMITED.lock().unwrap().clone()
}

// --- rolling 24-hour counters ------------------------------------------------------------------

/// Events in the last 24 hours, in hourly slots (the oldest hour is partially included).
pub struct Rolling24h {
    slots: Mutex<[(i64, u64); 24]>,
}

impl Rolling24h {
    pub const fn new() -> Rolling24h {
        Rolling24h { slots: Mutex::new([(-1, 0); 24]) }
    }

    pub fn add_at(&self, now_ms: i64, n: u64) {
        let hour = now_ms.div_euclid(HOUR_MS);
        let mut s = self.slots.lock().unwrap();
        let slot = &mut s[hour.rem_euclid(24) as usize];
        if slot.0 != hour {
            *slot = (hour, 0);
        }
        slot.1 += n;
    }

    pub fn add(&self, n: u64) {
        self.add_at(crate::now_millis(), n)
    }

    pub fn sum_at(&self, now_ms: i64) -> u64 {
        let hour = now_ms.div_euclid(HOUR_MS);
        self.slots
            .lock()
            .unwrap()
            .iter()
            .filter(|(h, _)| *h > hour - 24 && *h <= hour)
            .map(|(_, n)| n)
            .sum()
    }

    pub fn sum(&self) -> u64 {
        self.sum_at(crate::now_millis())
    }
}

pub static TURN_CREDENTIALS_ISSUED: Rolling24h = Rolling24h::new();
pub static PUSHES_SENT: Rolling24h = Rolling24h::new();
pub static PUSH_FAILURES: Rolling24h = Rolling24h::new();

// --- daily statistics (table daily_stats) -----------------------------------------------------

pub const REGISTRATIONS: &str = "registrations";
pub const NEW_DEVICES: &str = "new_devices";
pub const ENVELOPES_SENT: &str = "envelopes_sent";
pub const ATTACHMENTS_UPLOADED: &str = "attachments_uploaded";
/// Call offers (one per call and callee; the server sees neither answers nor durations).
pub const CALLS_STARTED: &str = "calls_started";
/// Accounts that connected at least once that day.
pub const ACTIVE_ACCOUNTS: &str = "active_accounts";
/// Call sessions: an account starting or accepting a call, or joining a group call (it asks
/// for the call servers then, `GET /v1/calls/ice`).
pub const CALL_SESSIONS: &str = "call_sessions";
/// Distinct accounts with a call session that day. Which accounts is never written anywhere.
pub const CALL_ACCOUNTS: &str = "call_accounts";
/// The most call sessions a single account had that day (which account is not kept).
pub const CALL_SESSIONS_TOP: &str = "call_sessions_top";
/// Group sends (`POST /v1/groups/{id}/messages`, both group kinds): one per request, whatever
/// it carries (a message, a reaction, a receipt, a typing notice). Which group is not kept.
pub const GROUP_SENDS: &str = "group_sends";
/// The envelopes of those sends (one per recipient device), a part of `envelopes_sent`.
pub const GROUP_ENVELOPES: &str = "group_envelopes";
/// Bytes of the attachments uploaded that day (encrypted and padded, as stored).
pub const ATTACHMENT_BYTES: &str = "attachment_bytes";
/// The most devices connected at the same time that day.
pub const CONNECTIONS_PEAK: &str = "connections_peak";
/// Messages bots sent to people (Bot API sendMessage and sendPhoto, and the owner's test
/// message). Which bot and to whom is not kept.
pub const BOT_MESSAGES: &str = "bot_messages";
/// Text messages people wrote to bots.
pub const BOT_USER_MESSAGES: &str = "bot_user_messages";
/// Buttons of bot messages that people pressed.
pub const BOT_CALLBACKS: &str = "bot_callbacks";
/// Chats with a bot started for the first time (a person and a bot that had none before).
pub const BOT_STARTS: &str = "bot_starts";
/// Distinct bots that sent a message that day. Which bots is never written anywhere.
pub const BOTS_SENDING: &str = "bots_sending";
/// Distinct accounts that wrote to a bot, pressed a bot's button or started one that day.
pub const BOT_USERS: &str = "bot_users";
pub const DAILY_METRICS: [&str; 19] = [
    REGISTRATIONS,
    NEW_DEVICES,
    ENVELOPES_SENT,
    ATTACHMENTS_UPLOADED,
    CALLS_STARTED,
    ACTIVE_ACCOUNTS,
    CALL_SESSIONS,
    CALL_ACCOUNTS,
    CALL_SESSIONS_TOP,
    GROUP_SENDS,
    GROUP_ENVELOPES,
    ATTACHMENT_BYTES,
    CONNECTIONS_PEAK,
    BOT_MESSAGES,
    BOT_USER_MESSAGES,
    BOT_CALLBACKS,
    BOT_STARTS,
    BOTS_SENDING,
    BOT_USERS,
];

/// Ids seen today, in memory only, for the "distinct per day" totals: (day, keyed hashes).
/// As with the call sessions: the hash key is random at each start and the set is dropped
/// when the day ends, so it cannot be read back as bots or accounts; a restart forgets it (a
/// bot or an account may then count twice that day).
type SeenToday = Mutex<(i64, std::collections::BTreeSet<u64>)>;
static BOTS_SENDING_TODAY: SeenToday = Mutex::new((0, std::collections::BTreeSet::new()));
static BOT_USERS_TODAY: SeenToday = Mutex::new((0, std::collections::BTreeSet::new()));

fn private_hash(id: &str) -> u64 {
    use std::hash::BuildHasher;
    static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> = std::sync::OnceLock::new();
    KEY.get_or_init(Default::default).hash_one(id)
}

/// Whether `hash` is new in `seen` on `day` (and remembers it for the rest of that day).
fn first_today(seen: &mut (i64, std::collections::BTreeSet<u64>), hash: u64, day: i64) -> bool {
    if seen.0 != day {
        *seen = (day, Default::default());
    }
    seen.1.insert(hash)
}

fn count_distinct(seen: &SeenToday, metric: &'static str, id: &str) {
    let day = crate::now_millis().div_euclid(DAY_MS);
    if first_today(&mut seen.lock().unwrap(), private_hash(id), day) {
        bump(metric, 1);
    }
}

/// A bot sent a message to someone.
pub fn bot_message(bot: &str) {
    bump(BOT_MESSAGES, 1);
    count_distinct(&BOTS_SENDING_TODAY, BOTS_SENDING, bot);
}

/// An account did something in a chat with a bot: `metric` is BOT_USER_MESSAGES (wrote),
/// BOT_CALLBACKS (pressed a button) or BOT_STARTS (started the bot for the first time); None
/// for a start of a chat that existed (counted only among the day's accounts).
pub fn bot_user(account: &str, metric: Option<&'static str>) {
    if let Some(metric) = metric {
        bump(metric, 1);
    }
    count_distinct(&BOT_USERS_TODAY, BOT_USERS, account);
}

/// Devices connected now (set by the socket hub at every connect and disconnect).
static CONNECTIONS: AtomicI64 = AtomicI64::new(0);

/// The hub reports how many devices are connected: kept as today's peak when it is one.
pub fn connections(n: usize) {
    let n = n as i64;
    CONNECTIONS.store(n, Ordering::Relaxed);
    connections_at(&mut PENDING_MAX.lock().unwrap(), crate::now_millis().div_euclid(DAY_MS), n);
}

fn connections_at(max: &mut BTreeMap<(i64, &'static str), i64>, day: i64, n: i64) {
    if n > 0 {
        let peak = max.entry((day, CONNECTIONS_PEAK)).or_default();
        *peak = (*peak).max(n);
    }
}

/// One group send of `envelopes` envelopes.
pub fn group_send(envelopes: usize) {
    bump(GROUP_SENDS, 1);
    bump(GROUP_ENVELOPES, envelopes as i64);
}

/// Per-country totals in daily_stats: metric `<prefix><CC>` (e.g. `active:RO`).
pub const COUNTRY_ACTIVE: &str = "active:";
pub const COUNTRY_REGISTRATIONS: &str = "reg:";

/// Increments of the per-country totals not yet written: (day, prefix, country) -> count.
static PENDING_COUNTRIES: Mutex<BTreeMap<(i64, &'static str, [u8; 2]), i64>> = Mutex::new(BTreeMap::new());

/// Counts one account (`COUNTRY_ACTIVE`) or registration (`COUNTRY_REGISTRATIONS`) of
/// `country` today. Only the total is kept.
pub fn bump_country(prefix: &'static str, country: [u8; 2]) {
    let day = crate::now_millis().div_euclid(DAY_MS);
    *PENDING_COUNTRIES.lock().unwrap().entry((day, prefix, country)).or_default() += 1;
}

/// Per-country totals by system in daily_stats: metric `sys:<CC>:<system>` (e.g.
/// `sys:RO:android`), the accounts active that day by the country and the system of the device
/// they first connected with.
pub const COUNTRY_SYSTEM: &str = "sys:";
/// The systems, as the admin statistics name them (`GET /v1/admin/platforms`).
pub const SYSTEMS: [&str; 7] = ["android", "ios", "windows", "macos", "linux", "desktop", "other"];

/// The system of a device from its `platform` and, for a desktop, its `os`.
pub fn system_of(platform: &str, os: Option<&str>) -> &'static str {
    match (platform, os) {
        ("android", _) => "android",
        ("ios", _) => "ios",
        ("desktop", Some("windows")) => "windows",
        ("desktop", Some("macos")) => "macos",
        ("desktop", Some("linux")) => "linux",
        ("desktop", _) => "desktop",
        _ => "other",
    }
}

/// Increments of the country-by-system totals not yet written: (day, country, system) -> count.
static PENDING_SYSTEMS: Mutex<BTreeMap<(i64, [u8; 2], &'static str), i64>> = Mutex::new(BTreeMap::new());

/// Counts one active account of `country` on `system` today. Only the total is kept.
pub fn bump_country_system(country: [u8; 2], system: &'static str) {
    let day = crate::now_millis().div_euclid(DAY_MS);
    *PENDING_SYSTEMS.lock().unwrap().entry((day, country, system)).or_default() += 1;
}

// --- call ratings ---------------------------------------------------------------------------
//
// What people answer when the app asks how a call was (`POST /v1/calls/feedback`). Only totals
// per day are kept, in daily_stats: which account rated, which call and who was in it are
// never written anywhere.

/// `cf:<kind>:<system>:<stars>`: ratings by kind of call (`a` audio, `v` video), system and
/// stars (1 to 5).
pub const CALL_RATING: &str = "cf:";
/// `cv:<system>:<version>:<stars>`: the same ratings by app version.
pub const CALL_RATING_VERSION: &str = "cv:";
/// `ci:<kind>:<system>:<issue>`: what went wrong, as ticked with a rating.
pub const CALL_ISSUE: &str = "ci:";
/// The problems a rating can tick: the sound cut out, echo, one side could not hear the
/// other, the sound was late, background noise, the picture froze, the picture was unclear,
/// the call ended by itself, the call took long to connect.
pub const CALL_ISSUES: [&str; 9] = ["cut", "echo", "silent", "delay", "noise", "frozen", "blurry", "dropped", "slow"];

/// Increments of the totals whose names are built at run time: (day, metric) -> count.
static PENDING_NAMED: Mutex<BTreeMap<(i64, String), i64>> = Mutex::new(BTreeMap::new());

fn bump_named(metric: String) {
    let day = crate::now_millis().div_euclid(DAY_MS);
    *PENDING_NAMED.lock().unwrap().entry((day, metric)).or_default() += 1;
}

/// An app version as the ratings keep it: two or three groups of up to three digits
/// ("0.2.17"). Anything else is not kept.
pub fn rating_version(v: &str) -> Option<&str> {
    let parts: Vec<&str> = v.split('.').collect();
    let ok = (2..=3).contains(&parts.len()) && parts.iter().all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then_some(v)
}

/// Counts one rating of a call: `stars` 1 to 5, the problems ticked (each one of CALL_ISSUES).
pub fn call_rating(video: bool, system: &'static str, version: Option<&str>, stars: u8, issues: &[&'static str]) {
    let kind = if video { 'v' } else { 'a' };
    bump_named(format!("{CALL_RATING}{kind}:{system}:{stars}"));
    if let Some(v) = version.and_then(rating_version) {
        bump_named(format!("{CALL_RATING_VERSION}{system}:{v}:{stars}"));
    }
    for issue in issues {
        bump_named(format!("{CALL_ISSUE}{kind}:{system}:{issue}"));
    }
}

/// Today's call sessions per account, in memory only: (day, keyed hash of the account ->
/// sessions). The hash key is random at each start and the map is dropped at the end of the
/// day, so nothing here can be read back as an account; a restart forgets it (an account may
/// then count twice that day).
static CALL_SESSIONS_TODAY: Mutex<(i64, BTreeMap<u64, i64>)> = Mutex::new((0, BTreeMap::new()));
/// Largest values not yet written: (day, metric) -> value (written with GREATEST).
static PENDING_MAX: Mutex<BTreeMap<(i64, &'static str), i64>> = Mutex::new(BTreeMap::new());

/// Counts a call session of `account`: one more session today, one more distinct account when
/// it is its first today, and the day's largest count for a single account.
pub fn call_session(account: &str) {
    use std::hash::BuildHasher;
    static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> = std::sync::OnceLock::new();
    let hash = KEY.get_or_init(Default::default).hash_one(account);
    let day = crate::now_millis().div_euclid(DAY_MS);
    let (first, count) = call_session_at(&mut CALL_SESSIONS_TODAY.lock().unwrap(), hash, day);
    bump(CALL_SESSIONS, 1);
    if first {
        bump(CALL_ACCOUNTS, 1);
    }
    let mut max = PENDING_MAX.lock().unwrap();
    let top = max.entry((day, CALL_SESSIONS_TOP)).or_default();
    *top = (*top).max(count);
}

/// (whether this is the account's first session of `day`, its sessions that day so far).
fn call_session_at(today: &mut (i64, BTreeMap<u64, i64>), account_hash: u64, day: i64) -> (bool, i64) {
    if today.0 != day {
        *today = (day, BTreeMap::new());
    }
    let count = today.1.entry(account_hash).or_default();
    *count += 1;
    (*count == 1, *count)
}

/// How long a call id is remembered, so that an offer sent again (several devices, a retry
/// after a changed device list) counts as one call.
const CALL_MEMORY_MS: i64 = 10 * 60 * 1000;
/// Call ids seen lately (hashed: the id itself is never kept) -> when.
static RECENT_CALLS: Mutex<BTreeMap<u64, i64>> = Mutex::new(BTreeMap::new());

/// Counts a call offer once per call id.
pub fn call_started(call_id: &str) {
    call_started_at(call_id, crate::now_millis());
}

fn call_started_at(call_id: &str, now: i64) -> bool {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    call_id.hash(&mut h);
    let key = h.finish();
    let mut recent = RECENT_CALLS.lock().unwrap();
    if recent.len() > 100_000 {
        recent.retain(|_, at| now - *at < CALL_MEMORY_MS);
    }
    let new = recent.get(&key).is_none_or(|at| now - *at >= CALL_MEMORY_MS);
    recent.insert(key, now);
    drop(recent);
    if new {
        bump(CALLS_STARTED, 1);
    }
    new
}

/// Increments not yet written to daily_stats: (day, metric) -> count.
static PENDING: Mutex<BTreeMap<(i64, &'static str), i64>> = Mutex::new(BTreeMap::new());

/// Counts `n` events of `metric` today (UTC). Cheap: written to the database by `flush`.
pub fn bump(metric: &'static str, n: i64) {
    if n <= 0 {
        return;
    }
    let day = crate::now_millis().div_euclid(DAY_MS);
    *PENDING.lock().unwrap().entry((day, metric)).or_default() += n;
}

pub fn day_of(ms: i64) -> i64 {
    ms.div_euclid(DAY_MS)
}

/// Writes the pending daily counters (failed writes are kept for the next flush).
pub async fn flush(db: &MySqlPool) {
    // Devices that stay connected over midnight count for the new day with no new connection.
    connections_at(&mut PENDING_MAX.lock().unwrap(), crate::now_millis().div_euclid(DAY_MS), CONNECTIONS.load(Ordering::Relaxed));
    let pending = std::mem::take(&mut *PENDING.lock().unwrap());
    for ((day, metric), n) in pending {
        let r = sqlx::query!(
            "INSERT INTO daily_stats (day, metric, value) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE value = value + VALUES(value)",
            day,
            metric,
            n
        )
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "write daily statistics failed");
            *PENDING.lock().unwrap().entry((day, metric)).or_default() += n;
        }
    }
    let named = std::mem::take(&mut *PENDING_NAMED.lock().unwrap());
    for ((day, metric), n) in named {
        let r = sqlx::query(
            "INSERT INTO daily_stats (day, metric, value) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE value = value + VALUES(value)",
        )
        .bind(day)
        .bind(&metric)
        .bind(n)
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "write daily statistics failed");
            *PENDING_NAMED.lock().unwrap().entry((day, metric)).or_default() += n;
        }
    }
    let systems = std::mem::take(&mut *PENDING_SYSTEMS.lock().unwrap());
    for ((day, country, system), n) in systems {
        let metric = format!("{COUNTRY_SYSTEM}{}:{system}", String::from_utf8_lossy(&country));
        let r = sqlx::query(
            "INSERT INTO daily_stats (day, metric, value) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE value = value + VALUES(value)",
        )
        .bind(day)
        .bind(&metric)
        .bind(n)
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "write country statistics failed");
            *PENDING_SYSTEMS.lock().unwrap().entry((day, country, system)).or_default() += n;
        }
    }
    let largest = std::mem::take(&mut *PENDING_MAX.lock().unwrap());
    for ((day, metric), n) in largest {
        let r = sqlx::query(
            "INSERT INTO daily_stats (day, metric, value) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE value = GREATEST(value, VALUES(value))",
        )
        .bind(day)
        .bind(metric)
        .bind(n)
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "write daily statistics failed");
            let mut max = PENDING_MAX.lock().unwrap();
            let v = max.entry((day, metric)).or_default();
            *v = (*v).max(n);
        }
    }
    let countries = std::mem::take(&mut *PENDING_COUNTRIES.lock().unwrap());
    for ((day, prefix, country), n) in countries {
        let metric = format!("{prefix}{}", String::from_utf8_lossy(&country));
        let r = sqlx::query(
            "INSERT INTO daily_stats (day, metric, value) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE value = value + VALUES(value)",
        )
        .bind(day)
        .bind(&metric)
        .bind(n)
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::warn!(error = %e, "write country statistics failed");
            *PENDING_COUNTRIES.lock().unwrap().entry((day, prefix, country)).or_default() += n;
        }
    }
}

/// Flushes the daily counters every `interval` (and is aborted at shutdown after a final flush).
pub async fn run_flusher(db: MySqlPool, interval: std::time::Duration) {
    let mut t = tokio::time::interval(interval);
    t.tick().await;
    loop {
        t.tick().await;
        flush(&db).await;
    }
}

/// "YYYY-MM-DD" (UTC) of a day number.
pub fn date_string(day: i64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_counted_once_per_call_id() {
        let t0 = 5_000_000_000;
        assert!(call_started_at("call-a-for-the-test", t0));
        assert!(!call_started_at("call-a-for-the-test", t0 + 1_000), "the same offer to another device");
        assert!(!call_started_at("call-a-for-the-test", t0 + 9 * 60_000), "a retry");
        assert!(call_started_at("call-b-for-the-test", t0 + 2_000));
        assert!(call_started_at("call-a-for-the-test", t0 + 9 * 60_000 + CALL_MEMORY_MS), "long after: another call");
    }

    #[test]
    fn connections_peak_is_the_largest_of_the_day() {
        let mut max = BTreeMap::new();
        connections_at(&mut max, 100, 3);
        connections_at(&mut max, 100, 7);
        connections_at(&mut max, 100, 5);
        connections_at(&mut max, 101, 2);
        connections_at(&mut max, 102, 0);
        assert_eq!(max.get(&(100, CONNECTIONS_PEAK)), Some(&7));
        assert_eq!(max.get(&(101, CONNECTIONS_PEAK)), Some(&2));
        assert_eq!(max.get(&(102, CONNECTIONS_PEAK)), None, "an empty day writes nothing");
    }

    #[test]
    fn call_sessions_count_distinct_accounts_per_day() {
        let mut today = (0, BTreeMap::new());
        assert_eq!(call_session_at(&mut today, 11, 100), (true, 1));
        assert_eq!(call_session_at(&mut today, 11, 100), (false, 2), "the same account again");
        assert_eq!(call_session_at(&mut today, 22, 100), (true, 1));
        assert_eq!(call_session_at(&mut today, 11, 100), (false, 3));
        // The next day starts empty: yesterday's accounts are forgotten.
        assert_eq!(call_session_at(&mut today, 11, 101), (true, 1));
        assert_eq!(today.1.len(), 1);
    }

    #[test]
    fn distinct_ids_count_once_a_day() {
        let mut seen = (0, Default::default());
        assert!(first_today(&mut seen, 7, 200));
        assert!(!first_today(&mut seen, 7, 200), "the same bot or account again");
        assert!(first_today(&mut seen, 8, 200));
        // The next day starts empty.
        assert!(first_today(&mut seen, 7, 201));
        assert_eq!(seen.1.len(), 1);
        // The hash is keyed: stable within a run, and not the id itself.
        assert_eq!(private_hash("bot-a"), private_hash("bot-a"));
        assert_ne!(private_hash("bot-a"), private_hash("bot-b"));
    }

    #[test]
    fn systems_of_devices() {
        assert_eq!(system_of("android", None), "android");
        assert_eq!(system_of("ios", Some("macos")), "ios");
        assert_eq!(system_of("desktop", Some("linux")), "linux");
        assert_eq!(system_of("desktop", None), "desktop", "an app older than the os parameter");
        assert_eq!(system_of("desktop", Some("beos")), "desktop");
        assert_eq!(system_of("cli", None), "other");
        for (p, os) in [("android", None), ("desktop", Some("windows")), ("desktop", Some("macos")), ("web", None)] {
            assert!(SYSTEMS.contains(&system_of(p, os)));
        }
    }

    #[test]
    fn rolling_window() {
        let r = Rolling24h::new();
        let t0 = 1_000 * HOUR_MS;
        r.add_at(t0, 2);
        r.add_at(t0 + HOUR_MS, 3);
        assert_eq!(r.sum_at(t0 + HOUR_MS), 5);
        assert_eq!(r.sum_at(t0 + 23 * HOUR_MS), 5);
        assert_eq!(r.sum_at(t0 + 24 * HOUR_MS), 3);
        // The slot of t0 is reused 24 hours later.
        r.add_at(t0 + 24 * HOUR_MS, 1);
        assert_eq!(r.sum_at(t0 + 24 * HOUR_MS), 4);
        assert_eq!(r.sum_at(t0 + 48 * HOUR_MS), 0);
    }

    #[test]
    fn rate_limit_buckets_keep_only_the_prefix() {
        rate_limited("login:ip:203.0.113.9");
        rate_limited("login:number:1234567890123456");
        rate_limited("weird key/with stuff");
        let s = rate_limited_snapshot();
        assert!(s["login"] >= 2);
        assert!(s.keys().all(|k| !k.contains('.') && !k.contains(' ')));
    }

    #[test]
    fn dates() {
        assert_eq!(date_string(0), "1970-01-01");
        assert_eq!(date_string(day_of(951_782_400_000)), "2000-02-29");
        assert_eq!(date_string(day_of(1_790_000_000_123)), "2026-09-21");
    }

    #[test]
    fn rating_versions_are_only_plain_version_numbers() {
        assert_eq!(rating_version("0.2.18"), Some("0.2.18"));
        assert_eq!(rating_version("1.0"), Some("1.0"));
        for bad in ["", "1", "1.2.3.4", "1.2.x", "1..2", "1234.1", "1.2:5", "0.2.18-beta"] {
            assert_eq!(rating_version(bad), None, "{bad}");
        }
    }
}
