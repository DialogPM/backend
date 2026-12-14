//! Map tiles through this server (docs/API.md, "Map tiles"): `GET /v1/tiles/{z}/{x}/{y}.png`.
//!
//! Clients that show a shared location draw a map. Fetching its tiles straight from a public
//! tile server would tell that server the user's IP address together with the area on screen,
//! which is where the shared location is. Here the clients ask this server instead, which
//! fetches each tile once from the configured upstream and keeps it in a disk cache.
//!
//! What each side learns:
//! * The upstream sees only this server: its address and its own User-Agent, never a client's
//!   address, User-Agent, cookies, Referer or any other client header; and only the tiles that
//!   were not cached already, mixed with those of every other user.
//! * This server sees the client's address and the tiles it asks for, not the account: the
//!   route takes no token (an Authorization header is ignored, no account is looked up) and
//!   clients use a connection of their own for it. An operator could still match addresses
//!   and times against other requests, so nothing about these requests is kept: the request
//!   log leaves the path out, errors are logged without the tile or the upstream URL, and the
//!   cache stores tiles by z/x/y only, with no client information and no access log. The
//!   per-address rate limit holds only a counter per address, in memory, for minutes.
//!
//! Guard rails: only the three validated integers are ever put into the configured URL
//! template (never an open proxy), at most 2 upstream fetches at once, one fetch per tile at a
//! time (concurrent requests for it wait for that fetch), a cap on upstream fetches per minute
//! (beyond it uncached tiles get 503), no prefetching of any kind.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{not_found, rate_limited, ApiError};
use crate::ratelimit::{Limiter, LocalBucket, Rule};
use crate::state::Cidr;

/// Largest tile accepted from the upstream.
const MAX_TILE_BYTES: usize = 1 << 20;
/// Upstream fetches running at once (OSM tile usage policy: at most 2 connections).
const MAX_CONCURRENT_FETCHES: usize = 2;
/// How long a request waits for a fetch slot before giving up (stale copy or 503).
const FETCH_SLOT_WAIT: Duration = Duration::from_secs(10);
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Lifetime of a cached tile, whatever the upstream says.
const MAX_TTL: Duration = Duration::from_secs(365 * 86_400);
/// Bounds of the max-age clients get.
const CLIENT_MAX_AGE: u64 = 7 * 86_400;
const CLIENT_MIN_AGE: u64 = 86_400;
/// After eviction the cache is brought down to this share of the cap (so that it does not run
/// for every new tile).
const EVICT_TO_PERCENT: u64 = 90;
/// The file of a tile that is read again is touched (its mtime set) at most this often, so
/// that the order of use survives a restart without a write per hit.
const TOUCH_EVERY_SECS: u64 = 3600;
const MAGIC: &[u8; 4] = b"DTC1";

/// Checks an upstream URL template: https (http only to this machine), with {z}, {x} and {y}
/// and no other placeholder.
pub fn check_upstream(template: &str) -> Result<(), String> {
    for p in ["{z}", "{x}", "{y}"] {
        if !template.contains(p) {
            return Err(format!("must contain {p}"));
        }
    }
    let sample = template.replace("{z}", "0").replace("{x}", "0").replace("{y}", "0");
    if sample.contains('{') || sample.contains('}') {
        return Err("only {z}, {x} and {y} may be used".into());
    }
    let url = url::Url::parse(&sample).map_err(|e| format!("not a URL: {e}"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err("must be an https:// URL (http:// only for localhost)".into()),
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("has no host".into());
    }
    Ok(())
}

/// A validated tile address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TileKey {
    pub z: u8,
    pub x: u32,
    pub y: u32,
}

/// A decimal integer as written by the clients: digits only, no sign, no leading zero.
fn strict_int(s: &str, max_len: usize) -> Option<u32> {
    if s.is_empty() || s.len() > max_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

/// Parses the raw (not percent-decoded) request path `/v1/tiles/{z}/{x}/{y}.png`.
pub fn parse_path(path: &str, max_zoom: u8) -> Option<TileKey> {
    let rest = path.strip_prefix("/v1/tiles/")?;
    let mut parts = rest.split('/');
    let (z, x, file) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let y = file.strip_suffix(".png")?;
    let z = strict_int(z, 2)?;
    if z > max_zoom as u32 {
        return None;
    }
    let (x, y) = (strict_int(x, 7)?, strict_int(y, 7)?);
    let n = 1u32 << z;
    (x < n && y < n).then_some(TileKey { z: z as u8, x, y })
}

/// What a cached tile carries besides its bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Meta {
    /// Unix ms until which the tile is fresh.
    expires: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    content_type: String,
}

struct Cached {
    meta: Meta,
    body: bytes::Bytes,
}

fn encode(meta: &Meta, body: &[u8]) -> Vec<u8> {
    let head = serde_json::to_vec(meta).expect("meta serializes");
    let mut out = Vec::with_capacity(8 + head.len() + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(head.len() as u32).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(body);
    out
}

fn decode(mut data: Vec<u8>) -> Option<Cached> {
    if data.len() < 8 || &data[..4] != MAGIC {
        return None;
    }
    let n = u32::from_be_bytes(data[4..8].try_into().ok()?) as usize;
    let meta: Meta = serde_json::from_slice(data.get(8..8 + n)?).ok()?;
    let body = bytes::Bytes::from(data.split_off(8 + n));
    Some(Cached { meta, body })
}

#[derive(Clone, Copy)]
struct IndexEntry {
    size: u64,
    /// Order of last use (higher: more recent).
    tick: u64,
    /// Unix seconds the file's mtime was last set.
    touched: u64,
}

#[derive(Default)]
struct Index {
    entries: HashMap<TileKey, IndexEntry>,
    total: u64,
    tick: u64,
}

impl Index {
    fn put(&mut self, key: TileKey, size: u64, touched: u64) {
        self.tick += 1;
        let e = IndexEntry { size, tick: self.tick, touched };
        if let Some(old) = self.entries.insert(key, e) {
            self.total -= old.size;
        }
        self.total += size;
    }

    fn remove(&mut self, key: &TileKey) {
        if let Some(old) = self.entries.remove(key) {
            self.total -= old.size;
        }
    }
}

pub struct Settings {
    pub upstream: String,
    pub cache_dir: PathBuf,
    pub cache_max_bytes: u64,
    pub max_zoom: u8,
    pub attribution: String,
    pub user_agent: String,
    pub min_ttl: Duration,
    pub per_ip: Rule,
    pub upstream_per_minute: u32,
    pub trusted_proxy_header: String,
    pub trusted_proxies: Vec<Cidr>,
}

impl Settings {
    /// None when tiles are off (empty upstream).
    pub fn from_config(cfg: &Config) -> Option<Settings> {
        if cfg.tiles_upstream.is_empty() {
            return None;
        }
        Some(Settings {
            upstream: cfg.tiles_upstream.clone(),
            cache_dir: PathBuf::from(&cfg.tiles_cache_dir),
            cache_max_bytes: (cfg.tiles_cache_max_mb as u64) << 20,
            max_zoom: cfg.tiles_max_zoom.clamp(0, 19) as u8,
            attribution: cfg.tiles_attribution.clone(),
            user_agent: cfg.tiles_user_agent.clone(),
            min_ttl: Duration::from_secs(cfg.tiles_min_ttl_days as u64 * 86_400),
            per_ip: if cfg.disable_rate_limits {
                Rule::default()
            } else {
                Rule::new(cfg.tiles_per_ip_per_minute as u32, Duration::from_secs(60))
            },
            upstream_per_minute: cfg.tiles_upstream_per_minute as u32,
            trusted_proxy_header: cfg.trusted_proxy_header.clone(),
            trusted_proxies: cfg.trusted_proxies.clone(),
        })
    }
}

pub struct Tiles {
    s: Settings,
    client: reqwest::Client,
    limiter: Limiter,
    upstream_budget: Mutex<LocalBucket>,
    fetch_slots: tokio::sync::Semaphore,
    inflight: Mutex<HashMap<TileKey, Arc<tokio::sync::Mutex<()>>>>,
    index: Mutex<Index>,
    evicting: AtomicBool,
    #[cfg(test)]
    upstream_calls: AtomicU64,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Why no tile could be had from the upstream.
enum FetchError {
    /// The upstream guard said no (per-minute cap or no fetch slot in time): 503.
    Busy(Duration),
    /// The upstream failed or answered something that is not a tile: 502.
    Upstream,
}

enum Fetched {
    New(Cached),
    NotModified { expires: i64 },
}

impl Tiles {
    pub fn new(mut s: Settings) -> Result<Arc<Tiles>, String> {
        if let Err(e) = std::fs::create_dir_all(&s.cache_dir) {
            let fallback = std::env::temp_dir().join("dialog-tiles");
            tracing::warn!(error = %e, dir = %s.cache_dir.display(), fallback = %fallback.display(),
                "tile cache directory not writable; using a temporary one (set CHATAPP_TILES_CACHE_DIR to a writable volume)");
            std::fs::create_dir_all(&fallback).map_err(|e| format!("tile cache {}: {e}", fallback.display()))?;
            s.cache_dir = fallback;
        }
        let client = reqwest::Client::builder()
            .user_agent(s.user_agent.clone())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(FETCH_TIMEOUT)
            .build()
            .map_err(|e| format!("tile client: {e}"))?;
        let budget = LocalBucket::new(Rule::new(s.upstream_per_minute.max(1), Duration::from_secs(60)));
        Ok(Arc::new(Tiles {
            s,
            client,
            limiter: Limiter::with_capacity(100_000),
            upstream_budget: Mutex::new(budget),
            fetch_slots: tokio::sync::Semaphore::new(MAX_CONCURRENT_FETCHES),
            inflight: Mutex::new(HashMap::new()),
            index: Mutex::new(Index::default()),
            evicting: AtomicBool::new(false),
            #[cfg(test)]
            upstream_calls: AtomicU64::new(0),
        }))
    }

    /// Builds the cache index from the disk and keeps the cache within its cap, in the
    /// background; forgets refilled rate-limit buckets now and then.
    pub fn start(self: &Arc<Self>) {
        let t = self.clone();
        tokio::spawn(async move {
            let t2 = t.clone();
            let _ = tokio::task::spawn_blocking(move || {
                t2.scan();
                t2.evict();
            })
            .await;
            let mut tick = tokio::time::interval(Duration::from_secs(600));
            loop {
                tick.tick().await;
                t.limiter.cleanup();
            }
        });
    }

    /// The `tiles` key of GET /v1/info.
    pub fn info(&self) -> serde_json::Value {
        serde_json::json!({"max_zoom": self.s.max_zoom, "attribution": self.s.attribution})
    }

    fn path_of(&self, k: TileKey) -> PathBuf {
        self.s.cache_dir.join(k.z.to_string()).join(k.x.to_string()).join(format!("{}.tile", k.y))
    }

    /// Reads the cache directory into the index (oldest use first, by mtime) and removes
    /// temporary files left by an interrupted write.
    fn scan(&self) {
        let mut found: Vec<(SystemTime, TileKey, u64)> = Vec::new();
        let dirs = |p: &Path| -> Vec<(String, PathBuf)> {
            std::fs::read_dir(p)
                .map(|rd| rd.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).collect())
                .unwrap_or_default()
        };
        for (zn, zp) in dirs(&self.s.cache_dir) {
            let Some(z) = strict_int(&zn, 2).filter(|z| *z <= 19) else { continue };
            for (xn, xp) in dirs(&zp) {
                let Some(x) = strict_int(&xn, 7) else { continue };
                for (name, p) in dirs(&xp) {
                    if name.contains(".tmp") {
                        let _ = std::fs::remove_file(&p);
                        continue;
                    }
                    let Some(y) = name.strip_suffix(".tile").and_then(|y| strict_int(y, 7)) else { continue };
                    let Ok(md) = std::fs::metadata(&p) else { continue };
                    found.push((md.modified().unwrap_or(UNIX_EPOCH), TileKey { z: z as u8, x, y }, md.len()));
                }
            }
        }
        found.sort_by_key(|f| f.0);
        let mut idx = self.index.lock().unwrap();
        for (mtime, key, size) in found {
            // Entries written meanwhile are newer: keep them as they are.
            if !idx.entries.contains_key(&key) {
                let touched = mtime.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                idx.put(key, size, touched);
            }
        }
    }

    /// Removes the least recently used tiles until the cache is within 90 % of its cap.
    fn evict(&self) {
        let victims: Vec<TileKey> = {
            let mut idx = self.index.lock().unwrap();
            if idx.total <= self.s.cache_max_bytes {
                self.evicting.store(false, Ordering::Release);
                return;
            }
            let target = self.s.cache_max_bytes / 100 * EVICT_TO_PERCENT;
            let mut order: Vec<(u64, TileKey, u64)> = idx.entries.iter().map(|(k, e)| (e.tick, *k, e.size)).collect();
            order.sort_unstable_by_key(|o| o.0);
            let mut out = Vec::new();
            let mut total = idx.total;
            for (_, k, size) in order {
                if total <= target {
                    break;
                }
                total -= size;
                out.push(k);
            }
            for k in &out {
                idx.remove(k);
            }
            out
        };
        for k in victims {
            let _ = std::fs::remove_file(self.path_of(k));
        }
        self.evicting.store(false, Ordering::Release);
    }

    fn maybe_evict(self: &Arc<Self>) {
        let over = self.index.lock().unwrap().total > self.s.cache_max_bytes;
        if over && !self.evicting.swap(true, Ordering::AcqRel) {
            let t = self.clone();
            tokio::task::spawn_blocking(move || t.evict());
        }
    }

    async fn read_cache(self: &Arc<Self>, k: TileKey) -> Option<Cached> {
        let data = match tokio::fs::read(self.path_of(k)).await {
            Ok(d) => d,
            Err(_) => {
                self.index.lock().unwrap().remove(&k);
                return None;
            }
        };
        let size = data.len() as u64;
        let c = decode(data)?;
        let now = now_secs();
        let touch = {
            let mut idx = self.index.lock().unwrap();
            let touched = idx.entries.get(&k).map(|e| e.touched).unwrap_or(0);
            let touch = now.saturating_sub(touched) >= TOUCH_EVERY_SECS;
            idx.put(k, size, if touch { now } else { touched });
            touch
        };
        if touch {
            let p = self.path_of(k);
            tokio::task::spawn_blocking(move || {
                if let Ok(f) = std::fs::File::options().write(true).open(p) {
                    let _ = f.set_modified(SystemTime::now());
                }
            });
        }
        Some(c)
    }

    /// Writes a tile atomically (temporary file, then rename) and records it in the index.
    async fn write_cache(self: &Arc<Self>, k: TileKey, c: &Cached) {
        let path = self.path_of(k);
        let data = encode(&c.meta, &c.body);
        let size = data.len() as u64;
        let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let dir = path.parent().expect("tile path has a parent");
            std::fs::create_dir_all(dir)?;
            let tmp = dir.join(format!("{}.tmp{:016x}", path.file_name().unwrap().to_string_lossy(), rand::random::<u64>()));
            if let Err(e) = std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &path)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(())
        })
        .await;
        match res {
            Ok(Ok(())) => {
                self.index.lock().unwrap().put(k, size, now_secs());
                self.maybe_evict();
            }
            // No tile coordinates in the log.
            Ok(Err(e)) => tracing::warn!(error = %e, "tile cache write failed"),
            Err(_) => {}
        }
    }

    fn upstream_url(&self, k: TileKey) -> String {
        self.s
            .upstream
            .replace("{z}", &k.z.to_string())
            .replace("{x}", &k.x.to_string())
            .replace("{y}", &k.y.to_string())
    }

    /// One upstream request, under the global guard.
    async fn fetch(&self, k: TileKey, stale: Option<&Meta>) -> Result<Fetched, FetchError> {
        if let Err(wait) = self.upstream_budget.lock().unwrap().take(1) {
            return Err(FetchError::Busy(wait.max(Duration::from_secs(1))));
        }
        let _slot = match tokio::time::timeout(FETCH_SLOT_WAIT, self.fetch_slots.acquire()).await {
            Ok(Ok(p)) => p,
            _ => return Err(FetchError::Busy(Duration::from_secs(5))),
        };
        #[cfg(test)]
        self.upstream_calls.fetch_add(1, Ordering::Relaxed);
        // Only our own headers: the client's are never passed on.
        let mut req = self.client.get(self.upstream_url(k)).header(header::ACCEPT, "image/png,image/*;q=0.8");
        if let Some(m) = stale {
            if let Some(e) = &m.etag {
                req = req.header(header::IF_NONE_MATCH, e);
            }
            if let Some(lm) = &m.last_modified {
                req = req.header(header::IF_MODIFIED_SINCE, lm);
            }
        }
        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                // Without the URL: it holds the tile.
                tracing::warn!(error = %e.without_url(), "tile upstream unreachable");
                return Err(FetchError::Upstream);
            }
        };
        let status = resp.status();
        let now = crate::now_millis();
        if status == StatusCode::NOT_MODIFIED && stale.is_some() {
            let ttl = self.ttl(resp.headers());
            return Ok(Fetched::NotModified { expires: now + ttl.as_millis() as i64 });
        }
        if status != StatusCode::OK {
            tracing::warn!(status = status.as_u16(), "tile upstream answered with an error");
            return Err(FetchError::Upstream);
        }
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(content_type.as_str(), "image/png" | "image/jpeg" | "image/webp") {
            tracing::warn!("tile upstream answered with something that is not an image");
            return Err(FetchError::Upstream);
        }
        if resp.content_length().is_some_and(|n| n > MAX_TILE_BYTES as u64) {
            tracing::warn!("tile upstream answered with an oversized tile");
            return Err(FetchError::Upstream);
        }
        let ttl = self.ttl(resp.headers());
        let etag = header_string(resp.headers(), header::ETAG);
        let last_modified = header_string(resp.headers(), header::LAST_MODIFIED);
        let mut body = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_TILE_BYTES {
                        tracing::warn!("tile upstream answered with an oversized tile");
                        return Err(FetchError::Upstream);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e.without_url(), "tile upstream read failed");
                    return Err(FetchError::Upstream);
                }
            }
        }
        if body.is_empty() || (content_type == "image/png" && !body.starts_with(b"\x89PNG\r\n\x1a\n")) {
            tracing::warn!("tile upstream answered with something that is not an image");
            return Err(FetchError::Upstream);
        }
        Ok(Fetched::New(Cached {
            meta: Meta { expires: now + ttl.as_millis() as i64, etag, last_modified, content_type },
            body: body.into(),
        }))
    }

    /// max(the upstream's lifetime for the tile, the configured minimum), at most a year.
    fn ttl(&self, h: &HeaderMap) -> Duration {
        upstream_ttl(h).unwrap_or_default().max(self.s.min_ttl).min(MAX_TTL)
    }

    /// Serves one validated tile: from the cache when fresh, otherwise fetched (or
    /// revalidated) once for all concurrent requests; a stale copy when the upstream fails.
    async fn get_tile(self: &Arc<Self>, k: TileKey) -> Result<Cached, ApiError> {
        let now = crate::now_millis();
        if let Some(c) = self.read_cache(k).await {
            if c.meta.expires > now {
                return Ok(c);
            }
        }
        let lock = self.inflight.lock().unwrap().entry(k).or_default().clone();
        let result = {
            let _g = lock.lock().await;
            self.get_tile_locked(k).await
        };
        {
            let mut m = self.inflight.lock().unwrap();
            // The map's and ours: nobody else waits for this tile.
            if Arc::strong_count(&lock) == 2 {
                m.remove(&k);
            }
        }
        result
    }

    async fn get_tile_locked(self: &Arc<Self>, k: TileKey) -> Result<Cached, ApiError> {
        // Fetched by the request we waited for?
        let cached = self.read_cache(k).await;
        let now = crate::now_millis();
        if let Some(c) = &cached {
            if c.meta.expires > now {
                return Ok(cached.unwrap());
            }
        }
        match self.fetch(k, cached.as_ref().map(|c| &c.meta)).await {
            Ok(Fetched::New(c)) => {
                self.write_cache(k, &c).await;
                Ok(c)
            }
            Ok(Fetched::NotModified { expires }) => {
                let mut c = cached.expect("304 only with a cached copy");
                c.meta.expires = expires;
                self.write_cache(k, &c).await;
                Ok(c)
            }
            // A stale copy beats none.
            Err(_) if cached.is_some() => Ok(cached.unwrap()),
            Err(FetchError::Busy(wait)) => {
                let mut e = ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "map tiles are busy, try again later");
                e.retry_after = Some(wait);
                Err(e)
            }
            Err(FetchError::Upstream) => {
                Err(ApiError::new(StatusCode::BAD_GATEWAY, "upstream_unavailable", "the map tile server is not reachable"))
            }
        }
    }
}

fn header_string(h: &HeaderMap, name: header::HeaderName) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty() && v.len() <= 256).map(String::from)
}

/// The lifetime the upstream gives a response: Cache-Control max-age (s-maxage first), else
/// Expires minus Date (or now).
fn upstream_ttl(h: &HeaderMap) -> Option<Duration> {
    if let Some(cc) = h.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()) {
        let mut max_age = None;
        for d in cc.split(',').map(str::trim) {
            let (name, value) = d.split_once('=').unwrap_or((d, ""));
            let secs = value.trim_matches('"').parse::<u64>().ok();
            match name.trim().to_ascii_lowercase().as_str() {
                "s-maxage" => return secs.map(Duration::from_secs),
                "max-age" => max_age = secs.map(Duration::from_secs),
                _ => {}
            }
        }
        if max_age.is_some() {
            return max_age;
        }
    }
    let date = |n| h.get(n).and_then(|v: &HeaderValue| v.to_str().ok()).and_then(|v| httpdate::parse_http_date(v).ok());
    let expires = date(header::EXPIRES)?;
    let base = date(header::DATE).unwrap_or_else(SystemTime::now);
    Some(expires.duration_since(base).unwrap_or_default())
}

/// The tile routes (state applied: merge into any router). `None`: tiles are off, every tile
/// path answers 404.
pub fn router<S: Clone + Send + Sync + 'static>(tiles: Option<Arc<Tiles>>) -> Router<S> {
    Router::new().route("/v1/tiles/{*rest}", get(serve)).with_state(tiles)
}

/// GET /v1/tiles/{z}/{x}/{y}.png, without authentication: the request's headers are read for
/// the client address only (behind the trusted proxy), never for a token.
async fn serve(
    State(tiles): State<Option<Arc<Tiles>>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(t) = tiles else {
        return not_found("map tiles are not enabled on this server").into_response();
    };
    let ip = crate::state::client_ip_from(&t.s.trusted_proxy_header, &t.s.trusted_proxies, &headers, peer);
    if let Err(wait) = t.limiter.allow(&ip, t.s.per_ip) {
        crate::metrics::rate_limited("tiles");
        return rate_limited(wait).into_response();
    }
    let Some(k) = parse_path(uri.path(), t.s.max_zoom) else {
        return not_found("no such tile").into_response();
    };
    match t.get_tile(k).await {
        Ok(c) => tile_response(c),
        Err(e) => e.into_response(),
    }
}

fn tile_response(c: Cached) -> Response {
    let remaining = ((c.meta.expires - crate::now_millis()).max(0) as u64).div_ceil(1000);
    let max_age = remaining.clamp(CLIENT_MIN_AGE, CLIENT_MAX_AGE);
    let ct = HeaderValue::from_str(&c.meta.content_type).unwrap_or(HeaderValue::from_static("image/png"));
    let mut resp = (StatusCode::OK, c.body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, ct);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_str(&format!("public, max-age={max_age}")).expect("ascii"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Public pictures without credentials: map libraries that fetch tiles (rather than
    // using <img>) may read them from any origin.
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("cross-origin"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Request;
    use std::sync::atomic::AtomicUsize;
    use tower::ServiceExt;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nfake tile bytes for the tests, padded to some length.....";

    #[test]
    fn upstream_templates() {
        assert!(check_upstream("https://tile.openstreetmap.org/{z}/{x}/{y}.png").is_ok());
        assert!(check_upstream("http://localhost:8080/{z}/{x}/{y}.png").is_ok());
        assert!(check_upstream("http://[::1]:8080/t/{z}/{x}/{y}").is_ok());
        assert!(check_upstream("http://example.org/{z}/{x}/{y}.png").is_err());
        assert!(check_upstream("https://example.org/{z}/{y}.png").is_err());
        assert!(check_upstream("https://{s}.example.org/{z}/{x}/{y}.png").is_err());
        assert!(check_upstream("file:///{z}/{x}/{y}.png").is_err());
        assert!(check_upstream("{z}{x}{y}").is_err());
    }

    #[test]
    fn paths() {
        let ok = |p: &str| parse_path(p, 17);
        assert_eq!(ok("/v1/tiles/0/0/0.png"), Some(TileKey { z: 0, x: 0, y: 0 }));
        assert_eq!(ok("/v1/tiles/17/131071/131071.png"), Some(TileKey { z: 17, x: 131071, y: 131071 }));
        assert_eq!(ok("/v1/tiles/3/7/5.png"), Some(TileKey { z: 3, x: 7, y: 5 }));
        for bad in [
            "/v1/tiles/18/0/0.png",        // above max zoom
            "/v1/tiles/3/8/0.png",         // x >= 2^z
            "/v1/tiles/3/0/8.png",         // y >= 2^z
            "/v1/tiles/0/1/0.png",
            "/v1/tiles/-1/0/0.png",
            "/v1/tiles/+1/0/0.png",
            "/v1/tiles/1/+0/0.png",
            "/v1/tiles/01/0/0.png",
            "/v1/tiles/1/00/0.png",
            "/v1/tiles/1/0/01.png",
            "/v1/tiles/a/0/0.png",
            "/v1/tiles/1/0x1/0.png",
            "/v1/tiles/1/ 1/0.png",
            "/v1/tiles/1/0/0.jpg",
            "/v1/tiles/1/0/0.png.png",
            "/v1/tiles/1/0/0.PNG",
            "/v1/tiles/1/0/0",
            "/v1/tiles/1/0/.png",
            "/v1/tiles/1/0/0.png/",
            "/v1/tiles/1/0/0/0.png",
            "/v1/tiles/1/0.png",
            "/v1/tiles/../../etc/passwd",
            "/v1/tiles/1/../0.png",
            "/v1/tiles/1/%2e%2e/0.png",
            "/v1/tiles/1/0/..%2f0.png",
            "/v1/tiles//0/0.png",
            "/v1/tiles/1/00000000000001/0.png",
            "/v1/tiles/99999999999999999999/0/0.png",
            "/v1/tile/1/0/0.png",
        ] {
            assert_eq!(ok(bad), None, "{bad}");
        }
        assert_eq!(parse_path("/v1/tiles/19/524287/0.png", 19), Some(TileKey { z: 19, x: 524287, y: 0 }));
        assert_eq!(parse_path("/v1/tiles/19/524288/0.png", 19), None);
    }

    #[test]
    fn upstream_lifetimes() {
        let h = |pairs: &[(&'static str, &str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.insert(*k, HeaderValue::from_str(v).unwrap());
            }
            m
        };
        assert_eq!(upstream_ttl(&h(&[("cache-control", "max-age=3600")])), Some(Duration::from_secs(3600)));
        assert_eq!(upstream_ttl(&h(&[("cache-control", "public, max-age=10, s-maxage=99")])), Some(Duration::from_secs(99)));
        assert_eq!(
            upstream_ttl(&h(&[("date", "Wed, 21 Oct 2015 07:28:00 GMT"), ("expires", "Wed, 21 Oct 2015 08:28:00 GMT")])),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(upstream_ttl(&h(&[])), None);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Png,
        Fail,
        Html,
        Hang,
    }

    struct Upstream {
        calls: AtomicUsize,
        mode: Mutex<Mode>,
        cache_control: Mutex<&'static str>,
        seen: Mutex<Vec<HeaderMap>>,
    }

    async fn upstream() -> (Arc<Upstream>, String) {
        let u = Arc::new(Upstream {
            calls: AtomicUsize::new(0),
            mode: Mutex::new(Mode::Png),
            cache_control: Mutex::new("max-age=60"),
            seen: Mutex::new(Vec::new()),
        });
        let u2 = u.clone();
        let app = Router::new().route(
            "/{z}/{x}/{y}",
            get(move |headers: HeaderMap| {
                let u = u2.clone();
                async move {
                    u.calls.fetch_add(1, Ordering::SeqCst);
                    u.seen.lock().unwrap().push(headers.clone());
                    let mode = *u.mode.lock().unwrap();
                    match mode {
                        Mode::Fail => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        Mode::Html => ([(header::CONTENT_TYPE, "text/html")], "<html>hi</html>").into_response(),
                        Mode::Hang => {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            ([(header::CONTENT_TYPE, "image/png")], PNG).into_response()
                        }
                        Mode::Png => {
                            if headers.get(header::IF_NONE_MATCH).is_some_and(|v| v == "\"v1\"") {
                                return StatusCode::NOT_MODIFIED.into_response();
                            }
                            let cc = *u.cache_control.lock().unwrap();
                            (
                                [(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, cc), (header::ETAG, "\"v1\"")],
                                PNG,
                            )
                                .into_response()
                        }
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (u, format!("http://127.0.0.1:{}/{{z}}/{{x}}/{{y}}", addr.port()))
    }

    fn settings(upstream: &str, dir: &Path) -> Settings {
        Settings {
            upstream: upstream.into(),
            cache_dir: dir.to_path_buf(),
            cache_max_bytes: 1 << 30,
            max_zoom: 17,
            attribution: "© OpenStreetMap contributors".into(),
            user_agent: "Dialog-tile-cache/test (+https://example.org)".into(),
            min_ttl: Duration::from_secs(7 * 86_400),
            per_ip: Rule::new(600, Duration::from_secs(60)),
            upstream_per_minute: 300,
            trusted_proxy_header: String::new(),
            trusted_proxies: Vec::new(),
        }
    }

    fn app(t: Option<Arc<Tiles>>) -> Router {
        let peer: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        router::<()>(t).layer(axum::Extension(ConnectInfo(peer)))
    }

    async fn get_path(app: &Router, path: &str, extra: &[(&str, &str)]) -> Response {
        let mut b = Request::builder().uri(path);
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap()
    }

    async fn body(r: Response) -> bytes::Bytes {
        axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap()
    }

    #[tokio::test]
    async fn serves_and_caches() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let t = Tiles::new(settings(&url, dir.path())).unwrap();
        let a = app(Some(t.clone()));
        let r = get_path(&a, "/v1/tiles/5/3/4.png", &[]).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=604800");
        assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(r.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(&body(r).await[..], PNG);
        assert_eq!(u.calls.load(Ordering::SeqCst), 1);
        assert!(dir.path().join("5/3/4.tile").exists());
        // Served from the disk: no second upstream call.
        let r = get_path(&a, "/v1/tiles/5/3/4.png", &[]).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(&body(r).await[..], PNG);
        assert_eq!(u.calls.load(Ordering::SeqCst), 1);
        // Also by a fresh instance reading the same directory (after a restart).
        let t2 = Tiles::new(settings(&url, dir.path())).unwrap();
        t2.scan();
        assert_eq!(t2.index.lock().unwrap().entries.len(), 1);
        let r = get_path(&app(Some(t2)), "/v1/tiles/5/3/4.png", &[]).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(u.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ttl_is_the_longer_of_the_minimum_and_the_upstreams() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let t = Tiles::new(settings(&url, dir.path())).unwrap();
        let a = app(Some(t.clone()));
        let week = 7 * 86_400_000i64;
        // max-age=60: the 7-day minimum applies.
        assert_eq!(get_path(&a, "/v1/tiles/1/0/0.png", &[]).await.status(), StatusCode::OK);
        let c = t.read_cache(TileKey { z: 1, x: 0, y: 0 }).await.unwrap();
        let left = c.meta.expires - crate::now_millis();
        assert!(left > week - 60_000 && left <= week, "{left}");
        // The upstream asks for 30 days: respected.
        *u.cache_control.lock().unwrap() = "max-age=2592000";
        assert_eq!(get_path(&a, "/v1/tiles/1/1/0.png", &[]).await.status(), StatusCode::OK);
        let c = t.read_cache(TileKey { z: 1, x: 1, y: 0 }).await.unwrap();
        let left = c.meta.expires - crate::now_millis();
        assert!(left > 2_592_000_000 - 60_000, "{left}");
    }

    #[tokio::test]
    async fn stale_tiles_are_revalidated_or_served_when_the_upstream_fails() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let t = Tiles::new(settings(&url, dir.path())).unwrap();
        let a = app(Some(t.clone()));
        let k = TileKey { z: 2, x: 1, y: 1 };
        assert_eq!(get_path(&a, "/v1/tiles/2/1/1.png", &[]).await.status(), StatusCode::OK);
        let expire = |t: &Arc<Tiles>| {
            let t = t.clone();
            async move {
                let mut c = t.read_cache(k).await.unwrap();
                c.meta.expires = crate::now_millis() - 1000;
                t.write_cache(k, &c).await;
            }
        };
        // Stale, upstream answers 304 to If-None-Match: refreshed, same bytes.
        expire(&t).await;
        let r = get_path(&a, "/v1/tiles/2/1/1.png", &[]).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(&body(r).await[..], PNG);
        assert_eq!(u.calls.load(Ordering::SeqCst), 2);
        assert_eq!(u.seen.lock().unwrap()[1].get(header::IF_NONE_MATCH).unwrap(), "\"v1\"");
        assert!(t.read_cache(k).await.unwrap().meta.expires > crate::now_millis());
        // Stale, upstream down: the stale copy.
        expire(&t).await;
        *u.mode.lock().unwrap() = Mode::Fail;
        let r = get_path(&a, "/v1/tiles/2/1/1.png", &[]).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(&body(r).await[..], PNG);
        // No copy at all: 502.
        let r = get_path(&a, "/v1/tiles/2/0/0.png", &[]).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert_ne!(r.headers()[header::CONTENT_TYPE], "image/png");
    }

    #[tokio::test]
    async fn non_images_are_refused() {
        let (u, url) = upstream().await;
        *u.mode.lock().unwrap() = Mode::Html;
        let dir = tempfile::tempdir().unwrap();
        let a = app(Some(Tiles::new(settings(&url, dir.path())).unwrap()));
        let r = get_path(&a, "/v1/tiles/3/1/1.png", &[]).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        assert!(!dir.path().join("3/1/1.tile").exists());
    }

    #[tokio::test]
    async fn invalid_paths_never_reach_the_upstream() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let a = app(Some(Tiles::new(settings(&url, dir.path())).unwrap()));
        for p in [
            "/v1/tiles/18/0/0.png",
            "/v1/tiles/2/4/0.png",
            "/v1/tiles/2/0/4.png",
            "/v1/tiles/-1/0/0.png",
            "/v1/tiles/+1/0/0.png",
            "/v1/tiles/01/0/0.png",
            "/v1/tiles/a/b/c.png",
            "/v1/tiles/1/0/0.jpg",
            "/v1/tiles/1/0/0.png/extra",
            "/v1/tiles/1/0/0/0.png",
            "/v1/tiles/1/%2e%2e/0.png",
            "/v1/tiles/..%2f..%2fetc/passwd",
            "/v1/tiles/1/0/0.png%00",
        ] {
            let r = get_path(&a, p, &[]).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{p}");
        }
        assert_eq!(u.calls.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn disabled_answers_404() {
        let a = app(None);
        assert_eq!(get_path(&a, "/v1/tiles/0/0/0.png", &[]).await.status(), StatusCode::NOT_FOUND);
        // And /v1/info has no "tiles" key (see api::tiles_info).
        assert!(crate::api::tiles_info(None).is_none());
        let mut cfg = Config::default();
        cfg.tiles_upstream = String::new();
        assert!(Settings::from_config(&cfg).is_none());
        let cfg = Config::default();
        assert!(Settings::from_config(&cfg).is_some());
    }

    #[tokio::test]
    async fn info_key() {
        let (_u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let t = Tiles::new(settings(&url, dir.path())).unwrap();
        let v = crate::api::tiles_info(Some(&t)).unwrap();
        assert_eq!(v, serde_json::json!({"max_zoom": 17, "attribution": "© OpenStreetMap contributors"}));
    }

    #[tokio::test]
    async fn per_ip_rate_limit() {
        let (_u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let mut s = settings(&url, dir.path());
        s.per_ip = Rule::new(3, Duration::from_secs(60));
        let a = app(Some(Tiles::new(s).unwrap()));
        for _ in 0..3 {
            assert_eq!(get_path(&a, "/v1/tiles/0/0/0.png", &[]).await.status(), StatusCode::OK);
        }
        let r = get_path(&a, "/v1/tiles/0/0/0.png", &[]).await;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r.headers().get(header::RETRY_AFTER).is_some());
    }

    #[tokio::test]
    async fn upstream_guard() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let mut s = settings(&url, dir.path());
        s.upstream_per_minute = 2;
        let a = app(Some(Tiles::new(s).unwrap()));
        assert_eq!(get_path(&a, "/v1/tiles/1/0/0.png", &[]).await.status(), StatusCode::OK);
        assert_eq!(get_path(&a, "/v1/tiles/1/0/1.png", &[]).await.status(), StatusCode::OK);
        // The per-minute cap: an uncached tile gets 503, a cached one is still served.
        let r = get_path(&a, "/v1/tiles/1/1/1.png", &[]).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(r.headers().get(header::RETRY_AFTER).is_some());
        assert_eq!(get_path(&a, "/v1/tiles/1/0/0.png", &[]).await.status(), StatusCode::OK);
        assert_eq!(u.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_requests_for_one_tile_make_one_fetch() {
        let (u, url) = upstream().await;
        *u.mode.lock().unwrap() = Mode::Hang;
        let dir = tempfile::tempdir().unwrap();
        let t = Tiles::new(settings(&url, dir.path())).unwrap();
        let a = app(Some(t.clone()));
        let reqs: Vec<_> = (0..8).map(|_| get_path(&a, "/v1/tiles/4/2/2.png", &[])).collect();
        for r in futures_util::future::join_all(reqs).await {
            assert_eq!(r.status(), StatusCode::OK);
        }
        assert_eq!(u.calls.load(Ordering::SeqCst), 1);
        assert!(t.inflight.lock().unwrap().is_empty());
        // Different tiles: at most two upstream fetches at a time.
        let paths: Vec<String> = (0..6).map(|i| format!("/v1/tiles/4/3/{i}.png")).collect();
        let reqs: Vec<_> = paths.iter().map(|p| get_path(&a, p, &[])).collect();
        let start = std::time::Instant::now();
        for r in futures_util::future::join_all(reqs).await {
            assert_eq!(r.status(), StatusCode::OK);
        }
        assert!(start.elapsed() >= Duration::from_millis(850), "{:?}", start.elapsed());
        assert_eq!(t.upstream_calls.load(Ordering::Relaxed), 7);
    }

    #[tokio::test]
    async fn only_our_user_agent_goes_upstream_and_authorization_is_ignored() {
        let (u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let a = app(Some(Tiles::new(settings(&url, dir.path())).unwrap()));
        let r = get_path(
            &a,
            "/v1/tiles/6/1/2.png",
            &[
                ("authorization", "Bearer not-a-token-at-all"),
                ("user-agent", "ClientBrowser/1.0"),
                ("cookie", "session=secret"),
                ("referer", "https://chat.example/room"),
                ("x-forwarded-for", "203.0.113.9"),
                ("accept-language", "ro-RO"),
            ],
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        let seen = u.seen.lock().unwrap();
        let h = &seen[0];
        assert_eq!(h[header::USER_AGENT], "Dialog-tile-cache/test (+https://example.org)");
        for name in ["authorization", "cookie", "referer", "x-forwarded-for", "accept-language"] {
            assert!(h.get(name).is_none(), "{name} forwarded");
        }
    }

    #[tokio::test]
    async fn cache_size_cap_evicts_the_least_recently_used() {
        let (_u, url) = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let mut s = settings(&url, dir.path());
        let one = encode(
            &Meta { expires: 0, etag: Some("\"v1\"".into()), last_modified: None, content_type: "image/png".into() },
            PNG,
        )
        .len() as u64;
        // Room for 3 tiles (3.5): the fourth goes over, and eviction brings it to 90 %.
        s.cache_max_bytes = one * 7 / 2;
        let t = Tiles::new(s).unwrap();
        let a = app(Some(t.clone()));
        for p in ["/v1/tiles/3/0/0.png", "/v1/tiles/3/0/1.png", "/v1/tiles/3/0/2.png"] {
            assert_eq!(get_path(&a, p, &[]).await.status(), StatusCode::OK);
        }
        // Using 3/0/0 again makes 3/0/1 the least recently used.
        assert_eq!(get_path(&a, "/v1/tiles/3/0/0.png", &[]).await.status(), StatusCode::OK);
        assert_eq!(get_path(&a, "/v1/tiles/3/0/3.png", &[]).await.status(), StatusCode::OK);
        // Eviction runs in the background; run it here too to wait for it.
        t.evict();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!dir.path().join("3/0/1.tile").exists());
        assert!(dir.path().join("3/0/0.tile").exists());
        assert!(dir.path().join("3/0/3.tile").exists());
        let total = t.index.lock().unwrap().total;
        assert!(total <= one * 7 / 2, "{total}");
    }
}
