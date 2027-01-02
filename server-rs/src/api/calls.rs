//! Voice calls: ICE servers with short-lived TURN credentials, admission tokens for the media
//! server of large group calls, and the ratings of calls.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::Sha1;
use sha2::Sha256;

use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{bad_request, ApiResult};
use crate::ratelimit::Rule;
use crate::state::AppState;
use crate::validate::parse_json;

/// One RTCIceServer entry as WebRTC expects it.
#[derive(Serialize)]
struct IceServer {
    urls: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    credential: String,
}

/// Granularity of the credential expiry. Within one window the same account gets the same
/// username, so coturn's per-user quota (`--user-quota`) still applies to an account that keeps
/// asking for new credentials.
const EXPIRY_STEP_SECS: i64 = 600;

/// coturn's REST API scheme ("use-auth-secret"): username is "<expiry unix time>:<anything>",
/// password is base64(HMAC-SHA1(secret, username)).
///
/// The part after the colon is an opaque tag, HMAC-SHA256(secret, account || expiry) truncated:
/// coturn logs the username next to the client IP, and must not learn which account it is. The
/// tag changes with every expiry window, so log lines from different windows are not linkable.
/// The expiry is rounded up to `EXPIRY_STEP_SECS`: credentials stay valid between `ttl_secs` and
/// `ttl_secs + EXPIRY_STEP_SECS`.
pub fn turn_credentials(
    secret: &str,
    account: &str,
    now_secs: i64,
    ttl_secs: i64,
) -> (String, String) {
    let expiry = (now_secs + ttl_secs).div_euclid(EXPIRY_STEP_SECS) * EXPIRY_STEP_SECS + EXPIRY_STEP_SECS;
    let mut tag = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    tag.update(b"chatapp-turn-user\0");
    tag.update(account.as_bytes());
    tag.update(b"\0");
    tag.update(expiry.to_string().as_bytes());
    let tag = hex::encode(&tag.finalize().into_bytes()[..12]);
    let username = format!("{expiry}:{tag}");
    let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(username.as_bytes());
    let pass = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    (username, pass)
}

/// Every way to reach the TURN servers, best first: for each `turn:` URL without a transport,
/// UDP then TCP (TCP gets through networks that block UDP); then, with a TLS port, each of their
/// hosts as `turns:` over TLS (gets through networks that let only HTTPS out, on port 443). URLs
/// that name a transport, and `turns:` URLs, are kept as they are. WebRTC tries them all and
/// prefers UDP, so the slower ones are used only where nothing else works. One credential covers
/// them all (same coturn, same opaque username), so quotas still count once per account.
pub fn turn_url_variants(urls: &[String], tls_port: i64) -> Vec<String> {
    let mut udp = Vec::new();
    let mut tcp = Vec::new();
    let mut tls = Vec::new();
    let mut hosts: Vec<&str> = Vec::new();
    for u in urls {
        let has_transport = u.split_once('?').is_some_and(|(_, q)| q.split('&').any(|p| p.starts_with("transport=")));
        if let Some(rest) = u.strip_prefix("turn:") {
            let host_port = rest.split('?').next().unwrap_or(rest);
            let host = if host_port.starts_with('[') {
                host_port.find(']').map_or(host_port, |i| &host_port[..=i])
            } else {
                host_port.rsplit_once(':').map_or(host_port, |(h, _)| h)
            };
            if !host.is_empty() && !hosts.contains(&host) {
                hosts.push(host);
            }
            if has_transport {
                if u.contains("transport=tcp") { tcp.push(u.clone()) } else { udp.push(u.clone()) }
            } else {
                udp.push(format!("{u}?transport=udp"));
                tcp.push(format!("{u}?transport=tcp"));
            }
        } else {
            tls.push(u.clone());
        }
    }
    if (1..=65_535).contains(&tls_port) {
        for h in hosts {
            let url = format!("turns:{h}:{tls_port}?transport=tcp");
            if !tls.iter().any(|t| t.split('?').next() == url.split('?').next()) {
                tls.push(url);
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for u in udp.into_iter().chain(tcp).chain(tls) {
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

/// `count=0`: the list is asked for ahead of a call that may never happen.
fn counts_a_session(query: Option<&str>) -> bool {
    !query.is_some_and(|q| q.split('&').any(|p| p == "count=0"))
}

/// Calls an account may count in an hour (POST /v1/calls/session).
const SESSION_RULE: Rule = Rule::new(240, Duration::from_secs(3600));

/// POST /v1/calls/session: this device starts or accepts a call, or joins a group call, with a
/// list of servers it already had. For the daily totals only (metrics::call_session): nothing
/// about the call is sent, and which account it was is not kept.
pub async fn session(State(st): State<AppState>, p: Principal) -> ApiResult {
    st.rate_limit(&format!("callsession:{}", p.account), SESSION_RULE)?;
    crate::metrics::call_session(&p.account);
    Ok(no_content())
}

/// GET /v1/calls/ice[?count=0]
pub async fn ice_servers(State(st): State<AppState>, p: Principal, RawQuery(query): RawQuery) -> ApiResult {
    // Without `count=0` an app asks because it starts or accepts a call: the daily totals of
    // call sessions and of distinct accounts in calls (admin statistics). Which account is not
    // kept. `counted` in the answer tells an app that this server knows the difference; with
    // one that does not say it, every request counts.
    let counted = counts_a_session(query.as_deref());
    if counted {
        crate::metrics::call_session(&p.account);
    }
    let mut servers = Vec::new();
    if !st.cfg.stun_urls.is_empty() {
        servers.push(IceServer {
            urls: st.cfg.stun_urls.clone(),
            username: String::new(),
            credential: String::new(),
        });
    }
    let ttl = st.cfg.turn_credential_ttl.as_secs() as i64;
    if !st.cfg.turn_urls.is_empty() {
        crate::metrics::TURN_CREDENTIALS_ISSUED.add(1);
        let (username, credential) = turn_credentials(
            &st.cfg.turn_secret,
            &p.account,
            crate::now_millis() / 1000,
            ttl,
        );
        servers.push(IceServer {
            urls: turn_url_variants(&st.cfg.turn_urls, st.cfg.turn_tls_port),
            username,
            credential,
        });
    }
    Ok(reply(
        StatusCode::OK,
        json!({"ice_servers": servers, "ttl": ttl, "counted": counted}),
    ))
}

/// How long an admission token to the media server stays valid: it is only checked when the
/// device joins (a device that reconnects asks for a new one). The media server refuses
/// anything that expires later than 15 minutes from its own clock.
const SFU_TOKEN_SECS: i64 = 600;

/// Admission token for the media server (server-sfu/src/token.rs has the same function and the
/// same test vector): `v2.<room>.<tag>.<owner>.<expiry>.<id>.<mac>`, the MAC being HMAC-SHA256
/// of the rest under the secret both share. It admits once (`id`), to one room, under one tag.
pub fn sfu_token_string(secret: &[u8], room: &str, tag: &str, owner: &str, expiry: i64, id: &str) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    m.update(b"dialog-sfu-token-v2");
    for part in [room, tag, owner, &expiry.to_string(), id] {
        m.update(b"\0");
        m.update(part.as_bytes());
    }
    let mac = hex::encode(&m.finalize().into_bytes()[..16]);
    format!("v2.{room}.{tag}.{owner}.{expiry}.{id}.{mac}")
}

/// Who a token was given to, as the media server sees it, in two halves of 16 hex characters:
///
/// * the account's tag of the (UTC) day, the same in every room, so that the media server can
///   bound how many places one account takes;
/// * the same value for the same device and room, so that it lets a device replace its own
///   connection (a reconnect) and nobody else's.
///
/// Keyed with the server's own secret, which the media server does not have: it cannot tell the
/// account or the device from it, nor link an account from one day to another. A media server
/// from before the halves compares the whole: a device that reconnects right after midnight is
/// refused there until its old connection times out.
fn sfu_owner(server_secret: &[u8], account: &str, device: i64, room: &str, now_secs: i64) -> String {
    let half = |label: &[u8], parts: &[&str]| {
        let mut m = Hmac::<Sha256>::new_from_slice(server_secret).expect("hmac key");
        m.update(label);
        for part in parts {
            m.update(b"\0");
            m.update(part.as_bytes());
        }
        hex::encode(&m.finalize().into_bytes()[..8])
    };
    let day = now_secs.div_euclid(86_400).to_string();
    half(b"dialog-sfu-account", &[&day, account]) + &half(b"dialog-sfu-owner", &[account, &device.to_string(), room])
}

#[derive(Deserialize)]
struct SfuTokenRequest {
    room: String,
    tag: String,
}

/// A room id: 32 lower-case hex characters.
fn valid_sfu_room(room: &str) -> bool {
    room.len() == 32 && room.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A participant's tag, as the apps make them and the media server accepts them: 8 to 32
/// lower-case letters or digits.
fn valid_sfu_tag(tag: &str) -> bool {
    (8..=32).contains(&tag.len()) && tag.bytes().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
}

/// The token for one request, or what is wrong with the request.
fn sfu_token_for(cfg: &crate::config::Config, account: &str, device: i64, req: &SfuTokenRequest, now_secs: i64, id: [u8; 16]) -> Result<(String, i64), &'static str> {
    if !valid_sfu_room(&req.room) {
        return Err("room must be 32 lower-case hex characters");
    }
    if !valid_sfu_tag(&req.tag) {
        return Err("tag must be 8 to 32 lower-case letters or digits");
    }
    let expiry = now_secs + SFU_TOKEN_SECS;
    let owner = sfu_owner(cfg.server_secret.as_bytes(), account, device, &req.room, now_secs);
    Ok((sfu_token_string(cfg.sfu_secret.as_bytes(), &req.room, &req.tag, &owner, expiry, &hex::encode(id)), expiry))
}

/// Joining large calls: a device asks once per call it joins, again when it reconnects, and
/// again when the call moves to a new room (someone was removed). Every token admits one
/// connection, so this is also how many connections a device can open at the media server.
const SFU_TOKEN_RULE: Rule = Rule::new(60, Duration::from_secs(3600));
/// The same for all the devices of an account together.
const SFU_ACCOUNT_RULE: Rule = Rule::new(120, Duration::from_secs(3600));

/// POST /v1/calls/sfu {"room": "<32 hex>", "tag": "<participant tag>"} -> {"url", "token", "expires_at"}
///
/// The room is an opaque id the participants of a call derive from a secret of the call that
/// only travels in their end-to-end encrypted signaling, the tag the random name the device
/// uses in that call: the server learns neither the group nor who else is in the call from
/// them (it sees which devices ask for the same room, as it sees which devices ask for TURN
/// credentials). Nothing is stored. Any logged-in device may ask: the media itself is
/// end-to-end encrypted with keys only the participants have. The token admits once, to that
/// room, under that tag.
pub async fn sfu_token(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    // No media server, or large calls turned off by the admin (settings.rs): the same answer.
    if !st.settings.get().large_calls(&st.cfg) {
        return Err(crate::error::not_found("no media server on this server"));
    }
    st.rate_limit(&format!("sfu:{}:{}", p.account, p.device), SFU_TOKEN_RULE)?;
    st.rate_limit(&format!("sfu:{}", p.account), SFU_ACCOUNT_RULE)?;
    let req: SfuTokenRequest = parse_json(body, 256).await?;
    let mut id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut id);
    let (token, expiry) = sfu_token_for(&st.cfg, &p.account, p.device, &req, crate::now_millis() / 1000, id).map_err(bad_request)?;
    Ok(reply(
        StatusCode::OK,
        json!({ "url": st.cfg.sfu_url, "token": token, "expires_at": expiry }),
    ))
}

#[derive(Deserialize)]
struct Feedback {
    stars: u8,
    #[serde(default)]
    video: bool,
    #[serde(default)]
    issues: Vec<String>,
    #[serde(default)]
    version: Option<String>,
    /// Only when the person ticked "Include technical call statistics".
    #[serde(default)]
    stats: Option<CallStats>,
}

/// Technical statistics of the rated call, measured by the app (getStats): no identifier, no
/// address, nothing about who was in the call. Every field is optional and checked; only
/// ranges of them are counted (metrics::call_stats). The values of one call are kept only
/// with a rating of 3 stars or less, as a report that names no account (`store_report`).
#[derive(Deserialize, Serialize, Default, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct CallStats {
    /// Version of this layout (1, 2 with the fields of the connection below, or 3 with the
    /// steps of the setup and what the picture was made with).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    /// Connected time, seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_s: Option<f64>,
    /// Round trip, median and 90th percentile (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p90: Option<f64>,
    /// Jitter of the received audio, median and 90th percentile (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_p90: Option<f64>,
    /// Received audio packets lost (percent), median and 90th percentile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_p90: Option<f64>,
    /// Video freezes seen, and their total length (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freezes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_s: Option<f64>,
    /// The connection went through a TURN relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    /// Times the video sent was stepped down (resolution / frame rate) because of the
    /// connection, the lowest step reached (0..3) and the time spent reduced (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_down: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_step_max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_reduced_s: Option<f64>,
    /// How it ended: local, remote, dropped, failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    /// Readings taken (one every 2 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<f64>,
    // --- v 2: how the connection was made ---
    /// Which side this device was: caller or callee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// From the start of the call on this side (placed / answer tapped) to media connected,
    /// ms; absent if it never connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_ms: Option<f64>,
    /// Caller only: call placed to the peer's answer, ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_ms: Option<f64>,
    /// Answer to connection established, ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_ms: Option<f64>,
    /// Times the connection was lost and came back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnects: Option<f64>,
    /// direct or relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// How the relay was reached (udp, tcp, tls); only with path relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_proto: Option<String>,
    /// Kind of the local and remote candidates of the pair in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cand: Option<String>,
    /// Network type of this device: wifi, cellular, ethernet, other, none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<String>,
    /// The network changed during the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_changed: Option<bool>,
    /// Device model ("Pixel 8") and system ("Android 14"), see `valid_label`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    // --- v 3: the steps of the setup, and what limited the picture and the sound ---
    /// How long the call waited for the list of STUN / TURN servers, and for the microphone and
    /// camera, ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_fetch_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_ms: Option<f64>,
    /// From the start of the call on this side, ms: to the first local candidate, to the answer
    /// (received by the caller, sent by the callee), to the network path being up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_cand_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice_up_ms: Option<f64>,
    /// Share of the readings (percent) in which the video sent was held back by the processor,
    /// and by the bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limited_cpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limited_net: Option<f64>,
    /// Names of the video encoder and decoder in use, see `valid_label`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder: Option<String>,
    /// The video sent and received at the end: frames per second, width and height.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_w: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_h: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_w: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_h: Option<f64>,
    /// Received sound that was made up to fill gaps (percent of all of it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concealed: Option<f64>,
    /// Sent audio packets lost (percent), median and 90th percentile, as the other side
    /// reported (`loss_*` are the received ones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_out_p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_out_p90: Option<f64>,
}

/// The newest layout of the statistics this server takes, told to the apps in GET /v1/info
/// (`call_stats_version`): they send the fields of a layout only to a server that knows it.
pub const STATS_VERSION: u8 = 3;

/// Codecs the statistics may name (lower case, without "audio/" or "video/").
pub const STATS_CODECS: [&str; 10] = ["opus", "red", "pcmu", "pcma", "g722", "vp8", "vp9", "h264", "h265", "av1"];
/// How a call can end in the statistics.
pub const STATS_ENDS: [&str; 4] = ["local", "remote", "dropped", "failed"];

/// Roles, paths, relay protocols, candidate kinds and network types of v 2.
pub const STATS_ROLES: [&str; 2] = ["caller", "callee"];
pub const STATS_PATHS: [&str; 2] = ["direct", "relay"];
pub const STATS_RELAY_PROTOS: [&str; 3] = ["udp", "tcp", "tls"];
pub const STATS_CANDIDATES: [&str; 4] = ["host", "srflx", "prflx", "relay"];
pub const STATS_NETS: [&str; 5] = ["wifi", "cellular", "ethernet", "other", "none"];

/// A device model or system name: 1 to `max` characters, only letters, digits, space and
/// `-_.,()/+`, not blank. Anything else (markup, control characters, an address) is refused.
fn valid_label(s: &str, max: usize) -> bool {
    let n = s.chars().count();
    (1..=max).contains(&n)
        && !s.trim().is_empty()
        && s.chars().all(|c| c.is_alphanumeric() || c == ' ' || "-_.,()/+".contains(c))
}

/// The audio codec, the video codec and the end of checked statistics.
pub type StatsNames = (Option<&'static str>, Option<&'static str>, Option<&'static str>);

impl CallStats {
    /// Checks every field (a value outside its range refuses the rating) and returns the
    /// codecs and the end as their static names.
    pub fn check(&self) -> Result<StatsNames, &'static str> {
        let range = |v: Option<f64>, max: f64| v.is_none_or(|x| x.is_finite() && (0.0..=max).contains(&x));
        if !(self.v.is_none_or(|v| (1..=STATS_VERSION).contains(&v))
            && range(self.duration_s, 2.0 * 86_400.0)
            && range(self.rtt_p50, 60_000.0)
            && range(self.rtt_p90, 60_000.0)
            && range(self.jitter_p50, 10_000.0)
            && range(self.jitter_p90, 10_000.0)
            && range(self.loss_p50, 100.0)
            && range(self.loss_p90, 100.0)
            && range(self.freezes, 100_000.0)
            && range(self.freeze_s, 2.0 * 86_400.0)
            && range(self.samples, 100_000.0)
            && range(self.video_down, 100_000.0)
            && range(self.video_step_max, 10.0)
            && range(self.video_reduced_s, 2.0 * 86_400.0))
        {
            return Err("call statistics out of range");
        }
        let codec = |c: &Option<String>| -> Result<Option<&'static str>, &'static str> {
            match c {
                None => Ok(None),
                Some(c) => STATS_CODECS.iter().copied().find(|k| k.eq_ignore_ascii_case(c)).map(Some).ok_or("unknown codec"),
            }
        };
        let end = match &self.end {
            None => None,
            Some(e) => Some(STATS_ENDS.iter().copied().find(|k| k == e).ok_or("unknown end")?),
        };
        self.check_v2()?;
        self.check_v3()?;
        Ok((codec(&self.audio_codec)?, codec(&self.video_codec)?, end))
    }

    /// The fields of layout 2: only from `v` 2 on, each in its range or list.
    fn check_v2(&self) -> Result<(), &'static str> {
        let any = self.role.is_some()
            || self.setup_ms.is_some()
            || self.ring_ms.is_some()
            || self.ice_ms.is_some()
            || self.reconnects.is_some()
            || self.path.is_some()
            || self.relay_proto.is_some()
            || self.local_cand.is_some()
            || self.remote_cand.is_some()
            || self.net.is_some()
            || self.net_changed.is_some()
            || self.device.is_some()
            || self.os.is_some();
        if !any {
            return Ok(());
        }
        if self.v.is_none_or(|v| v < 2) {
            return Err("these call statistics need v 2");
        }
        let range = |v: Option<f64>, max: f64| v.is_none_or(|x| x.is_finite() && (0.0..=max).contains(&x));
        if !(range(self.setup_ms, 600_000.0) && range(self.ring_ms, 600_000.0) && range(self.ice_ms, 600_000.0) && range(self.reconnects, 1000.0)) {
            return Err("call statistics out of range");
        }
        let one_of = |v: &Option<String>, list: &[&str]| v.as_deref().is_none_or(|v| list.contains(&v));
        if !(one_of(&self.role, &STATS_ROLES)
            && one_of(&self.path, &STATS_PATHS)
            && one_of(&self.relay_proto, &STATS_RELAY_PROTOS)
            && one_of(&self.local_cand, &STATS_CANDIDATES)
            && one_of(&self.remote_cand, &STATS_CANDIDATES)
            && one_of(&self.net, &STATS_NETS))
        {
            return Err("unknown value in call statistics");
        }
        if self.relay_proto.is_some() && self.path.as_deref() != Some("relay") {
            return Err("relay_proto needs path relay");
        }
        if self.ring_ms.is_some() && self.role.as_deref() == Some("callee") {
            return Err("ring_ms is for the caller only");
        }
        if !self.device.as_deref().is_none_or(|d| valid_label(d, 64)) || !self.os.as_deref().is_none_or(|o| valid_label(o, 32)) {
            return Err("device and os: letters, digits, space and -_.,()/+ only");
        }
        Ok(())
    }

    /// The fields of layout 3: only with `v` 3, each in its range or a plain name.
    fn check_v3(&self) -> Result<(), &'static str> {
        const MS: f64 = 600_000.0;
        const SIDE: f64 = 16_384.0;
        let numbers = [
            (self.ice_fetch_ms, MS),
            (self.media_ms, MS),
            (self.first_cand_ms, MS),
            (self.answer_ms, MS),
            (self.ice_up_ms, MS),
            (self.limited_cpu, 100.0),
            (self.limited_net, 100.0),
            (self.sent_fps, 1000.0),
            (self.sent_w, SIDE),
            (self.sent_h, SIDE),
            (self.recv_fps, 1000.0),
            (self.recv_w, SIDE),
            (self.recv_h, SIDE),
            (self.concealed, 100.0),
            (self.loss_out_p50, 100.0),
            (self.loss_out_p90, 100.0),
        ];
        let names = [&self.encoder, &self.decoder];
        if self.v != Some(3) && (numbers.iter().any(|(v, _)| v.is_some()) || names.iter().any(|n| n.is_some())) {
            return Err("these call statistics need v 3");
        }
        if !numbers.iter().all(|(v, max)| v.is_none_or(|x| x.is_finite() && (0.0..=*max).contains(&x))) {
            return Err("call statistics out of range");
        }
        if !names.iter().all(|n| n.as_deref().is_none_or(|n| valid_label(n, 64))) {
            return Err("encoder and decoder: letters, digits, space and -_.,()/+ only");
        }
        Ok(())
    }

    /// The statistics as a report keeps them: re-serialized from the checked fields (never
    /// the body as sent), with the codecs and the end under their canonical names.
    pub fn report_json(&self, names: StatsNames) -> String {
        let (audio_codec, video_codec, end) = names;
        let mut st = self.clone();
        st.audio_codec = audio_codec.map(str::to_string);
        st.video_codec = video_codec.map(str::to_string);
        st.end = end.map(str::to_string);
        serde_json::to_string(&st).unwrap_or_else(|_| "{}".into())
    }
}

/// A report is kept for a rating of this many stars or less that came with statistics.
pub const REPORT_MAX_STARS: u8 = 3;
/// How long reports are kept, and how many at most (jobs.rs).
pub const REPORT_KEEP_MS: i64 = 90 * 86_400_000;
pub const REPORT_MAX_ROWS: i64 = 5000;
const HOUR_MS: i64 = 3_600_000;

/// One report of a bad call as it is stored (table call_reports). There is no field for the
/// account, the device, the call, the peer or the address: none of them is ever written.
#[derive(Debug, PartialEq)]
pub struct CallReport {
    /// Random, so that the order of the rows does not tell the order they came in.
    pub id: u64,
    /// The hour (ms, UTC), never finer.
    pub created_at: i64,
    pub system: &'static str,
    pub version: Option<String>,
    pub video: bool,
    pub stars: u8,
    pub issues: String,
    pub stats: String,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub operator: Option<String>,
}

/// The report to keep for a checked rating, or None when none is kept (more than 3 stars, or
/// no statistics). `network` is what the address told (country, operator), looked up and
/// dropped by the caller.
#[allow(clippy::too_many_arguments)]
pub fn report_for(
    stars: u8,
    video: bool,
    system: &'static str,
    version: Option<&str>,
    issues: &[&'static str],
    stats: Option<(&CallStats, StatsNames)>,
    network: (Option<crate::geoip::Country>, Option<crate::geoip::Operator>),
    now_ms: i64,
    id: u64,
) -> Option<CallReport> {
    let (st, names) = stats?;
    if stars > REPORT_MAX_STARS {
        return None;
    }
    let (country, operator) = network;
    Some(CallReport {
        // Ids up to 2^53: exact as numbers in the admin app (JavaScript).
        id: id & ((1 << 53) - 1),
        created_at: now_ms.div_euclid(HOUR_MS) * HOUR_MS,
        system,
        version: version.and_then(crate::metrics::rating_version).map(str::to_string),
        video,
        stars,
        issues: issues.join(","),
        stats: st.report_json(names),
        country: country.map(|c| String::from_utf8_lossy(&c).into_owned()),
        asn: operator.as_ref().map(|o| o.asn),
        operator: operator.map(|o| o.name).filter(|n| !n.is_empty()),
    })
}

async fn store_report(db: &sqlx::MySqlPool, r: &CallReport) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO call_reports (id, created_at, client_system, version, video, stars, issues, stats, country, asn, operator)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(r.id)
    .bind(r.created_at)
    .bind(r.system)
    .bind(&r.version)
    .bind(r.video)
    .bind(r.stars)
    .bind(&r.issues)
    .bind(&r.stats)
    .bind(&r.country)
    .bind(r.asn)
    .bind(&r.operator)
    .execute(db)
    .await?;
    Ok(())
}

/// Ratings per device: an app asks after a call now and then, never this often.
const FEEDBACK_RULE: Rule = Rule::new(12, Duration::from_secs(3600));

/// POST /v1/calls/feedback {"stars": 1..5, "video": bool, "issues": [...], "version": "0.2.18",
/// "stats": {...} (optional, see CallStats)}
///
/// How a call was, as the person answered when the app asked. The day's totals are kept
/// (metrics::call_rating): not the account, not the call, not who was in it. A rating of 3
/// stars or less that came with statistics is also kept as one report (`report_for`), to
/// the hour, with the country and network operator of the address but not the address. The
/// request is authenticated so that neither can be filled from outside, and the system the
/// rating counts under is the one of the device that sent it.
pub async fn feedback(
    State(st): State<AppState>,
    p: Principal,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Body,
) -> ApiResult {
    st.rate_limit(&format!("callfb:{}:{}", p.account, p.device), FEEDBACK_RULE)?;
    let req: Feedback = parse_json(body, 4096).await?;
    if !(1..=5).contains(&req.stars) {
        return Err(bad_request("stars must be 1 to 5"));
    }
    let mut issues: Vec<&'static str> = Vec::new();
    for i in &req.issues {
        match crate::metrics::CALL_ISSUES.iter().find(|k| *k == i) {
            Some(k) if !issues.contains(k) => issues.push(k),
            Some(_) => {}
            None => return Err(bad_request("unknown issue")),
        }
    }
    let stats = match &req.stats {
        Some(st) => Some((st, st.check().map_err(bad_request)?)),
        None => None,
    };
    let device = sqlx::query("SELECT platform, os FROM devices WHERE account_id = ? AND device_id = ?")
        .bind(&p.account)
        .bind(p.device)
        .fetch_optional(&st.db)
        .await?;
    let system = device.map_or("other", |d| crate::metrics::system_of(&d.string("platform"), d.opt_string("os").as_deref()));
    crate::metrics::call_rating(req.video, system, req.version.as_deref(), req.stars, &issues);
    if let Some((cs, (audio_codec, video_codec, end))) = stats {
        crate::metrics::call_stats(req.video, req.stars, cs, audio_codec, video_codec, end);
    }
    if req.stars <= REPORT_MAX_STARS && stats.is_some() {
        // The address is looked up in memory and dropped inside client_network.
        let network = st.client_network(&headers, peer);
        let report = report_for(req.stars, req.video, system, req.version.as_deref(), &issues, stats, network, crate::now_millis(), rand::random());
        if let Some(r) = report {
            if let Err(e) = store_report(&st.db, &r).await {
                tracing::warn!(error = %e, "store call report failed");
            }
        }
    }
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same vector is in server-sfu/src/token.rs: both sides compute the same MAC.
    #[test]
    fn sfu_token_matches_the_media_server() {
        assert_eq!(
            sfu_token_string(
                b"0123456789abcdef0123456789abcdef",
                "00112233445566778899aabbccddeeff",
                "abcd1234efgh5678",
                "ffeeddccbbaa99887766554433221100",
                1_700_000_000,
                "00112233445566778899aabbccddeeff"
            ),
            "v2.00112233445566778899aabbccddeeff.abcd1234efgh5678.ffeeddccbbaa99887766554433221100.1700000000.00112233445566778899aabbccddeeff.324afa0600b69b8f6f996859da0e9b1a"
        );
    }

    fn sfu_cfg() -> crate::config::Config {
        crate::config::Config {
            server_secret: "s".repeat(32),
            sfu_url: "https://sfu.example.com".into(),
            sfu_secret: "0123456789abcdef0123456789abcdef".into(),
            ..Default::default()
        }
    }

    fn sfu_req(room: &str, tag: &str) -> SfuTokenRequest {
        SfuTokenRequest { room: room.into(), tag: tag.into() }
    }

    const SFU_ROOM: &str = "00112233445566778899aabbccddeeff";

    /// The token names the room and the tag that were asked for, a fresh id, and an expiry
    /// ten minutes ahead, all under the MAC.
    #[test]
    fn sfu_token_binds_room_tag_id_and_expiry() {
        let cfg = sfu_cfg();
        let (token, expiry) = sfu_token_for(&cfg, "acc-1", 2, &sfu_req(SFU_ROOM, "tag00001"), 1_000_000, [7; 16]).unwrap();
        assert_eq!(expiry, 1_000_000 + SFU_TOKEN_SECS);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 7);
        assert_eq!((parts[0], parts[1], parts[2], parts[4], parts[5]), ("v2", SFU_ROOM, "tag00001", "1000600", "07".repeat(16).as_str()));
        // The MAC is the one the media server computes over exactly these fields.
        assert_eq!(token, sfu_token_string(cfg.sfu_secret.as_bytes(), SFU_ROOM, "tag00001", parts[3], expiry, parts[5]));
        let mac = |t: &str| t.rsplit('.').next().unwrap().to_string();
        let other = |room: &str, tag: &str, id: u8, now: i64| mac(&sfu_token_for(&cfg, "acc-1", 2, &sfu_req(room, tag), now, [id; 16]).unwrap().0);
        let base = mac(&token);
        assert_ne!(other("ffffffffffffffffffffffffffffffff", "tag00001", 7, 1_000_000), base, "another room");
        assert_ne!(other(SFU_ROOM, "tag00002", 7, 1_000_000), base, "another tag");
        assert_ne!(other(SFU_ROOM, "tag00001", 8, 1_000_000), base, "another id");
        assert_ne!(other(SFU_ROOM, "tag00001", 7, 1_000_001), base, "another expiry");
        assert_eq!(other(SFU_ROOM, "tag00001", 7, 1_000_000), base);
    }

    /// The owner tells the media server which tokens went to the same device for the same
    /// room, and which to the same account today, and nothing else: no account or device in it.
    #[test]
    fn sfu_owner_is_per_device_and_room_and_opaque() {
        let cfg = sfu_cfg();
        let owner = |account: &str, device: i64, room: &str, tag: &str, id: u8| {
            let t = sfu_token_for(&cfg, account, device, &sfu_req(room, tag), 1_000_000, [id; 16]).unwrap().0;
            t.split('.').nth(3).unwrap().to_string()
        };
        let mine = owner("acc-123456", 2, SFU_ROOM, "tag00001", 1);
        assert_eq!(mine.len(), 32);
        assert!(mine.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert!(!mine.contains("123456"));
        // The same for a later token of the same device, whatever tag it asks for.
        assert_eq!(owner("acc-123456", 2, SFU_ROOM, "tag00002", 9), mine);
        assert_ne!(owner("acc-123456", 3, SFU_ROOM, "tag00001", 1)[16..], mine[16..], "another device of the account");
        assert_ne!(owner("acc-654321", 2, SFU_ROOM, "tag00001", 1), mine, "another account");
        let elsewhere = owner("acc-123456", 2, "ffffffffffffffffffffffffffffffff", "tag00001", 1);
        assert_ne!(elsewhere[16..], mine[16..], "the device is not linkable across rooms");
        // The first half is the account's, for the day.
        assert_eq!(elsewhere[..16], mine[..16]);
        assert_eq!(owner("acc-123456", 3, SFU_ROOM, "tag00001", 1)[..16], mine[..16]);
        assert_ne!(owner("acc-654321", 2, SFU_ROOM, "tag00001", 1)[..16], mine[..16]);
        let secret = cfg.server_secret.as_bytes();
        let tomorrow = sfu_owner(secret, "acc-123456", 2, SFU_ROOM, 1_000_000 + 86_400);
        assert_ne!(tomorrow[..16], mine[..16], "not linkable from day to day");
        assert_eq!(tomorrow[16..], mine[16..], "a device reconnects across midnight");
        // ("acc-1", 23) and ("acc-12", 3) are different devices.
        assert_ne!(owner("acc-1", 23, SFU_ROOM, "tag00001", 1), owner("acc-12", 3, SFU_ROOM, "tag00001", 1));
        // It depends on the server's own secret, not on the one shared with the media server.
        let mut other = sfu_cfg();
        other.server_secret = "t".repeat(32);
        let theirs = sfu_token_for(&other, "acc-123456", 2, &sfu_req(SFU_ROOM, "tag00001"), 1_000_000, [1; 16]).unwrap().0;
        assert_ne!(theirs.split('.').nth(3).unwrap(), mine);
    }

    #[test]
    fn sfu_token_request_is_validated() {
        let cfg = sfu_cfg();
        let ask = |room: &str, tag: &str| sfu_token_for(&cfg, "acc-1", 2, &sfu_req(room, tag), 1_000_000, [0; 16]).map(|_| ());
        assert!(ask(SFU_ROOM, "tag00001").is_ok());
        assert!(ask(SFU_ROOM, &"a".repeat(32)).is_ok());
        for room in ["", "0011", &SFU_ROOM.to_uppercase(), &format!("{SFU_ROOM}0"), "0011223344556677.899aabbccddeeff", "g0112233445566778899aabbccddeeff"] {
            assert!(ask(room, "tag00001").is_err(), "room {room:?}");
        }
        for tag in ["", "short", "TAG00001", "tag.0001", "tag 0001", "tag\u{0}0001", &"a".repeat(33)] {
            assert!(ask(SFU_ROOM, tag).is_err(), "tag {tag:?}");
        }
        // The request must name both.
        assert!(serde_json::from_str::<SfuTokenRequest>(r#"{"room":"00112233445566778899aabbccddeeff"}"#).is_err());
        assert!(serde_json::from_str::<SfuTokenRequest>(r#"{"room":"00112233445566778899aabbccddeeff","tag":"tag00001"}"#).is_ok());
    }

    #[test]
    fn turn_username_is_opaque_and_coturn_compatible() {
        let secret = "0123456789abcdef0123";
        let (user, pass) = turn_credentials(secret, "acc-123456", 1_000_000, 3600);
        let (expiry, tag) = user.split_once(':').unwrap();
        let expiry: i64 = expiry.parse().unwrap();
        assert!(expiry >= 1_000_000 + 3600 && expiry <= 1_000_000 + 3600 + EXPIRY_STEP_SECS);
        assert_eq!(expiry % EXPIRY_STEP_SECS, 0);
        assert!(!user.contains("acc-123456"));
        assert_eq!(tag.len(), 24);
        // coturn: password = base64(HMAC-SHA1(secret, username)).
        let mut mac = Hmac::<Sha1>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(user.as_bytes());
        assert_eq!(pass, base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()));
        // Same account in the same window: same username (per-user quotas apply).
        assert_eq!(turn_credentials(secret, "acc-123456", 1_000_001, 3600).0, user);
        // Other account or other window: unrelated tag.
        let other = turn_credentials(secret, "acc-654321", 1_000_000, 3600).0;
        assert_ne!(other, user);
        let later = turn_credentials(secret, "acc-123456", 1_000_000 + 2 * EXPIRY_STEP_SECS, 3600).0;
        assert_ne!(later.split_once(':').unwrap().1, tag);
    }

    #[test]
    fn turn_urls_get_tcp_and_tls() {
        let urls = vec!["turn:turn.example.com:3478".to_string()];
        assert_eq!(
            turn_url_variants(&urls, 443),
            vec![
                "turn:turn.example.com:3478?transport=udp",
                "turn:turn.example.com:3478?transport=tcp",
                "turns:turn.example.com:443?transport=tcp",
            ]
        );
        // Without a TLS port: UDP and TCP only.
        assert_eq!(turn_url_variants(&urls, 0).len(), 2);
        // Given transports and turns: URLs stay; UDP first; one TLS URL per host.
        let urls: Vec<String> = [
            "turn:a.example:3478?transport=tcp",
            "turn:a.example:3478?transport=udp",
            "turns:a.example:443?transport=tcp",
            "turn:[2001:db8::1]:3478",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            turn_url_variants(&urls, 443),
            vec![
                "turn:a.example:3478?transport=udp",
                "turn:[2001:db8::1]:3478?transport=udp",
                "turn:a.example:3478?transport=tcp",
                "turn:[2001:db8::1]:3478?transport=tcp",
                "turns:a.example:443?transport=tcp",
                "turns:[2001:db8::1]:443?transport=tcp",
            ]
        );
    }

    #[test]
    fn call_stats_are_checked() {
        let ok: CallStats = serde_json::from_str(
            r#"{"v":1,"duration_s":95,"rtt_p50":80,"rtt_p90":140,"jitter_p50":12,"jitter_p90":30,"loss_p50":0.2,"loss_p90":3.5,
                "freezes":2,"freeze_s":1.4,"relayed":true,"audio_codec":"opus","video_codec":"VP9","video_down":3,"video_step_max":2,"video_reduced_s":41,"end":"dropped","samples":47}"#,
        )
        .unwrap();
        assert_eq!(ok.check(), Ok((Some("opus"), Some("vp9"), Some("dropped"))));
        assert!(CallStats::default().check().is_ok());
        // Out of range, unknown names and unknown fields are refused.
        assert!(CallStats { loss_p90: Some(101.0), ..Default::default() }.check().is_err());
        assert!(CallStats { rtt_p50: Some(-1.0), ..Default::default() }.check().is_err());
        assert!(CallStats { audio_codec: Some("speex".into()), ..Default::default() }.check().is_err());
        assert!(CallStats { end: Some("crash".into()), ..Default::default() }.check().is_err());
        assert!(CallStats { video_step_max: Some(11.0), ..Default::default() }.check().is_err());
        assert!(serde_json::from_str::<CallStats>(r#"{"ip":"192.0.2.1"}"#).is_err());
    }

    const V2: &str = r#"{"v":2,"duration_s":40,"rtt_p50":120,"relayed":true,"audio_codec":"OPUS","end":"failed",
        "role":"caller","setup_ms":8400,"ring_ms":5100,"ice_ms":3300,"reconnects":2,"path":"relay","relay_proto":"tls",
        "local_cand":"relay","remote_cand":"srflx","net":"cellular","net_changed":true,"device":"Pixel 8 Pro (GC3VE)","os":"Android 14"}"#;

    #[test]
    fn call_stats_v2_are_checked() {
        let ok: CallStats = serde_json::from_str(V2).unwrap();
        assert_eq!(ok.check(), Ok((Some("opus"), None, Some("failed"))));
        let v2 = |f: fn(&mut CallStats)| {
            let mut s: CallStats = serde_json::from_str(V2).unwrap();
            f(&mut s);
            s.check()
        };
        // Labels with other letters and the allowed signs.
        assert!(v2(|s| s.device = Some("Galaxy S23+ / SM-S916B_DS, v.1".into())).is_ok());
        assert!(v2(|s| s.os = Some("macOS 15.2".into())).is_ok());
        assert!(v2(|s| s.device = Some("Ţară Ünï 中文".into())).is_ok());
        // The fields of layout 2 need v 2.
        assert!(v2(|s| s.v = Some(1)).is_err());
        assert!(v2(|s| s.v = None).is_err());
        assert!(v2(|s| s.v = Some(4)).is_err());
        // Out of range.
        assert!(v2(|s| s.setup_ms = Some(600_001.0)).is_err());
        assert!(v2(|s| s.ice_ms = Some(-1.0)).is_err());
        assert!(v2(|s| s.ring_ms = Some(f64::NAN)).is_err());
        assert!(v2(|s| s.reconnects = Some(1001.0)).is_err());
        // Unknown values.
        assert!(v2(|s| s.role = Some("host".into())).is_err());
        assert!(v2(|s| s.path = Some("RELAY".into())).is_err());
        assert!(v2(|s| s.relay_proto = Some("quic".into())).is_err());
        assert!(v2(|s| s.local_cand = Some("mdns".into())).is_err());
        assert!(v2(|s| s.net = Some("5g".into())).is_err());
        // relay_proto only with path relay; ring_ms only for the caller.
        assert!(v2(|s| s.path = Some("direct".into())).is_err());
        assert!(v2(|s| s.path = None).is_err());
        assert!(v2(|s| {
            s.path = Some("direct".into());
            s.relay_proto = None;
        })
        .is_ok());
        assert!(v2(|s| s.role = Some("callee".into())).is_err());
        assert!(v2(|s| {
            s.role = Some("callee".into());
            s.ring_ms = None;
        })
        .is_ok());
        // Device and system names: the character set and the length.
        for bad in ["", "   ", "<script>", "Pixel\n8", "a;b", "192.0.2.1:443", "x\u{202e}y", "naïve\u{0}", &"a".repeat(65)] {
            let mut st: CallStats = serde_json::from_str(V2).unwrap();
            st.device = Some(bad.to_string());
            assert!(st.check().is_err(), "device {bad:?}");
        }
        assert!(v2(|s| s.device = Some("a".repeat(64))).is_ok());
        assert!(v2(|s| s.os = Some("a".repeat(33))).is_err());
        assert!(v2(|s| s.os = Some("Windows 11 <b>".into())).is_err());
        // Unknown fields are still refused, with v 2 too.
        assert!(serde_json::from_str::<CallStats>(r#"{"v":2,"ip":"192.0.2.1"}"#).is_err());
        assert!(serde_json::from_str::<CallStats>(r#"{"v":2,"peer":"x"}"#).is_err());
    }

    const V3: &str = r#"{"v":3,"duration_s":40,"role":"callee","setup_ms":2400,"device":"SM-A205F","os":"Android 11",
        "ice_fetch_ms":0,"media_ms":420,"first_cand_ms":15,"answer_ms":600,"ice_up_ms":900,"limited_cpu":62.5,"limited_net":0,
        "encoder":"OMX.Exynos.AVC.Encoder","decoder":"libvpx","sent_fps":15,"sent_w":640,"sent_h":360,"recv_fps":24,"recv_w":854,
        "recv_h":480,"concealed":1.4,"loss_out_p50":0,"loss_out_p90":2.5}"#;

    /// What the apps before layout 3 send is taken as before; the new fields need v 3.
    #[test]
    fn call_stats_v3_are_checked() {
        let ok: CallStats = serde_json::from_str(V3).unwrap();
        assert_eq!(ok.check(), Ok((None, None, None)));
        assert!(serde_json::from_str::<CallStats>(V2).unwrap().check().is_ok());
        let v3 = |f: fn(&mut CallStats)| {
            let mut s: CallStats = serde_json::from_str(V3).unwrap();
            f(&mut s);
            s.check()
        };
        for old in [None, Some(1), Some(2)] {
            let mut s: CallStats = serde_json::from_str(V3).unwrap();
            s.v = old;
            assert!(s.check().is_err(), "v {old:?}");
            assert!(CallStats { v: old, encoder: Some("libvpx".into()), ..Default::default() }.check().is_err());
            assert!(CallStats { v: old, media_ms: Some(1.0), ..Default::default() }.check().is_err());
        }
        assert!(CallStats { v: Some(3), ..Default::default() }.check().is_ok(), "every field is optional");
        assert!(v3(|s| s.media_ms = Some(600_001.0)).is_err());
        assert!(v3(|s| s.limited_cpu = Some(100.5)).is_err());
        assert!(v3(|s| s.sent_w = Some(-1.0)).is_err());
        assert!(v3(|s| s.concealed = Some(f64::NAN)).is_err());
        assert!(v3(|s| s.encoder = Some("<b>".into())).is_err());
        assert!(v3(|s| s.decoder = Some("a".repeat(65))).is_err());
        assert!(serde_json::from_str::<CallStats>(r#"{"v":3,"ip":"192.0.2.1"}"#).is_err());
    }

    #[test]
    fn a_report_keeps_the_fields_of_layout_3() {
        let st: CallStats = serde_json::from_str(V3).unwrap();
        let stats: serde_json::Value = serde_json::from_str(&report(1, Some(&st), 1_766_312_345_678).unwrap().stats).unwrap();
        assert_eq!((&stats["v"], &stats["encoder"], &stats["answer_ms"]), (&3.into(), &"OMX.Exynos.AVC.Encoder".into(), &600.0.into()));
    }

    #[test]
    fn a_list_asked_ahead_of_a_call_is_not_a_session() {
        assert!(counts_a_session(None));
        assert!(counts_a_session(Some("")));
        assert!(counts_a_session(Some("count=1")));
        assert!(!counts_a_session(Some("count=0")));
        assert!(!counts_a_session(Some("a=b&count=0")));
    }

    fn report(stars: u8, stats: Option<&CallStats>, now: i64) -> Option<CallReport> {
        let names = stats.map(|s| (s, s.check().unwrap()));
        let network = (Some(*b"RO"), Some(crate::geoip::Operator { asn: 8708, name: "RCS & RDS".into() }));
        report_for(stars, true, "android", Some("1.0.32"), &["slow", "dropped"], names, network, now, u64::MAX)
    }

    #[test]
    fn only_bad_ratings_with_statistics_make_a_report() {
        let st: CallStats = serde_json::from_str(V2).unwrap();
        let now = 1_766_312_345_678; // 2025-12-21 10:19:05.678 UTC
        assert_eq!(report(5, Some(&st), now), None, "five stars: no report");
        assert_eq!(report(4, Some(&st), now), None);
        assert_eq!(report(2, None, now), None, "no statistics: no report");
        for stars in 1..=3 {
            assert!(report(stars, Some(&st), now).is_some(), "{stars} stars");
        }
    }

    #[test]
    fn a_report_keeps_the_hour_and_nothing_about_who() {
        let st: CallStats = serde_json::from_str(V2).unwrap();
        let now = 1_766_312_345_678;
        let r = report(2, Some(&st), now).unwrap();
        // To the hour, never finer: any time within the hour gives the same value.
        assert_eq!(r.created_at, 1_766_311_200_000);
        assert_eq!(r.created_at % 3_600_000, 0);
        assert_eq!(report(2, Some(&st), r.created_at).unwrap().created_at, r.created_at);
        assert_eq!(report(2, Some(&st), r.created_at + 3_599_999).unwrap().created_at, r.created_at);
        assert_eq!(report(2, Some(&st), r.created_at + 3_600_000).unwrap().created_at, r.created_at + 3_600_000);
        assert!(r.id < 1 << 53);
        assert_eq!((r.system, r.version.as_deref(), r.video, r.stars), ("android", Some("1.0.32"), true, 2));
        assert_eq!(r.issues, "slow,dropped");
        assert_eq!((r.country.as_deref(), r.asn, r.operator.as_deref()), (Some("RO"), Some(8708), Some("RCS & RDS")));
        // The statistics as checked, re-serialized: canonical codec names, no other field.
        let stats: serde_json::Value = serde_json::from_str(&r.stats).unwrap();
        assert_eq!(stats["audio_codec"], "opus");
        assert_eq!(stats["device"], "Pixel 8 Pro (GC3VE)");
        assert_eq!(stats["relay_proto"], "tls");
        assert!(stats.get("video_codec").is_none(), "absent fields stay absent");
        let fields: Vec<&str> = stats.as_object().unwrap().keys().map(String::as_str).collect();
        for f in fields.iter().filter(|f| **f != "v") {
            assert!(serde_json::from_str::<CallStats>(&format!(r#"{{"v":2,"{f}":null}}"#)).is_ok(), "{f} is a CallStats field");
        }
        // The row has no place for an account, a device, a call or an address.
        let text = format!("{r:?}");
        for word in ["account", "device_id", "call_id", "peer", "ip", "addr"] {
            assert!(!text.contains(&format!("{word}:")), "{word}");
        }
        // A malformed version is not kept; without databases there is no country or operator.
        let names = Some((&st, st.check().unwrap()));
        let r = report_for(1, false, "macos", Some("1.0.32-beta"), &[], names, (None, None), now, 7).unwrap();
        assert_eq!((r.version, r.country, r.asn, r.operator, r.issues.as_str()), (None, None, None, None, ""));
    }
}
