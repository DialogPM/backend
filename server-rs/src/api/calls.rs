//! Voice calls: ICE servers with short-lived TURN credentials, and the ratings of calls.

use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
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

/// GET /v1/calls/ice
pub async fn ice_servers(State(st): State<AppState>, p: Principal) -> ApiResult {
    // An app asks when it starts or accepts a call: the daily totals of call sessions and of
    // distinct accounts in calls (admin statistics). Which account is not kept.
    crate::metrics::call_session(&p.account);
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
            urls: st.cfg.turn_urls.clone(),
            username,
            credential,
        });
    }
    Ok(reply(
        StatusCode::OK,
        json!({"ice_servers": servers, "ttl": ttl}),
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
}

/// Ratings per device: an app asks after a call now and then, never this often.
const FEEDBACK_RULE: Rule = Rule::new(12, Duration::from_secs(3600));

/// POST /v1/calls/feedback {"stars": 1..5, "video": bool, "issues": [...], "version": "0.2.18"}
///
/// How a call was, as the person answered when the app asked. Only the day's totals are kept
/// (metrics::call_rating): not the account, not the call, not who was in it. The request is
/// authenticated so that the totals cannot be filled from outside, and the system the rating
/// counts under is the one of the device that sent it.
pub async fn feedback(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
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
    let device = sqlx::query("SELECT platform, os FROM devices WHERE account_id = ? AND device_id = ?")
        .bind(&p.account)
        .bind(p.device)
        .fetch_optional(&st.db)
        .await?;
    let system = device.map_or("other", |d| crate::metrics::system_of(&d.string("platform"), d.opt_string("os").as_deref()));
    crate::metrics::call_rating(req.video, system, req.version.as_deref(), req.stars, &issues);
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
