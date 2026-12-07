//! The server's side of the push gateway (docs/PUSH-GATEWAY.md): a server that has no push
//! credentials of its own (they belong to whoever published the apps) asks a gateway to send
//! the wake-up instead. The request carries what a push carries and nothing more: the
//! device's push token, its tag, and "message" or "call" with the call id. No account, no
//! sender, no conversation.
//!
//! ```text
//! POST {gateway}/v1/push
//! Authorization: Bearer <the key the gateway's operator gave this server>
//! {"token": "...", "tag": "...", "type": "message" | "call", "call_id": "..."}
//!
//! 204  sent
//! 400  malformed request          401  unknown key        403  key turned off
//! 410  the token is no longer valid: forget it
//! 429  over the key's quota (not retried)
//! 502  the push provider refused  503  temporary failure (retried)
//! ```

use std::time::Duration;

use serde_json::json;

use super::{read_body, retry_after, with_retries, AttemptError, Notifier, PushError, Wake};
use crate::storage::async_trait_shim::BoxFuture;

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(25);
/// Maximum accepted length of a gateway key.
pub const MAX_KEY_LEN: usize = 200;

pub struct GatewayClient {
    url: String,
    key: String,
    client: reqwest::Client,
}

/// The gateway's base URL, checked: https, or http for a loopback address (tests, a gateway on
/// the same machine). The key travels in every request, so it never goes out in clear text.
pub fn check_url(base: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(base.trim()).map_err(|e| format!("not a URL: {e}"))?;
    let host = url.host_str().unwrap_or("");
    let loopback = host == "localhost"
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err("must be an https:// URL".into()),
    }
    if host.is_empty() || !url.username().is_empty() || url.password().is_some() {
        return Err("must be an https:// URL without credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must not have a query or a fragment".into());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// A gateway key as the gateway issues it: printable ASCII without spaces.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN && key.bytes().all(|c| c.is_ascii_graphic())
}

impl GatewayClient {
    /// No network request until the first push.
    pub fn new(base: &str, key: &str) -> Result<GatewayClient, String> {
        let base = check_url(base)?;
        if !valid_key(key) {
            return Err("the gateway key is empty or malformed".into());
        }
        let client = reqwest::Client::builder()
            .timeout(ATTEMPT_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(GatewayClient { url: format!("{base}/v1/push"), key: key.to_string(), client })
    }

    /// The gateway's host, for the log.
    pub fn host(&self) -> String {
        reqwest::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// One attempt: Ok, or (temporary?, retry_after, error).
    async fn send_once(&self, body: &serde_json::Value) -> Result<(), AttemptError> {
        let resp = self
            .client
            .post(&self.url)
            .bearer_auth(&self.key)
            .json(body)
            .send()
            .await
            .map_err(|e| {
                (
                    true,
                    Duration::ZERO,
                    PushError::Other(format!("push gateway: request failed: {}", e.without_url())),
                )
            })?;
        let status = resp.status().as_u16();
        let retry_after = retry_after(resp.headers());
        if (200..300).contains(&status) {
            return Ok(());
        }
        // The gateway's own short reason ({"error": "..."}); it never quotes the token.
        let text = read_body(resp).await;
        let reason: String = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let mut msg = format!("push gateway: HTTP {status}");
        if !reason.is_empty() {
            msg += &format!(" ({reason})");
        }
        if status == 410 {
            return Err((false, Duration::ZERO, PushError::InvalidToken(msg)));
        }
        // Over the quota (429) is not retried: a later push tries again by itself.
        Err((status >= 500 && status != 502, retry_after, PushError::Other(msg)))
    }
}

/// The request for `wake`.
pub(crate) fn request_body(token: &str, tag: &str, wake: &Wake) -> serde_json::Value {
    let mut body = json!({"token": token});
    if !tag.is_empty() {
        body["tag"] = json!(tag);
    }
    match wake {
        Wake::Message => body["type"] = json!("message"),
        Wake::Call { call_id } => {
            body["type"] = json!("call");
            body["call_id"] = json!(call_id);
        }
    }
    body
}

impl Notifier for GatewayClient {
    fn send<'a>(&'a self, token: &'a str, tag: &'a str, wake: &'a Wake) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(async move {
            let body = request_body(token, tag, wake);
            with_retries(|| Box::pin(self.send_once(&body))).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::testutil::serve;

    #[test]
    fn url_and_key_checks() {
        assert_eq!(check_url("https://push.example.org/").unwrap(), "https://push.example.org");
        assert_eq!(check_url("https://example.org/gw").unwrap(), "https://example.org/gw");
        assert!(check_url("http://127.0.0.1:8090").is_ok());
        assert!(check_url("http://[::1]:8090").is_ok());
        assert!(check_url("http://localhost:8090").is_ok());
        assert!(check_url("http://push.example.org").is_err(), "the key would travel in clear text");
        assert!(check_url("https://user:pw@push.example.org").is_err());
        assert!(check_url("https://push.example.org/?a=1").is_err());
        assert!(check_url("push.example.org").is_err());
        assert!(valid_key("dpg_abc-DEF_123"));
        assert!(!valid_key(""));
        assert!(!valid_key("a b"));
        assert!(!valid_key("a\nb"));
        assert!(!valid_key(&"a".repeat(MAX_KEY_LEN + 1)));
    }

    #[test]
    fn request_carries_only_the_wake() {
        assert_eq!(request_body("tok", "", &Wake::Message), json!({"token": "tok", "type": "message"}));
        assert_eq!(
            request_body("tok", "t1", &Wake::Call { call_id: "c-1".into() }),
            json!({"token": "tok", "tag": "t1", "type": "call", "call_id": "c-1"})
        );
    }

    #[tokio::test]
    async fn sends_with_the_key() {
        let (base, seen) = serve(vec![(204, "")]).await;
        let gw = GatewayClient::new(&base, "dpg_key").unwrap();
        gw.send("device-token", "t", &Wake::Message).await.unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/v1/push");
        assert_eq!(seen[0].headers["authorization"], "Bearer dpg_key");
        let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
        assert_eq!(body, json!({"token": "device-token", "tag": "t", "type": "message"}));
    }

    #[tokio::test]
    async fn maps_the_answers() {
        // Gone: the token is forgotten, and not retried.
        let (base, seen) = serve(vec![(410, r#"{"error":"token no longer valid"}"#)]).await;
        let gw = GatewayClient::new(&base, "k").unwrap();
        match gw.send("secret-device-token", "", &Wake::Message).await {
            Err(PushError::InvalidToken(m)) => assert!(!m.contains("secret-device-token")),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(seen.lock().unwrap().len(), 1);
        // A wrong key, a quota and a provider refusal are not retried either.
        for code in [401u16, 403, 429, 502] {
            let (base, seen) = serve(vec![(code, r#"{"error":"no"}"#)]).await;
            let gw = GatewayClient::new(&base, "k").unwrap();
            match gw.send("tok", "", &Wake::Message).await {
                Err(PushError::Other(m)) => assert!(m.contains(&code.to_string()) && m.contains("(no)"), "{m}"),
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(seen.lock().unwrap().len(), 1, "HTTP {code} must not be retried");
        }
        // A temporary failure is.
        let (base, seen) = serve(vec![(503, "{}"), (204, "")]).await;
        let gw = GatewayClient::new(&base, "k").unwrap();
        gw.send("tok", "", &Wake::Message).await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }
}
