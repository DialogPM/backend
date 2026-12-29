//! The messages other people send to the operator's number in another messenger, as its business
//! API reports them: a webhook the provider calls. Used to confirm phone numbers
//! (api/phone_confirm.rs), which knows nothing of the provider beyond [`InboundChannel`].

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::validate::valid_phone;

/// A text message somebody sent to the operator's number.
#[derive(Debug, PartialEq, Eq)]
pub struct Inbound {
    /// The number it was sent from (E.164), as the provider vouches for it. None when the
    /// provider does not say it: such a message confirms nothing.
    pub sender: Option<String>,
    pub text: String,
}

/// A provider's webhook.
pub trait InboundChannel {
    /// The provider's check of the address: what to answer to a GET with this query, None to
    /// refuse it.
    fn handshake(&self, query: &str) -> Option<String>;
    /// Whether a call carries a signature at all, before its body is read.
    fn has_signature(&self, headers: &HeaderMap) -> bool;
    /// Whether the provider signed this body.
    fn verify(&self, headers: &HeaderMap, body: &[u8]) -> bool;
    /// The text messages in a verified body that were sent to our number. What it does not
    /// understand is left out.
    fn messages(&self, body: &[u8]) -> Vec<Inbound>;
}

/// The channel of this server's configuration; `our_number`: the one the apps show, in digits.
pub fn channel(cfg: &Config, our_number: i64) -> impl InboundChannel + '_ {
    CloudWebhook { verify_token: &cfg.phone_confirm_verify_token, app_secret: &cfg.phone_confirm_app_secret, our_number }
}

const SIGNATURE_HEADER: &str = "x-hub-signature-256";
/// Messages taken from one call at most, and characters of each.
const MAX_MESSAGES: usize = 100;
const MAX_TEXT: usize = 4096;

/// A webhook in the "Cloud API" format: `entry[].changes[].value.messages[]`, signed with the
/// app secret.
struct CloudWebhook<'a> {
    verify_token: &'a str,
    app_secret: &'a str,
    our_number: i64,
}

impl CloudWebhook<'_> {
    /// Whether a change is about our number. One provider account, with one secret, may have
    /// several, and people reach the others for other reasons. The provider always names the
    /// number, so a change that does not is not taken.
    fn is_ours(&self, value: &Value) -> bool {
        let shown = value["metadata"]["display_phone_number"].as_str().unwrap_or("");
        let digits: String = shown.chars().filter(char::is_ascii_digit).collect();
        self.our_number > 0 && digits.parse() == Ok(self.our_number)
    }

    fn signature(headers: &HeaderMap) -> Option<Vec<u8>> {
        let hex = headers.get(SIGNATURE_HEADER)?.to_str().ok()?.strip_prefix("sha256=")?;
        hex::decode(hex).ok().filter(|s| s.len() == 32)
    }
}

impl InboundChannel for CloudWebhook<'_> {
    fn handshake(&self, query: &str) -> Option<String> {
        let get = |name: &str| url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        let token = get("hub.verify_token")?;
        let right = !self.verify_token.is_empty() && bool::from(token.as_bytes().ct_eq(self.verify_token.as_bytes()));
        if get("hub.mode").as_deref() != Some("subscribe") || !right {
            return None;
        }
        get("hub.challenge").filter(|c| c.len() <= 256 && c.bytes().all(|b| b.is_ascii_graphic()))
    }

    fn has_signature(&self, headers: &HeaderMap) -> bool {
        Self::signature(headers).is_some()
    }

    fn verify(&self, headers: &HeaderMap, body: &[u8]) -> bool {
        let Some(given) = Self::signature(headers) else { return false };
        if self.app_secret.is_empty() {
            return false;
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(self.app_secret.as_bytes()).expect("hmac key");
        mac.update(body);
        // Compared in constant time.
        mac.verify_slice(&given).is_ok()
    }

    fn messages(&self, body: &[u8]) -> Vec<Inbound> {
        let list = |v: &Value, key: &str| v[key].as_array().cloned().unwrap_or_default();
        let root: Value = serde_json::from_slice(body).unwrap_or_default();
        let mut out = Vec::new();
        for change in list(&root, "entry").iter().flat_map(|e| list(e, "changes")) {
            // Other fields carry, among others, copies of what the operator sent.
            if change["field"].as_str() != Some("messages") || !self.is_ours(&change["value"]) {
                continue;
            }
            for m in list(&change["value"], "messages") {
                let Some(text) = m["text"]["body"].as_str() else { continue };
                if out.len() == MAX_MESSAGES {
                    return out;
                }
                // The number, without "+". It is left out for people who hide it behind a
                // username; the ids sent in its place are not numbers.
                let sender = m["from"].as_str().map(|f| format!("+{}", f.trim_start_matches('+'))).filter(|f| valid_phone(f));
                out.push(Inbound { sender, text: text.chars().take(MAX_TEXT).collect() });
            }
        }
        out
    }
}

/// The signature header of `body`, as the provider makes it.
#[cfg(test)]
pub fn sign(app_secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(app_secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HOOK: CloudWebhook = CloudWebhook { verify_token: "our-word", app_secret: "app-secret", our_number: 15550000000 };

    fn signed(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(SIGNATURE_HEADER, value.parse().unwrap());
        h
    }

    #[test]
    fn handshake_needs_the_word() {
        let q = |token: &str| format!("hub.mode=subscribe&hub.verify_token={token}&hub.challenge=1158201444");
        assert_eq!(HOOK.handshake(&q("our-word")).as_deref(), Some("1158201444"));
        assert_eq!(HOOK.handshake(&q("other")), None);
        assert_eq!(HOOK.handshake("hub.mode=subscribe&hub.challenge=1"), None);
        assert_eq!(HOOK.handshake("hub.mode=x&hub.verify_token=our-word&hub.challenge=1"), None);
        assert_eq!(HOOK.handshake("hub.mode=subscribe&hub.verify_token=our-word&hub.challenge=%3Cb%3E%0A"), None);
        let unset = CloudWebhook { verify_token: "", app_secret: "", our_number: 0 };
        assert_eq!(unset.handshake(&q("")), None);
    }

    #[test]
    fn only_the_providers_signature_passes() {
        let body = br#"{"entry":[]}"#;
        let good = sign("app-secret", body);
        assert!(HOOK.verify(&signed(&good), body));
        assert!(!HOOK.verify(&signed(&good), br#"{"entry":[ ]}"#), "another body");
        assert!(!HOOK.verify(&signed(&sign("other-secret", body)), body));
        for bad in ["", "sha256=", "sha256=00", good.trim_start_matches("sha256="), &good.replace("sha256", "sha1")] {
            assert!(!HOOK.has_signature(&signed(bad)), "{bad}");
            assert!(!HOOK.verify(&signed(bad), body), "{bad}");
        }
        assert!(!HOOK.verify(&HeaderMap::new(), body));
        let unset = CloudWebhook { verify_token: "", app_secret: "", our_number: 0 };
        assert!(!unset.verify(&signed(&sign("", body)), body), "no secret, no signature");
    }

    #[test]
    fn messages_of_a_call() {
        let call = |field: &str, messages: Value| {
            json!({"object": "business_account", "entry": [{"id": "1", "changes": [{"field": field, "value": {
                "metadata": {"display_phone_number": "15550000000"}, "messages": messages
            }}]}]})
            .to_string()
        };
        let text = |from: Value| json!([{"from": from, "from_user_id": "RO.123", "id": "m", "type": "text", "text": {"body": "code ABCD2345"}}]);
        let got = |v: String| HOOK.messages(v.as_bytes());
        let inbound = |sender: Option<&str>| vec![Inbound { sender: sender.map(Into::into), text: "code ABCD2345".into() }];
        assert_eq!(got(call("messages", text(json!("40722123456")))), inbound(Some("+40722123456")));
        // Someone who hides the number: no "from", or something that is not one.
        assert_eq!(got(call("messages", text(Value::Null))), inbound(None));
        assert_eq!(got(call("messages", text(json!("RO.13491208655302741918")))), inbound(None));
        assert_eq!(got(call("messages", text(json!("0722123456")))), inbound(None));
        // To another number of the same provider account, or to one that is not said.
        let to = |metadata: Value| {
            let mut v: Value = serde_json::from_str(&call("messages", text(json!("40722123456")))).unwrap();
            v["entry"][0]["changes"][0]["value"]["metadata"] = metadata;
            got(v.to_string())
        };
        assert_eq!(to(json!({"display_phone_number": "+1 555-000-0000", "phone_number_id": "7"})), inbound(Some("+40722123456")));
        for other in [Value::Null, json!({}), json!({"phone_number_id": "7"}), json!({"display_phone_number": "15550000001"}), json!({"display_phone_number": ""})] {
            assert!(to(other.clone()).is_empty(), "{other}");
        }
        // Copies of our own messages, pictures, delivery reports and garbage are nothing.
        assert!(got(call("message_echoes", text(json!("40722123456")))).is_empty());
        assert!(got(call("messages", json!([{"from": "40722123456", "type": "image", "image": {"caption": "ABCD2345"}}]))).is_empty());
        assert!(got(json!({"entry": [{"changes": [{"field": "messages", "value": {"statuses": []}}]}]}).to_string()).is_empty());
        assert!(got("not json".into()).is_empty() && got("[]".into()).is_empty());
    }
}
