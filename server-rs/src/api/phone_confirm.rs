//! Confirming a phone number by a message the user sends (API section 3, optional): the app
//! shows a one-time code, the user sends it from their own number in another messenger to the
//! operator's number, and the provider of that messenger reports the message with the number it
//! came from (confirm_channel.rs). What it leads to is what a code by SMS leads to
//! (`accounts::set_verified_phone`). The number is then told so in the same chat, if the server has
//! the provider's access token, and told again if it sends a code later.
//!
//! The server keeps a keyed hash of the code only. Neither codes nor phone numbers are logged.

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use super::accounts::{announce_moved, set_verified_phone};
use super::{no_content, reply};
use crate::auth::Principal;
use crate::confirm_channel::{channel, Inbound, InboundChannel, Reply};
use crate::confirm_texts;
use crate::db::RowExt;
use crate::error::{bad_request, forbidden, not_found, ApiError, ApiResult};
use crate::ids;
use crate::ratelimit::Rule;
use crate::settings::format_phone;
use crate::state::AppState;
use crate::validate::{parse_json, read_body, valid_phone, MAX_JSON_BODY};

pub const CODE_LENGTH: usize = 8;
pub const CODE_TTL_MS: i64 = 10 * 60 * 1000;
/// 32 characters, none of which is easily taken for another (no 0/O, 1/I): 40 bits a code.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// The provider's calls carry up to 3 MB.
const MAX_WEBHOOK_BODY: usize = 3 << 20;
/// Words of one message that are looked up as codes at most.
const MAX_CANDIDATES: usize = 8;
/// How often a number is told that it is already confirmed. Not in `ratelimit::Rules`, which can be
/// switched off: this one is about not repeating ourselves.
const ALREADY_CONFIRMED: Rule = Rule::new(1, Duration::from_secs(3600));

fn new_code() -> String {
    // 256 is a multiple of 32: every character is equally likely.
    ids::random_bytes(CODE_LENGTH).iter().map(|b| ALPHABET[(b % 32) as usize] as char).collect()
}

/// The words of a message that could be codes. The app fills in a sentence around the code,
/// which people may also type by hand, in lower case.
fn candidates(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        let word = word.to_ascii_uppercase();
        if word.len() == CODE_LENGTH && word.bytes().all(|b| ALPHABET.contains(&b)) && !out.contains(&word) {
            out.push(word);
            if out.len() == MAX_CANDIDATES {
                break;
            }
        }
    }
    out
}

fn code_hash(st: &AppState, code: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(st.cfg.server_secret.as_bytes()).expect("hmac key");
    mac.update(format!("phone-confirm\x00{code}").as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn enabled(st: &AppState) -> bool {
    st.settings.get().phone_confirm(&st.cfg)
}

#[derive(Deserialize)]
struct StartRequest {
    #[serde(default)]
    phone: String,
    /// The language of the app, for the reply. Older apps do not say it.
    lang: Option<String>,
}

/// Starts a confirmation, in place of the account's previous one.
pub async fn start(
    State(st): State<AppState>,
    p: Principal,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let settings = st.settings.get();
    if !settings.phone_confirm(&st.cfg) {
        return Err(forbidden("confirming a phone number by message is off on this server"));
    }
    let req: StartRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !valid_phone(&req.phone) {
        return Err(bad_request("phone must be in E.164 format"));
    }
    st.rate_limit(&format!("phone-confirm:acct:{}", p.account), st.limits.phone_confirm_account)?;
    st.rate_limit(&format!("phone-confirm:ip:{}", st.client_ip(&headers, peer)), st.limits.phone_confirm_ip)?;
    let code = new_code();
    let now = crate::now_millis();
    let expires_at = now + CODE_TTL_MS;
    let mut tx = st.db.begin().await?;
    // The account row is locked, so that two starts at once do not collide.
    sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE").bind(&p.account).fetch_optional(&mut *tx).await?;
    // Deleted and inserted, never updated on a duplicate key: that could be another account's
    // row, with the same code.
    sqlx::query("DELETE FROM phone_confirmations WHERE account_id = ?").bind(&p.account).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO phone_confirmations (account_id, phone, code_hash, lang, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&p.account)
        .bind(&req.phone)
        .bind(code_hash(&st, &code))
        .bind(req.lang.as_deref().and_then(confirm_texts::known))
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(reply(StatusCode::OK, json!({"code": code, "expires_at": expires_at, "our_number": format_phone(settings.phone_confirm_number)})))
}

/// Where the confirmation stands, for an app that was not connected when it happened.
pub async fn status(State(st): State<AppState>, p: Principal) -> ApiResult {
    let row = sqlx::query("SELECT phone, problem, expires_at FROM phone_confirmations WHERE account_id = ? AND expires_at > ?")
        .bind(&p.account)
        .bind(crate::now_millis())
        .fetch_optional(&st.db)
        .await?;
    let verified = sqlx::query("SELECT phone FROM accounts WHERE id = ?").bind(&p.account).fetch_optional(&st.db).await?.and_then(|r| r.opt_string("phone"));
    Ok(reply(
        StatusCode::OK,
        json!({
            "pending": row.is_some(),
            "phone": row.as_ref().map(|r| r.string("phone")),
            "expires_at": row.as_ref().map(|r| r.i64("expires_at")),
            "problem": row.as_ref().and_then(|r| r.opt_string("problem")),
            "verified_phone": verified,
        }),
    ))
}

pub async fn cancel(State(st): State<AppState>, p: Principal) -> ApiResult {
    forget(&st, &p.account).await?;
    Ok(no_content())
}

/// Ends the account's confirmation in progress, if any.
pub(super) async fn forget(st: &AppState, account: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM phone_confirmations WHERE account_id = ?").bind(account).execute(&st.db).await?;
    Ok(())
}

/// GET: the provider checks that the address is ours.
pub async fn webhook_check(State(st): State<AppState>, RawQuery(query): RawQuery) -> ApiResult {
    if !enabled(&st) {
        return Err(not_found("no such endpoint"));
    }
    match channel(&st.cfg, st.settings.get().phone_confirm_number).handshake(query.as_deref().unwrap_or("")) {
        Some(answer) => Ok(([(header::CONTENT_TYPE, "text/plain")], answer).into_response()),
        None => Err(forbidden("wrong verification token")),
    }
}

/// POST: messages reached the operator's number. Answered with 200 whatever they are, once the
/// signature is right: the provider repeats a call that failed.
pub async fn webhook(State(st): State<AppState>, headers: HeaderMap, body: Body) -> ApiResult {
    if !enabled(&st) {
        return Err(not_found("no such endpoint"));
    }
    let refused = || forbidden("invalid signature");
    let channel = channel(&st.cfg, st.settings.get().phone_confirm_number);
    if !channel.has_signature(&headers) {
        warn!("a confirmation webhook call came without a signature");
        return Err(refused());
    }
    let body = read_body(body, MAX_WEBHOOK_BODY).await?;
    if !channel.verify(&headers, &body) {
        warn!(bytes = body.len(), "a confirmation webhook call has a wrong signature");
        return Err(refused());
    }
    let messages = channel.messages(&body);
    // Neither numbers nor texts are logged: only that a call came and how much of it counted.
    info!(bytes = body.len(), changes = ?channel.changes(&body), messages = messages.len(), "confirmation webhook call");
    for m in messages {
        take(&st, m).await?;
    }
    Ok(StatusCode::OK.into_response())
}

/// Confirms the number a message came from, if the message has the code of a confirmation in
/// progress for that number.
async fn take(st: &AppState, m: Inbound) -> Result<(), ApiError> {
    let codes = candidates(&m.text);
    if codes.is_empty() {
        info!("a confirmation message has no code in it");
        return Ok(());
    }
    // Senders without a number share one budget: their messages confirm nothing anyway.
    let sender = m.sender.as_deref().unwrap_or("none");
    if st.rate_limit(&format!("phone-confirm:sender:{sender}"), st.limits.phone_confirm_sender).is_err() {
        return Ok(());
    }
    let marks = crate::db::placeholders(codes.len());
    let mut tx = st.db.begin().await?;
    // nosemgrep: dialog-sql-built-with-format -- only placeholders are joined in
    let sql = format!("SELECT account_id, phone, lang FROM phone_confirmations WHERE code_hash IN ({marks}) AND expires_at > ? LIMIT 1 FOR UPDATE");
    let mut q = sqlx::query(&sql);
    for c in &codes {
        q = q.bind(code_hash(st, c));
    }
    let Some(row) = q.bind(crate::now_millis()).fetch_optional(&mut *tx).await? else {
        tx.rollback().await?;
        info!("a confirmation message has no code that is waiting");
        return match &m.sender {
            Some(sender) => already_confirmed(st, sender, m.our_id.as_deref()).await,
            None => Ok(()),
        };
    };
    let (account, phone, lang) = (row.string("account_id"), row.string("phone"), row.opt_string("lang"));
    let problem = match m.sender {
        Some(s) if s == phone => None,
        Some(_) => Some("other_number"),
        None => Some("no_number"),
    };
    if let Some(problem) = problem {
        sqlx::query("UPDATE phone_confirmations SET problem = ? WHERE account_id = ?").bind(problem).bind(&account).execute(&mut *tx).await?;
        tx.commit().await?;
        info!(account, problem, "a confirmation message did not confirm the number");
        return Ok(());
    }
    let displaced = set_verified_phone(&mut tx, &account, &phone).await?;
    // The number was given so that friends who have it can find the account: confirming it this
    // way turns that on. The owner turns it off again with PUT /v1/account/discoverable.
    sqlx::query("UPDATE accounts SET discoverable_by_phone = TRUE, phone_lang = ? WHERE id = ?").bind(&lang).bind(&account).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM phone_confirmations WHERE account_id = ?").bind(&account).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM phone_codes WHERE account_id = ?").bind(&account).execute(&mut *tx).await?;
    tx.commit().await?;
    st.hub.send_event(&account, 0, &json!({"kind": "phone_confirmed", "phone": phone}));
    if let Some(displaced) = displaced {
        announce_moved(st, &displaced);
    }
    info!(account, "phone number confirmed by message");
    answer(st, m.our_id.as_deref(), &phone, &confirm_texts::confirmed(lang.as_deref(), &st.cfg.server_name));
    Ok(())
}

/// A code that is not waiting came from `sender`, often one sent a second time: if the number is the
/// verified one of an account, it is told so. Anyone else gets no answer.
async fn already_confirmed(st: &AppState, sender: &str, our_id: Option<&str>) -> Result<(), ApiError> {
    // phone_hash is only set for verified phones.
    let row = sqlx::query("SELECT phone_lang FROM accounts WHERE phone_hash = ?").bind(Sha256::digest(sender.as_bytes()).to_vec()).fetch_optional(&st.db).await?;
    let Some(row) = row else { return Ok(()) };
    info!("a confirmation message came from a number that is already confirmed");
    if st.rate_limit(&format!("phone-confirm:already:{sender}"), ALREADY_CONFIRMED).is_ok() {
        answer(st, our_id, sender, &confirm_texts::already_confirmed(row.opt_string("phone_lang").as_deref(), &st.cfg.server_name));
    }
    Ok(())
}

/// Writes to a confirmed number, and only to one. Apart from the request, which the provider waits
/// for; what becomes of the reply changes nothing.
fn answer(st: &AppState, our_id: Option<&str>, phone: &str, text: &str) {
    if let Some(reply) = Reply::new(&st.cfg, our_id, phone, text) {
        tokio::spawn(async move {
            if let Err(problem) = reply.send().await {
                warn!(problem, "the reply to a confirmed number was not sent");
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::http::Request;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn codes() {
        let all: Vec<String> = (0..500).map(|_| new_code()).collect();
        for c in &all {
            assert_eq!(c.len(), CODE_LENGTH);
            assert!(c.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) && !c.contains(['0', 'O', '1', 'I']), "{c}");
            assert_eq!(candidates(c), [c.as_str()]);
        }
        assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), all.len());
        assert!(ALPHABET.iter().all(|c| all.iter().any(|a| a.as_bytes().contains(c))), "every character is used");
    }

    #[test]
    fn codes_are_found_in_a_message() {
        assert_eq!(candidates("My Dialog code: ABCD2345."), ["ABCD2345"]);
        assert_eq!(candidates("abcd2345"), ["ABCD2345"]);
        assert_eq!(candidates("ABCD2345 abcd2345\nWXYZ6789"), ["ABCD2345", "WXYZ6789"]);
        for none in ["", "ABCD234", "ABCD23456", "ABCD-2345", "ABCD0345", "ABCI2345", "ăbcd2345"] {
            assert!(candidates(none).is_empty(), "{none}");
        }
        let many: Vec<String> = (0..50).map(|_| new_code()).collect();
        assert_eq!(candidates(&many.join(" ")).len(), MAX_CANDIDATES);
    }

    // --- with a database: CHATAPP_TEST_MYSQL=mysql://root@127.0.0.1:3306 cargo test -- --ignored

    const OURS: &str = "+15550000000";
    const SECRET: &str = "app-secret";

    pub(crate) struct Server {
        pub(crate) st: AppState,
        name: String,
    }

    impl Server {
        pub(crate) async fn start(on: bool) -> Server {
            let base = std::env::var("CHATAPP_TEST_MYSQL").expect("CHATAPP_TEST_MYSQL=mysql://user:password@host:port");
            let url = |db: &str| format!("{}/{db}", base.trim_end_matches('/'));
            let name = format!("chatserver_test_{}", ids::new_uuid().replace('-', ""));
            let root = crate::db::open(&url("mysql")).await.unwrap();
            sqlx::query(&format!("CREATE DATABASE {name}")).execute(&root).await.unwrap();
            let db = crate::db::open(&url(&name)).await.unwrap();
            crate::db::migrate(&db).await.unwrap();
            let cfg = crate::config::Config {
                server_secret: "0123456789abcdef0123456789abcdef".into(),
                phone_confirm_enabled: on,
                phone_confirm_number: OURS.into(),
                phone_confirm_verify_token: "our-word".into(),
                phone_confirm_app_secret: SECRET.into(),
                ..Default::default()
            };
            let (push, _) = crate::admin::push::new(db.clone(), None, Vec::new());
            let mut st = crate::state::test_state(cfg, db, push);
            std::sync::Arc::get_mut(&mut st.0).unwrap().limits = crate::ratelimit::Rules::defaults();
            Server { st, name }
        }

        /// An account with one device; its bearer token.
        pub(crate) async fn account(&self) -> (String, String) {
            let (id, (token, hash)) = (ids::new_uuid(), ids::new_token());
            let mut c = self.st.db.acquire().await.unwrap();
            sqlx::raw_sql("SET SESSION sql_mode = '', foreign_key_checks = 0").execute(&mut *c).await.unwrap();
            sqlx::query("INSERT INTO accounts (id, number, created_at) VALUES (?, ?, 1)").bind(&id).bind(ids::new_account_number()).execute(&mut *c).await.unwrap();
            sqlx::query("INSERT INTO devices (account_id, device_id, token_hash, created_at, last_seen_at) VALUES (?, 1, ?, 1, 1)")
                .bind(&id)
                .bind(&hash)
                .execute(&mut *c)
                .await
                .unwrap();
            c.close_on_drop();
            (id, token)
        }

        pub(crate) async fn call(&self, method: &str, path: &str, headers: &[(&str, String)], body: String) -> (u16, String) {
            let mut req = Request::builder().method(method).uri(path);
            for (k, v) in headers {
                req = req.header(*k, v);
            }
            let mut req = req.body(Body::from(body)).unwrap();
            req.extensions_mut().insert(ConnectInfo("127.0.0.1:9".parse::<SocketAddr>().unwrap()));
            let resp = crate::api::router(self.st.clone()).oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            (status, String::from_utf8(bytes.to_vec()).unwrap())
        }

        async fn app(&self, token: &str, method: &str, body: Value) -> (u16, Value) {
            let (s, b) = self.call(method, "/v1/account/phone/confirm", &[("authorization", format!("Bearer {token}"))], body.to_string()).await;
            (s, serde_json::from_str(&b).unwrap_or_default())
        }

        async fn begin(&self, token: &str, phone: &str) -> String {
            self.begin_in(token, phone, Value::Null).await
        }

        async fn begin_in(&self, token: &str, phone: &str, lang: Value) -> String {
            let (status, v) = self.app(token, "POST", json!({"phone": phone, "lang": lang})).await;
            assert_eq!((status, v["our_number"].as_str()), (200, Some(OURS)), "{v}");
            v["code"].as_str().unwrap().to_string()
        }

        /// The provider reports a message; `from` as it writes it.
        async fn message(&self, from: Option<&str>, text: &str) {
            self.message_to("15550000000", from, text).await;
        }

        async fn message_to(&self, to: &str, from: Option<&str>, text: &str) {
            let mut m = json!({"id": "m", "type": "text", "text": {"body": text}});
            if let Some(f) = from {
                m["from"] = f.into();
            }
            let body = json!({"entry": [{"changes": [{"field": "messages", "value": {"metadata": {"display_phone_number": to, "phone_number_id": "7"}, "messages": [m]}}]}]}).to_string();
            let sig = crate::confirm_channel::sign(SECRET, body.as_bytes());
            assert_eq!(self.call("POST", "/v1/phone-confirm/webhook", &[("x-hub-signature-256", sig)], body).await.0, 200);
        }

        pub(crate) async fn end(self) {
            sqlx::query(&format!("DROP DATABASE {}", self.name)).execute(&self.st.db).await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn a_message_from_the_claimed_number_confirms_it() {
        let s = Server::start(true).await;
        let ((ana, ana_token), (_, bob_token)) = (s.account().await, s.account().await);
        let status = |t: String| {
            let s = &s;
            async move { s.app(&t, "GET", Value::Null).await.1 }
        };
        assert_eq!(s.app(&ana_token, "POST", json!({"phone": "0722"})).await.0, 400);
        assert_eq!(status(ana_token.clone()).await, json!({"pending": false, "phone": null, "expires_at": null, "problem": null, "verified_phone": null}));

        let code = s.begin(&ana_token, "+40722123456").await;
        let stored = sqlx::query("SELECT code_hash FROM phone_confirmations WHERE account_id = ?").bind(&ana).fetch_one(&s.st.db).await.unwrap().bytes("code_hash");
        assert_ne!(stored, code.as_bytes());
        // From another number, or from someone whose number the provider does not say.
        s.message(Some("40722999999"), &code).await;
        let v = status(ana_token.clone()).await;
        assert_eq!((&v["pending"], &v["problem"], &v["verified_phone"]), (&json!(true), &json!("other_number"), &Value::Null));
        s.message(None, &code).await;
        assert_eq!(status(ana_token.clone()).await["problem"], "no_number");
        s.message(Some("40722123456"), "AAAABBBB").await;
        assert_eq!(status(ana_token.clone()).await["verified_phone"], Value::Null, "another code");
        s.message_to("15550000009", Some("40722123456"), &code).await;
        assert_eq!(status(ana_token.clone()).await["verified_phone"], Value::Null, "sent to another number");
        // From the right one.
        s.message(Some("40722123456"), &format!("My Dialog code: {}", code.to_lowercase())).await;
        let v = status(ana_token.clone()).await;
        assert_eq!((&v["pending"], &v["verified_phone"]), (&json!(false), &json!("+40722123456")));

        // The same message again does nothing: the number has gone to Bob since.
        let bobs = s.begin(&bob_token, "+40722123456").await;
        s.message(Some("40722123456"), &bobs).await;
        s.message(Some("40722123456"), &code).await;
        assert_eq!(status(ana_token.clone()).await["verified_phone"], Value::Null);
        assert_eq!(status(bob_token.clone()).await["verified_phone"], "+40722123456");
        // Ana is told, until they confirm a number again; Bob has nothing to be told.
        let moved = |t: String| {
            let s = &s;
            async move {
                let (_, b) = s.call("GET", "/v1/devices", &[("authorization", format!("Bearer {t}"))], String::new()).await;
                serde_json::from_str::<Value>(&b).unwrap()["phone_moved_at"].clone()
            }
        };
        assert!(moved(ana_token.clone()).await.as_i64().is_some_and(|t| t > 0 && t <= crate::now_millis()));
        assert_eq!(moved(bob_token.clone()).await, Value::Null);
        let back = s.begin(&ana_token, "+40722123456").await;
        s.message(Some("40722123456"), &back).await;
        assert_eq!(moved(ana_token.clone()).await, Value::Null);
        assert!(moved(bob_token.clone()).await.is_i64());
        sqlx::query("UPDATE accounts SET phone = NULL, phone_hash = NULL").execute(&s.st.db).await.unwrap();

        // Expired, replaced and cancelled codes.
        let phone = "+40733000000";
        let old = s.begin(&ana_token, phone).await;
        sqlx::query("UPDATE phone_confirmations SET expires_at = 1").execute(&s.st.db).await.unwrap();
        s.message(Some("40733000000"), &old).await;
        assert_eq!(status(ana_token.clone()).await["pending"], false);
        let first = s.begin(&ana_token, phone).await;
        let second = s.begin(&ana_token, phone).await;
        s.message(Some("40733000000"), &first).await;
        assert_eq!(status(ana_token.clone()).await["verified_phone"], Value::Null);
        assert_eq!(s.app(&ana_token, "DELETE", Value::Null).await.0, 204);
        s.message(Some("40733000000"), &second).await;
        assert_eq!(status(ana_token.clone()).await["verified_phone"], Value::Null);
        s.end().await;
    }

    /// What reaches the provider: the path, the authorization and the body.
    type Got = tokio::sync::mpsc::UnboundedReceiver<(String, String, Value)>;

    /// A server that sends its replies to a provider of ours, without an access token yet.
    async fn with_provider() -> (Server, Got) {
        let (tx, got) = tokio::sync::mpsc::unbounded_channel();
        let provider = axum::Router::new().fallback(move |uri: axum::http::Uri, headers: HeaderMap, axum::Json(v): axum::Json<Value>| {
            tx.send((uri.path().into(), headers["authorization"].to_str().unwrap().into(), v)).unwrap();
            // What the provider answers does not matter.
            async { StatusCode::INTERNAL_SERVER_ERROR }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, provider).await });

        let mut s = Server::start(true).await;
        std::sync::Arc::get_mut(&mut s.st.0).unwrap().cfg.phone_confirm_api_url = url;
        (s, got)
    }

    /// The next reply, which must be `text` to `phone` (digits).
    async fn told(got: &mut Got, phone: &str, text: &str) {
        let (path, auth, body) = tokio::time::timeout(Duration::from_secs(10), got.recv()).await.unwrap().unwrap();
        assert_eq!((path.as_str(), auth.as_str()), ("/v1/7/messages", "Bearer tok-3f9a"));
        assert_eq!(body, json!({"messaging_product": "whatsapp", "to": phone, "type": "text", "text": {"body": text}}));
    }

    async fn nothing_more(got: &mut Got) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(got.try_recv().is_err());
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn a_confirmed_number_is_told_so_and_nobody_else() {
        let (mut s, mut got) = with_provider().await;
        let (_, token) = s.account().await;
        // No access token: confirmed as before, nothing is sent.
        let code = s.begin_in(&token, "+40722123456", json!("ro")).await;
        s.message(Some("40722123456"), &code).await;
        assert_eq!(s.app(&token, "GET", Value::Null).await.1["verified_phone"], "+40722123456");

        std::sync::Arc::get_mut(&mut s.st.0).unwrap().cfg.phone_confirm_access_token = "tok-3f9a".into();
        // Told once that it is already confirmed; the codes below that are not waiting are in the same hour.
        s.message(Some("40722123456"), &code).await;
        told(&mut got, "40722123456", "Numărul tău de telefon este deja confirmat în Dialog.").await;
        for (lang, text) in [
            (json!("ro"), "Numărul tău de telefon este acum confirmat în Dialog."),
            (json!("Your account is blocked"), "Your phone number is now confirmed in Dialog."),
            (Value::Null, "Your phone number is now confirmed in Dialog."),
        ] {
            let code = s.begin_in(&token, "+40722123456", lang).await;
            // None of these confirms anything.
            s.message(Some("40722123456"), "Hello!").await;
            s.message(Some("40722123456"), &new_code()).await;
            s.message(Some("40722999999"), &code).await;
            s.message(None, &code).await;
            s.message(Some("40722123456"), &code).await;
            // Used up.
            s.message(Some("40722123456"), &code).await;
            told(&mut got, "40722123456", text).await;
        }
        nothing_more(&mut got).await;
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn a_code_sent_again_from_a_confirmed_number_is_answered_once() {
        let (mut s, mut got) = with_provider().await;
        std::sync::Arc::get_mut(&mut s.st.0).unwrap().cfg.phone_confirm_access_token = "tok-3f9a".into();
        let ((ana, ana_token), (_, bob_token)) = (s.account().await, s.account().await);
        // Not a verified phone of anyone, claimed or not; nobody's number at all.
        let old = s.begin(&ana_token, "+40722123456").await;
        let code = s.begin_in(&ana_token, "+40722123456", json!("de")).await;
        s.message(Some("40722123456"), &old).await;
        s.message(Some("40722999999"), &old).await;
        s.message(None, &old).await;
        nothing_more(&mut got).await;

        s.message(Some("40722123456"), &code).await;
        told(&mut got, "40722123456", "Deine Telefonnummer ist jetzt in Dialog bestätigt.").await;
        // No code; a hidden number; another one.
        s.message(Some("40722123456"), "Hello!").await;
        s.message(None, &code).await;
        s.message(Some("40722999999"), &code).await;
        // A live code of another confirmation is a problem of that one.
        let bobs = s.begin(&bob_token, "+40733000000").await;
        s.message(Some("40722123456"), &bobs).await;
        nothing_more(&mut got).await;
        // The code again, in the language of the confirmation, once an hour.
        s.message(Some("40722123456"), &code).await;
        told(&mut got, "40722123456", "Deine Telefonnummer ist bereits in Dialog bestätigt.").await;
        s.message(Some("40722123456"), &code).await;
        s.message(Some("40722123456"), &new_code()).await;
        nothing_more(&mut got).await;

        // Each number has its own hour; no language, English.
        s.message(Some("40733000000"), &bobs).await;
        told(&mut got, "40733000000", "Your phone number is now confirmed in Dialog.").await;
        s.message(Some("40733000000"), &bobs).await;
        told(&mut got, "40733000000", "Your phone number is already confirmed in Dialog.").await;

        // A removed number is nobody's again, and its language is gone.
        std::sync::Arc::get_mut(&mut s.st.0).unwrap().limiter = Default::default();
        assert_eq!(s.call("DELETE", "/v1/account/phone", &[("authorization", format!("Bearer {ana_token}"))], String::new()).await.0, 204);
        let row = sqlx::query("SELECT phone_lang FROM accounts WHERE id = ?").bind(&ana).fetch_one(&s.st.db).await.unwrap();
        assert_eq!(row.opt_string("phone_lang"), None);
        s.message(Some("40722123456"), &code).await;
        nothing_more(&mut got).await;
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn limits_signatures_and_off() {
        let s = Server::start(true).await;
        let (_, token) = s.account().await;
        // A number that sent many wrong codes is not listened to for a while.
        let code = s.begin(&token, "+40722123456").await;
        for _ in 0..s.st.limits.phone_confirm_sender.burst {
            s.message(Some("40722123456"), &new_code()).await;
        }
        s.message(Some("40722123456"), &code).await;
        assert_eq!(s.app(&token, "GET", Value::Null).await.1["verified_phone"], Value::Null);
        // Starts per account.
        let mut refused = 0;
        for _ in 0..s.st.limits.phone_confirm_account.burst {
            refused += u32::from(s.app(&token, "POST", json!({"phone": "+40722123456"})).await.0 == 429);
        }
        assert_eq!(refused, 1);
        // Unsigned, and signed by someone else.
        let hook = "/v1/phone-confirm/webhook";
        let sig = crate::confirm_channel::sign("other", b"{}");
        assert_eq!(s.call("POST", hook, &[], "{}".into()).await.0, 403);
        assert_eq!(s.call("POST", hook, &[("x-hub-signature-256", sig)], "{}".into()).await.0, 403);
        let check = |word: &str| format!("{hook}?hub.mode=subscribe&hub.verify_token={word}&hub.challenge=42");
        assert_eq!(s.call("GET", &check("our-word"), &[], String::new()).await, (200, "42".into()));
        assert_eq!(s.call("GET", &check("x"), &[], String::new()).await.0, 403);
        let info = |b: String| serde_json::from_str::<Value>(&b).unwrap();
        let v = info(s.call("GET", "/v1/info", &[], String::new()).await.1);
        assert_eq!((&v["phone_confirm_enabled"], &v["phone_confirm_number"]), (&json!(true), &json!(OURS)));
        // An admin's number takes the place of the configuration's, for the apps too.
        let set = |v: Value| crate::settings::validate_changes(&json!({"phone_confirm_number": v})).unwrap();
        s.st.settings.save(&s.st.db, &set(json!("+15550000001"))).await.unwrap();
        let (_, other) = s.account().await;
        assert_eq!(s.app(&other, "POST", json!({"phone": "+40722123457"})).await.1["our_number"], "+15550000001");
        let v = info(s.call("GET", "/v1/info", &[], String::new()).await.1);
        assert_eq!(v["phone_confirm_number"], "+15550000001");
        // It is there after a restart, until it is reset.
        let again = crate::settings::Runtime::new(crate::settings::Settings::from_config(&s.st.cfg));
        again.load(&s.st.db).await.unwrap();
        assert_eq!(again.describe()["phone_confirm_number"], json!({"value": "+15550000001", "source": "override"}));
        s.st.settings.save(&s.st.db, &set(Value::Null)).await.unwrap();
        let v = info(s.call("GET", "/v1/info", &[], String::new()).await.1);
        assert_eq!(v["phone_confirm_number"], OURS);
        s.end().await;

        let s = Server::start(false).await;
        let (_, token) = s.account().await;
        assert_eq!(s.app(&token, "POST", json!({"phone": "+40722123456"})).await.0, 403);
        assert_eq!(s.call("GET", &check("our-word"), &[], String::new()).await.0, 404);
        let v = info(s.call("GET", "/v1/info", &[], String::new()).await.1);
        assert_eq!((&v["phone_confirm_enabled"], &v["phone_confirm_number"]), (&json!(false), &Value::Null));
        s.end().await;
    }

    /// Not about phones, but it needs the same server: `/v1/info` follows the admin's stories
    /// switch at once, and so does what becomes of the photo of a story.
    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn the_stories_switch_is_announced_and_kept() {
        let s = Server::start(false).await;
        let (_, token) = s.account().await;
        let auth = [("authorization", format!("Bearer {token}"))];
        let photo = || s.call("POST", "/v1/attachments", &auth, json!({"size": 5, "kind": "message", "ttl_seconds": 86_400}).to_string());
        let on = || async { serde_json::from_str::<Value>(&s.call("GET", "/v1/info", &[], String::new()).await.1).unwrap()["stories_enabled"].clone() };
        let set = |v: Value| crate::settings::validate_changes(&json!({"stories_enabled": v})).unwrap();
        assert_eq!((on().await, photo().await.0), (json!(false), 403));
        s.st.settings.save(&s.st.db, &set(json!(true))).await.unwrap();
        assert_eq!((on().await, photo().await.0), (json!(true), 200));
        let again = crate::settings::Runtime::new(crate::settings::Settings::from_config(&s.st.cfg));
        again.load(&s.st.db).await.unwrap();
        assert!(again.get().stories_enabled, "after a restart");
        s.st.settings.save(&s.st.db, &set(Value::Null)).await.unwrap();
        assert_eq!((on().await, photo().await.0), (json!(false), 403));
        s.end().await;
    }
}
