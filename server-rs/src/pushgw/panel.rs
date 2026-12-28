//! The gateway's pages for keys (docs/PUSH-GATEWAY.md, "Asking for a key"):
//!
//! ```text
//! /register   someone who runs a server asks for a key and gets a management code
//! /manage     with the code: the state of the request, the key once it is accepted,
//!             a new key in place of the old one, or the end of the entry
//! /admin      the operator, with the admin token: accepts, refuses, turns off, sets quotas
//! ```
//!
//! Nothing works before the operator accepted the request. The key is created by its owner
//! after that, shown once and kept only as a hash, so the operator never has it. The
//! management code is the only thing that identifies the owner: no account, no e-mail
//! address, no cookie. It is kept as a hash too, and a lost code cannot be recovered (the
//! person asks again).
//!
//! The pages are plain HTML forms without scripts. Every action carries its secret (the code
//! or the admin token) in the request body, never in the address, so nothing can be done
//! from another site and nothing secret reaches a log.
//!
//! Environment: CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN turns the pages on (at least 24 characters).
//! With CHATAPP_PUSH_GATEWAY_SMTP_URL, CHATAPP_PUSH_GATEWAY_MAIL_FROM and
//! CHATAPP_PUSH_GATEWAY_NOTIFY_TO the operator gets an e-mail for each request.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use lettre::message::header::ContentType;
use lettre::message::Mailbox;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;
use sha2::Digest;
use subtle::ConstantTimeEq;
use tracing::{info, warn};

use super::{
    env, key_hash, new_key, new_secret, unix_now, valid_name, Gateway, KeyEntry, Status, DEFAULT_PER_DAY, DEFAULT_PER_MINUTE,
    MAX_NAME_LEN,
};
use crate::ratelimit::{Limiter, Rule};
use crate::state::client_ip_from;

const CODE_PREFIX: &str = "dpm_";
const MIN_ADMIN_TOKEN_LEN: usize = 24;
const MAX_SERVER_LEN: usize = 80;
const MAX_NOTE_LEN: usize = 500;
const MAX_CONTACT_LEN: usize = 100;
/// Requests accepted in an hour from one address and from everyone together, and how many may
/// wait at once: the operator reads each one, and each one may send an e-mail.
const SIGNUPS_PER_ADDRESS: Rule = Rule::new(5, Duration::from_secs(3600));
const MAX_SIGNUPS_PER_HOUR: usize = 20;
const MAX_WAITING: usize = 50;
/// Wrong admin tokens answered from one address; more are answered 429. The right token is never
/// refused, so nobody can lock the operator out.
const ADMIN_FAILURES: Rule = Rule::new(10, Duration::from_secs(60));
/// Wrong management codes answered from one address, and uses of one right code.
const UNKNOWN_CODES: Rule = Rule::new(20, Duration::from_secs(60));
const CODE_USES: Rule = Rule::new(30, Duration::from_secs(60));
const MAX_QUOTA: u32 = 1_000_000;

struct Mail {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    to: Mailbox,
}

pub(super) struct Panel {
    /// SHA-256 of the admin token.
    admin: [u8; 32],
    mail: Option<Mail>,
    signups: Mutex<VecDeque<Instant>>,
    /// Budgets per client address and per code, in memory only.
    limits: Limiter,
}

impl Panel {
    fn new(admin_token: &str, mail: Option<Mail>) -> Panel {
        Panel {
            admin: sha2::Sha256::digest(admin_token.as_bytes()).into(),
            mail,
            signups: Mutex::new(VecDeque::new()),
            limits: Limiter::with_capacity(50_000),
        }
    }

    /// None without CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN: requests would have nobody to accept them.
    pub(super) fn from_env() -> Result<Option<Panel>, String> {
        let token = env("CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN");
        let (smtp, from, to) =
            (env("CHATAPP_PUSH_GATEWAY_SMTP_URL"), env("CHATAPP_PUSH_GATEWAY_MAIL_FROM"), env("CHATAPP_PUSH_GATEWAY_NOTIFY_TO"));
        if token.is_empty() {
            if !smtp.is_empty() {
                return Err("CHATAPP_PUSH_GATEWAY_SMTP_URL is set without CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN".into());
            }
            return Ok(None);
        }
        if token.len() < MIN_ADMIN_TOKEN_LEN {
            return Err(format!("CHATAPP_PUSH_GATEWAY_ADMIN_TOKEN must have at least {MIN_ADMIN_TOKEN_LEN} characters"));
        }
        let mail = if smtp.is_empty() && from.is_empty() && to.is_empty() {
            None
        } else {
            if smtp.is_empty() || from.is_empty() || to.is_empty() {
                return Err(
                    "CHATAPP_PUSH_GATEWAY_SMTP_URL, CHATAPP_PUSH_GATEWAY_MAIL_FROM and CHATAPP_PUSH_GATEWAY_NOTIFY_TO go together"
                        .into(),
                );
            }
            // The URL holds the password: an error never repeats it.
            let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(&smtp)
                .map_err(|_| "CHATAPP_PUSH_GATEWAY_SMTP_URL is not an SMTP URL (smtps://user:password@host:465)".to_string())?
                .timeout(Some(Duration::from_secs(20)))
                .build();
            let from = from.parse::<Mailbox>().map_err(|e| format!("CHATAPP_PUSH_GATEWAY_MAIL_FROM: {e}"))?;
            let to = to.parse::<Mailbox>().map_err(|e| format!("CHATAPP_PUSH_GATEWAY_NOTIFY_TO: {e}"))?;
            Some(Mail { transport, from, to })
        };
        Ok(Some(Panel::new(&token, mail)))
    }

    pub(super) fn sends_mail(&self) -> bool {
        self.mail.is_some()
    }

    #[cfg(test)]
    pub(super) fn for_test(admin_token: &str) -> Panel {
        Panel::new(admin_token, None)
    }

    /// Forgets the budgets that are full again.
    pub(super) fn cleanup(&self) {
        self.limits.cleanup();
    }

    fn is_admin(&self, presented: &str) -> bool {
        let hash: [u8; 32] = sha2::Sha256::digest(presented.as_bytes()).into();
        bool::from(hash.ct_eq(&self.admin))
    }
}

/// Counts an event in a sliding window; false when `max` were counted already.
fn allow(window: &Mutex<VecDeque<Instant>>, max: usize, span: Duration) -> bool {
    let now = Instant::now();
    let mut w = window.lock().unwrap();
    while w.front().is_some_and(|t| now.duration_since(*t) >= span) {
        w.pop_front();
    }
    if w.len() >= max {
        return false;
    }
    w.push_back(now);
    true
}

/// The client's address, for the limits only: it is neither logged nor kept anywhere else.
struct Client(String);

impl FromRequestParts<Arc<Gateway>> for Client {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, gw: &Arc<Gateway>) -> Result<Client, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
        Ok(Client(peer.map(|p| client_ip_from(&gw.proxy.header, &gw.proxy.trusted, &parts.headers, p)).unwrap_or_default()))
    }
}

// ---------------------------------------------------------------------------------------
// Text

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            c => out.push(c),
        }
    }
    out
}

/// One line of what a person typed: trimmed, without control characters, at most `max`
/// characters. None when it does not fit.
fn line(s: &str, max: usize) -> Option<String> {
    let s = s.trim();
    (s.chars().count() <= max && !s.chars().any(char::is_control)).then(|| s.to_string())
}

/// As `line`, for a text of several lines.
fn text(s: &str, max: usize) -> Option<String> {
    let s = s.trim().replace("\r\n", "\n").replace('\r', "\n");
    (s.chars().count() <= max && !s.chars().any(|c| c.is_control() && c != '\n')).then_some(s)
}

/// The name an entry gets from what the person wrote as their server: its host, in the
/// characters of a key name, and different from the names taken.
fn name_for(server: &str, taken: &[KeyEntry]) -> String {
    let lower = server.to_lowercase();
    let host = lower.trim_start_matches("https://").trim_start_matches("http://");
    let host = host.split(['/', '?', '#']).next().unwrap_or("");
    let mut base: String = host
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.') { c } else { '-' })
        .collect();
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    let mut base = base.trim_matches(['-', '.', '_']).to_string();
    base.truncate(MAX_NAME_LEN - 5);
    if base.is_empty() {
        base = "server".into();
    }
    let free = |n: &str| !taken.iter().any(|k| k.name == n);
    if free(&base) {
        return base;
    }
    (2..10_000).map(|i| format!("{base}-{i}")).find(|n| free(n)).unwrap_or(base)
}

/// The day of a Unix time, as 2026-12-15.
fn day(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

// ---------------------------------------------------------------------------------------
// Pages

const STYLE: &str = "body { font: 16px/1.5 system-ui, sans-serif; max-width: 44em; margin: 8vh auto; padding: 0 1.2em; color: #1c1c1e; background: #fff; }
@media (prefers-color-scheme: dark) { body { color: #e9e9ec; background: #121214; } a { color: #8ab4ff; }
 input, textarea, button { background: #1d1d21; color: inherit; border-color: #3a3a40; } .box, .entry { border-color: #3a3a40; } .secret { background: #1d1d21; } }
h1 { font-size: 1.3em; } h2 { font-size: 1.05em; margin-top: 2em; }
label { display: block; margin: 1em 0 .25em; font-weight: 600; }
.hint { font-weight: 400; font-size: .9em; opacity: .75; }
input[type=text], input[type=password], input[type=number], textarea { font: inherit; width: 100%; box-sizing: border-box; padding: .5em; border: 1px solid #c8c8cc; border-radius: 6px; }
input[type=number] { width: 7em; }
button { font: inherit; padding: .45em 1em; border: 1px solid #c8c8cc; border-radius: 6px; background: #f4f4f6; cursor: pointer; margin: .3em .3em .3em 0; }
button.main { background: #2563eb; border-color: #2563eb; color: #fff; }
button.danger { color: #c62828; }
.secret { font: 15px/1.4 ui-monospace, monospace; background: #f4f4f6; padding: .8em; border-radius: 6px; overflow-wrap: anywhere; user-select: all; }
.box, .entry { border: 1px solid #d8d8dc; border-radius: 8px; padding: .2em 1em 1em; margin: 1em 0; }
.entry form { display: inline; }
.state { font-weight: 600; } .ok { color: #1a8f4c; } .wait { color: #b26a00; } .no { color: #c62828; }
.trap { position: absolute; left: -5000px; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; font: inherit; margin: .3em 0; }
";

fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"robots\" content=\"noindex\">\n<title>{t} &middot; Dialog push gateway</title>\n<style>\n{STYLE}</style>\n\
         <h1>{t}</h1>\n{body}\n<p><a href=\"/\">Dialog push gateway</a></p>\n",
        t = esc(title)
    );
    (
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                ),
            ),
            (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
        ],
        html,
    )
        .into_response()
}

fn failed(what: &str) -> Response {
    warn!(error = %what, "push gateway: keys file not changed");
    page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "<p>The gateway could not save this. Please try again later.</p>")
}

fn panel(gw: &Gateway) -> &Panel {
    // The routes exist only with a panel (`router`).
    gw.panel.as_ref().expect("the key pages are served only when configured")
}

// ---------------------------------------------------------------------------------------
// Asking for a key

fn register_page(status: StatusCode, error: &str, form: &RegisterForm) -> Response {
    let error = if error.is_empty() { String::new() } else { format!("<p class=\"state no\">{}</p>", esc(error)) };
    let body = format!(
        "<p>This gateway wakes the phones of people who use the Dialog apps with a server of their own. \
         Each server needs a key. Ask for one here: the gateway's operator reads every request and accepts it by hand.</p>\n{error}\
         <form method=\"post\" action=\"/register\">\n\
         <label for=\"server\">Your server <span class=\"hint\">its address or a name, for example chat.example.org</span></label>\n\
         <input type=\"text\" id=\"server\" name=\"server\" maxlength=\"{MAX_SERVER_LEN}\" required value=\"{server}\">\n\
         <label for=\"note\">A few words for the operator <span class=\"hint\">who will use the server, roughly how many people</span></label>\n\
         <textarea id=\"note\" name=\"note\" rows=\"4\" maxlength=\"{MAX_NOTE_LEN}\" required>{note}</textarea>\n\
         <label for=\"contact\">Contact <span class=\"hint\">optional: a Dialog username or an e-mail address, if the operator may write to you</span></label>\n\
         <input type=\"text\" id=\"contact\" name=\"contact\" maxlength=\"{MAX_CONTACT_LEN}\" value=\"{contact}\">\n\
         <div class=\"trap\" aria-hidden=\"true\"><label for=\"website\">Leave this empty</label>\
         <input type=\"text\" id=\"website\" name=\"website\" tabindex=\"-1\" autocomplete=\"off\"></div>\n\
         <p><button class=\"main\" type=\"submit\">Ask for a key</button></p>\n</form>\n\
         <p class=\"hint\">The gateway keeps what you write here until the entry is removed, and nothing else about you. \
         Already asked? <a href=\"/manage\">Open your request with the management code.</a></p>",
        server = esc(&form.server),
        note = esc(&form.note),
        contact = esc(&form.contact),
    );
    page(status, "Ask for a key", &body)
}

#[derive(Default, Deserialize)]
struct RegisterForm {
    #[serde(default)]
    server: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    contact: String,
    /// Not shown to a person; a program that fills every field gives itself away.
    #[serde(default)]
    website: String,
}

async fn register_form() -> Response {
    register_page(StatusCode::OK, "", &RegisterForm::default())
}

enum Asked {
    Done(String),
    TooManyWaiting,
}

async fn register(State(gw): State<Arc<Gateway>>, Client(ip): Client, Form(form): Form<RegisterForm>) -> Response {
    let p = panel(&gw);
    let (Some(server), Some(note), Some(contact)) =
        (line(&form.server, MAX_SERVER_LEN), text(&form.note, MAX_NOTE_LEN), line(&form.contact, MAX_CONTACT_LEN))
    else {
        return register_page(StatusCode::BAD_REQUEST, "One of the fields is too long or holds characters that cannot be kept.", &form);
    };
    if server.is_empty() || note.is_empty() {
        return register_page(StatusCode::BAD_REQUEST, "Please name your server and write a few words for the operator.", &form);
    }
    let busy = "Too many requests came in lately. Please try again in an hour.";
    if !form.website.is_empty()
        || p.limits.allow(&format!("signup:{ip}"), SIGNUPS_PER_ADDRESS).is_err()
        || !allow(&p.signups, MAX_SIGNUPS_PER_HOUR, Duration::from_secs(3600))
    {
        return register_page(StatusCode::TOO_MANY_REQUESTS, busy, &form);
    }
    let code = new_secret(CODE_PREFIX);
    let manage = key_hash(&code);
    let entry = (server.clone(), note.clone(), contact.clone());
    let asked = gw.edit(move |keys| {
        if keys.iter().filter(|k| k.status == Status::Pending).count() >= MAX_WAITING {
            return (Asked::TooManyWaiting, false);
        }
        let name = name_for(&entry.0, keys);
        keys.push(KeyEntry {
            name: name.clone(),
            per_minute: DEFAULT_PER_MINUTE,
            per_day: DEFAULT_PER_DAY,
            created: unix_now(),
            status: Status::Pending,
            manage,
            server: entry.0,
            note: entry.1,
            contact: entry.2,
            ..KeyEntry::default()
        });
        (Asked::Done(name), true)
    });
    let name = match asked {
        Ok(Asked::Done(name)) => name,
        Ok(Asked::TooManyWaiting) => return register_page(StatusCode::TOO_MANY_REQUESTS, busy, &form),
        Err(e) => return failed(&e),
    };
    info!(key = %name, "push gateway: a key was asked for");
    notify(&gw, &name, &server, &note, &contact);
    let body = format!(
        "<p class=\"state wait\">Your request is with the operator.</p>\n\
         <p>This is your <strong>management code</strong>. It is shown only now and cannot be recovered: keep it somewhere safe.</p>\n\
         <p class=\"secret\">{code}</p>\n\
         <p>Come back with it to see whether the request was accepted, to create your key, and later to replace the key or to end the entry. \
         Nobody writes to you when the request is accepted: look again in a day or two.</p>\n\
         <form method=\"post\" action=\"/manage\"><input type=\"hidden\" name=\"code\" value=\"{code}\">\
         <button class=\"main\" type=\"submit\">Open my request</button></form>",
    );
    page(StatusCode::OK, "Request sent", &body)
}

fn notice(name: &str, server: &str, note: &str, contact: &str) -> (String, String) {
    let contact = if contact.is_empty() { "(none given)" } else { contact };
    (
        format!("Dialog push gateway: {name} asks for a key"),
        format!(
            "Someone asked for a key of the push gateway.\n\nName: {name}\nServer: {server}\nContact: {contact}\n\nWhat they wrote:\n{note}\n\n\
             Nothing works for them until you accept the request: open /admin on the gateway.\n"
        ),
    )
}

/// Tells the operator by e-mail, when the gateway has a mail server. Never waits for it.
fn notify(gw: &Arc<Gateway>, name: &str, server: &str, note: &str, contact: &str) {
    if panel(gw).mail.is_none() {
        return;
    }
    let (subject, body) = notice(name, server, note, contact);
    let (gw, name) = (gw.clone(), name.to_string());
    tokio::spawn(async move {
        let Some(mail) = panel(&gw).mail.as_ref() else { return };
        let message = Message::builder()
            .from(mail.from.clone())
            .to(mail.to.clone())
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body);
        let sent = match message {
            Ok(m) => mail.transport.send(m).await.map(|_| ()).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match sent {
            Ok(()) => info!(key = %name, "push gateway: the operator was told by e-mail"),
            Err(e) => warn!(key = %name, error = %e, "push gateway: the e-mail to the operator was not sent"),
        }
    });
}

// ---------------------------------------------------------------------------------------
// The owner's page

#[derive(Default, Deserialize)]
struct ManageForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    confirm: String,
}

fn code_page(status: StatusCode, error: &str) -> Response {
    let error = if error.is_empty() { String::new() } else { format!("<p class=\"state no\">{}</p>", esc(error)) };
    let body = format!(
        "{error}<form method=\"post\" action=\"/manage\">\n\
         <label for=\"code\">Management code <span class=\"hint\">shown once when you asked for the key; it starts with {CODE_PREFIX}</span></label>\n\
         <input type=\"password\" id=\"code\" name=\"code\" required autocomplete=\"off\">\n\
         <p><button class=\"main\" type=\"submit\">Open</button></p>\n</form>\n\
         <p class=\"hint\">No code yet? <a href=\"/register\">Ask for a key.</a> A lost code cannot be recovered: ask again, and tell the operator.</p>"
    );
    page(status, "Your key", &body)
}

async fn manage_form() -> Response {
    code_page(StatusCode::OK, "")
}

enum Managed {
    Unknown,
    Shown(KeyEntry),
    /// The new key, shown once.
    NewKey(KeyEntry, String),
    Gone(String),
    NotNow(KeyEntry, &'static str),
}

async fn manage(State(gw): State<Arc<Gateway>>, Client(ip): Client, headers: HeaderMap, Form(form): Form<ManageForm>) -> Response {
    let code = form.code.trim().to_string();
    if !code.starts_with(CODE_PREFIX) || code.len() > 100 {
        return code_page(StatusCode::UNAUTHORIZED, "This is not a management code.");
    }
    let manage = key_hash(&code);
    // Before the keys file is read under its lock.
    let limits = &panel(&gw).limits;
    if !gw.has_code(&manage) {
        if limits.allow(&format!("code:{ip}"), UNKNOWN_CODES).is_err() {
            return code_page(StatusCode::TOO_MANY_REQUESTS, "Too many wrong codes. Wait a minute.");
        }
        return code_page(StatusCode::UNAUTHORIZED, "No request has this management code.");
    }
    if limits.allow(&format!("manage:{manage}"), CODE_USES).is_err() {
        return code_page(StatusCode::TOO_MANY_REQUESTS, "Too many requests with this code. Wait a minute.");
    }
    let (action, confirmed) = (form.action.clone(), form.confirm == "yes");
    let done = gw.edit(move |keys| {
        // A lookup by the hash of a 256-bit random code: nothing to learn from its timing.
        let Some(i) = keys.iter().position(|k| !k.manage.is_empty() && k.manage == manage) else {
            return (Managed::Unknown, false);
        };
        match action.as_str() {
            "key" => {
                if keys[i].status != Status::Active {
                    return (Managed::NotNow(keys[i].clone(), "The request is not accepted, so there is no key to create."), false);
                }
                if keys[i].disabled {
                    return (Managed::NotNow(keys[i].clone(), "The operator turned this key off; it cannot be replaced now."), false);
                }
                let key = new_key();
                keys[i].hash = key_hash(&key);
                (Managed::NewKey(keys[i].clone(), key), true)
            }
            "delete" if confirmed => (Managed::Gone(keys.remove(i).name), true),
            "delete" => (Managed::NotNow(keys[i].clone(), "Tick the box to confirm, then press the button again."), false),
            _ => (Managed::Shown(keys[i].clone()), false),
        }
    });
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| !h.is_empty() && h.len() <= 100 && h.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':')))
        .unwrap_or("this gateway's address");
    match done {
        Err(e) => failed(&e),
        Ok(Managed::Unknown) => code_page(StatusCode::UNAUTHORIZED, "No request has this management code."),
        Ok(Managed::Gone(name)) => {
            info!(key = %name, "push gateway: an entry was removed by its owner");
            page(
                StatusCode::OK,
                "Removed",
                "<p>Your entry is gone, and its key no longer works. The management code is of no use any more.</p>",
            )
        }
        Ok(Managed::Shown(k)) => owner_page(&k, &code, "", None, host),
        Ok(Managed::NotNow(k, why)) => owner_page(&k, &code, why, None, host),
        Ok(Managed::NewKey(k, key)) => {
            info!(key = %k.name, "push gateway: a key was created by its owner");
            owner_page(&k, &code, "", Some(&key), host)
        }
    }
}

fn owner_page(k: &KeyEntry, code: &str, error: &str, new_key: Option<&str>, host: &str) -> Response {
    let code = esc(code);
    let (class, state) = match k.status {
        Status::Pending => ("wait", "Waiting for the operator's answer. Look again in a day or two."),
        Status::Rejected => ("no", "The operator did not accept this request."),
        Status::Active if k.disabled => ("no", "The operator turned this key off."),
        Status::Active if k.hash.is_empty() => ("ok", "Accepted. Create your key below."),
        Status::Active => ("ok", "Accepted, and the key is in use."),
    };
    let mut body = format!("<p>Server: <strong>{}</strong> &middot; entry <code>{}</code></p>\n", esc(&k.server), esc(&k.name));
    if !error.is_empty() {
        body += &format!("<p class=\"state no\">{}</p>\n", esc(error));
    }
    body += &format!("<p class=\"state {class}\">{state}</p>\n");
    if let Some(key) = new_key {
        body += &format!(
            "<div class=\"box\"><h2>Your key</h2>\n<p>It is shown only now. Put these two lines in your server's <code>.env</code> and restart it:</p>\n\
             <p class=\"secret\">CHATAPP_PUSH_GATEWAY_URL=https://{host}<br>CHATAPP_PUSH_GATEWAY_KEY={key}</p>\n\
             <p class=\"hint\">The gateway keeps only a fingerprint of the key. If you lose it, make a new one here.</p></div>\n",
            host = esc(host),
            key = esc(key),
        );
    }
    if k.status == Status::Active && !k.disabled {
        body += &format!("<p>Quota: {} pushes a minute, {} a day.</p>\n", k.per_minute, k.per_day);
        let (label, hint) = if k.hash.is_empty() {
            ("Create my key", "")
        } else {
            ("Replace my key", "<p class=\"hint\">The old key stops working at once: your server sends no pushes until it has the new one.</p>")
        };
        body += &format!(
            "<form method=\"post\" action=\"/manage\"><input type=\"hidden\" name=\"code\" value=\"{code}\">\
             <input type=\"hidden\" name=\"action\" value=\"key\"><button class=\"main\" type=\"submit\">{label}</button></form>\n{hint}\n"
        );
    }
    body += &format!(
        "<h2>End this entry</h2>\n<form method=\"post\" action=\"/manage\"><input type=\"hidden\" name=\"code\" value=\"{code}\">\
         <input type=\"hidden\" name=\"action\" value=\"delete\">\
         <p><label style=\"font-weight:400\"><input type=\"checkbox\" name=\"confirm\" value=\"yes\"> \
         Remove my entry, what I wrote and my key. This cannot be undone.</label></p>\
         <button class=\"danger\" type=\"submit\">Remove</button></form>"
    );
    page(StatusCode::OK, "Your key", &body)
}

// ---------------------------------------------------------------------------------------
// The operator's page

#[derive(Default, Deserialize)]
struct AdminForm {
    #[serde(default)]
    token: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    per_minute: String,
    #[serde(default)]
    per_day: String,
}

fn token_page(status: StatusCode, error: &str) -> Response {
    let error = if error.is_empty() { String::new() } else { format!("<p class=\"state no\">{}</p>", esc(error)) };
    let body = format!(
        "{error}<form method=\"post\" action=\"/admin\">\n<label for=\"token\">Admin token</label>\n\
         <input type=\"password\" id=\"token\" name=\"token\" required autocomplete=\"off\">\n\
         <p><button class=\"main\" type=\"submit\">Open</button></p>\n</form>"
    );
    page(status, "Operator", &body)
}

async fn admin_form() -> Response {
    token_page(StatusCode::OK, "")
}

async fn admin(State(gw): State<Arc<Gateway>>, Client(ip): Client, Form(form): Form<AdminForm>) -> Response {
    let p = panel(&gw);
    if !p.is_admin(form.token.trim()) {
        if p.limits.allow(&format!("admin:{ip}"), ADMIN_FAILURES).is_err() {
            return token_page(StatusCode::TOO_MANY_REQUESTS, "Too many wrong tokens. Wait a minute.");
        }
        warn!("push gateway: a wrong admin token was presented");
        return token_page(StatusCode::UNAUTHORIZED, "Wrong token.");
    }
    let mut message = String::new();
    if !form.action.is_empty() {
        let (action, name) = (form.action.clone(), form.name.clone());
        let quota = |v: &str| v.trim().parse::<u32>().ok().filter(|n| (1..=MAX_QUOTA).contains(n));
        let (per_minute, per_day) = (quota(&form.per_minute), quota(&form.per_day));
        let done = gw.edit(move |keys| {
            let Some(i) = keys.iter().position(|k| k.name == name && valid_name(&name)) else {
                return (Err(format!("There is no entry named {name}.")), false);
            };
            let k = &mut keys[i];
            let said = match action.as_str() {
                "approve" if k.status != Status::Active => {
                    k.status = Status::Active;
                    format!("{name} accepted. Its owner creates the key with the management code.")
                }
                "reject" if !k.manage.is_empty() => {
                    k.status = Status::Rejected;
                    k.hash.clear();
                    format!("{name} refused.")
                }
                "disable" if k.status == Status::Active => {
                    k.disabled = true;
                    format!("{name} turned off.")
                }
                "enable" if k.status == Status::Active => {
                    k.disabled = false;
                    format!("{name} turned on.")
                }
                "quota" => match (per_minute, per_day) {
                    (Some(m), Some(d)) => {
                        (k.per_minute, k.per_day) = (m, d);
                        format!("{name}: {m} pushes a minute, {d} a day.")
                    }
                    _ => return (Err(format!("A quota is a number from 1 to {MAX_QUOTA}.")), false),
                },
                "remove" => {
                    keys.remove(i);
                    format!("{name} removed.")
                }
                _ => return (Err(format!("That cannot be done with {name} now.")), false),
            };
            (Ok(said), true)
        });
        message = match done {
            Err(e) => return failed(&e),
            Ok(Ok(said)) => {
                info!(action = %form.action, key = %form.name, "push gateway: operator action");
                format!("<p class=\"state ok\">{}</p>\n", esc(&said))
            }
            Ok(Err(why)) => format!("<p class=\"state no\">{}</p>\n", esc(&why)),
        };
    }
    let keys = match gw.edit(|keys| (keys.clone(), false)) {
        Ok(k) => k,
        Err(e) => return failed(&e),
    };
    let token = esc(form.token.trim());
    let button = |name: &str, action: &str, label: &str, class: &str| {
        format!(
            "<form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"token\" value=\"{token}\">\
             <input type=\"hidden\" name=\"name\" value=\"{name}\"><input type=\"hidden\" name=\"action\" value=\"{action}\">\
             <button class=\"{class}\" type=\"submit\">{label}</button></form>"
        )
    };
    let entry = |k: &KeyEntry| {
        let name = esc(&k.name);
        let class = match k.state() {
            "active" => "ok",
            "pending" | "accepted, no key yet" => "wait",
            _ => "no",
        };
        let mut html = format!(
            "<div class=\"entry\"><h2>{name} <span class=\"state {class}\">&middot; {}</span></h2>\n",
            k.state()
        );
        if k.manage.is_empty() {
            html += "<p class=\"hint\">Made on the command line; its owner cannot replace it here.</p>\n";
        } else {
            html += &format!("<p>Server: <strong>{}</strong></p>\n<pre>{}</pre>\n", esc(&k.server), esc(&k.note));
            if !k.contact.is_empty() {
                html += &format!("<p>Contact: {}</p>\n", esc(&k.contact));
            }
        }
        html += &format!("<p class=\"hint\">Since {}", day(k.created));
        if k.usable() {
            html += &format!(" &middot; {} pushes today (since the gateway started)", gw.used_today(&k.name));
        }
        html += "</p>\n";
        match k.status {
            Status::Pending => {
                html += &button(&name, "approve", "Accept", "main");
                html += &button(&name, "reject", "Refuse", "");
            }
            Status::Rejected => html += &button(&name, "approve", "Accept after all", ""),
            Status::Active => {
                html += &if k.disabled { button(&name, "enable", "Turn on", "main") } else { button(&name, "disable", "Turn off", "") };
                if !k.manage.is_empty() {
                    html += &button(&name, "reject", "Refuse", "");
                }
                html += &format!(
                    "<form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"token\" value=\"{token}\">\
                     <input type=\"hidden\" name=\"name\" value=\"{name}\"><input type=\"hidden\" name=\"action\" value=\"quota\"> \
                     <input type=\"number\" name=\"per_minute\" min=\"1\" max=\"{MAX_QUOTA}\" value=\"{}\" aria-label=\"pushes a minute\"> a minute \
                     <input type=\"number\" name=\"per_day\" min=\"1\" max=\"{MAX_QUOTA}\" value=\"{}\" aria-label=\"pushes a day\"> a day \
                     <button type=\"submit\">Set quota</button></form>",
                    k.per_minute, k.per_day
                );
            }
        }
        html += &button(&name, "remove", "Remove", "danger");
        html + "</div>\n"
    };
    let waiting: Vec<&KeyEntry> = keys.iter().filter(|k| k.status == Status::Pending).collect();
    let rest: Vec<&KeyEntry> = keys.iter().filter(|k| k.status != Status::Pending).collect();
    let mut body = message;
    body += &format!("<h2>Waiting for you ({})</h2>\n", waiting.len());
    if waiting.is_empty() {
        body += "<p class=\"hint\">No request is waiting.</p>\n";
    }
    body += &waiting.iter().map(|k| entry(k)).collect::<String>();
    body += &format!("<h2>Keys ({})</h2>\n", rest.len());
    body += &rest.iter().map(|k| entry(k)).collect::<String>();
    body += &format!(
        "<form method=\"post\" action=\"/admin\"><input type=\"hidden\" name=\"token\" value=\"{token}\"><button type=\"submit\">Refresh</button></form>"
    );
    page(StatusCode::OK, "Operator", &body)
}

pub(super) fn routes() -> Router<Arc<Gateway>> {
    Router::new()
        .route("/register", get(register_form).post(register))
        .route("/manage", get(manage_form).post(manage))
        .route("/admin", get(admin_form).post(admin))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> KeyEntry {
        KeyEntry { name: name.into(), ..KeyEntry::default() }
    }

    #[test]
    fn names_come_from_the_server() {
        assert_eq!(name_for("https://Chat.Example.org/path?x", &[]), "chat.example.org");
        assert_eq!(name_for("my friends' server!", &[]), "my-friends-server");
        assert_eq!(name_for("<script>", &[]), "script");
        assert_eq!(name_for("...", &[]), "server");
        assert_eq!(name_for("ăî", &[]), "server");
        let taken = [named("chat.example.org"), named("chat.example.org-2")];
        assert_eq!(name_for("chat.example.org", &taken), "chat.example.org-3");
        let long = name_for(&"a".repeat(80), &[named(&"a".repeat(35))]);
        assert!(valid_name(&long) && long.ends_with("-2"), "{long}");
        for server in ["x", "HTTP://A_b.c:8443", "  spaced  out  ", "é.example"] {
            assert!(valid_name(&name_for(server, &[])), "{server}");
        }
    }

    #[test]
    fn what_a_person_typed() {
        assert_eq!(line("  chat.example.org ", 80).as_deref(), Some("chat.example.org"));
        assert_eq!(line("a\nb", 80), None);
        assert_eq!(line(&"é".repeat(80), 80).map(|s| s.chars().count()), Some(80));
        assert_eq!(line(&"é".repeat(81), 80), None);
        assert_eq!(text("one\r\ntwo\rthree", 500).as_deref(), Some("one\ntwo\nthree"));
        assert_eq!(text("bell\u{7}", 500), None);
        assert_eq!(esc("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
    }

    #[test]
    fn days() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(951_782_400), "2000-02-29");
        assert_eq!(day(1_797_292_800), "2026-12-15");
        assert_eq!(day(1_798_761_599), "2026-12-31");
    }

    #[test]
    fn the_notice_says_who_asks() {
        let (subject, body) = notice("chat.example.org", "https://chat.example.org", "Five friends.\nThanks", "");
        assert_eq!(subject, "Dialog push gateway: chat.example.org asks for a key");
        assert!(body.contains("Server: https://chat.example.org") && body.contains("Five friends.\nThanks"));
        assert!(body.contains("Contact: (none given)") && body.contains("/admin"));
    }

    #[test]
    fn windows_count() {
        let w = Mutex::new(VecDeque::new());
        let span = Duration::from_secs(60);
        assert!(allow(&w, 2, span) && allow(&w, 2, span) && !allow(&w, 2, span));
        // What is older than the span no longer counts.
        assert!(allow(&w, 1, Duration::ZERO) && allow(&w, 1, Duration::ZERO));
    }

    #[test]
    fn admin_token() {
        let p = Panel::for_test("the-operator's-long-token-0001");
        assert!(p.is_admin("the-operator's-long-token-0001"));
        assert!(!p.is_admin("the-operator's-long-token-0002") && !p.is_admin(""));
    }
}
