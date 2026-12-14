//! Load generator for the chat server: how many people can one server hold, and what gives
//! way first. It plays the part of many apps at the transport level only:
//!
//! 1. registers `--users` accounts (`POST /v1/accounts`, random key material of the right
//!    sizes: the server stores keys, it cannot check them);
//! 2. opens one delivery socket per account (`/v1/ws`) at `--connect-rate` per second and keeps
//!    them all open, answering pings and acknowledging what arrives;
//! 3. for `--duration` seconds sends `--send-rate` one-to-one messages per second between
//!    random pairs (`PUT /v1/messages/{account}`, opaque content of `--size` bytes), and
//!    measures the answer time of the send and the time until the message reaches the other
//!    account's socket;
//! 4. with `--overload-rate`: asks for that many messages per second for `--overload-duration`
//!    seconds (more than the server can take), to see how many it does take and how it
//!    answers the rest, then sends at the normal rate again for 10 seconds, to see whether it
//!    came back to its normal answer times;
//! 5. with `--reconnect`: closes every socket at once, as an outage does, sends one message
//!    for every two accounts while nobody is connected, then opens all the sockets again as
//!    fast as it can, and counts what comes back: every socket, and every message that the
//!    server accepted while its receiver was away.
//!
//! No end-to-end encryption happens here (the server never sees inside a message, so its work
//! is the same), and no pre-keys, groups, attachments, calls or pushes: those are other tests.
//!
//! The server must run with CHATAPP_DISABLE_RATE_LIMITS=true and
//! CHATAPP_REGISTRATION_POW_BITS=0 (every account comes from one address here), and with
//! CHATAPP_MAX_CONNECTIONS above `--users`. Never point this at a server people use: it fills
//! the database with accounts. scripts/load-test.sh starts a throwaway server and runs it.
//!
//! Prints one line of JSON at the end (and a readable summary on stderr).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rand::{Rng, RngCore};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::Message;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

struct Args {
    server: String,
    users: usize,
    register_concurrency: usize,
    connect_rate: u64,
    send_rate: u64,
    duration: u64,
    size: usize,
    overload_rate: u64,
    overload_duration: u64,
    reconnect: bool,
}

fn args() -> Args {
    let mut a = Args { server: String::new(), users: 1000, register_concurrency: 64, connect_rate: 500, send_rate: 200, duration: 30, size: 400, overload_rate: 0, overload_duration: 20, reconnect: false };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        if k == "--reconnect" {
            a.reconnect = true;
            continue;
        }
        let mut v = || it.next().unwrap_or_else(|| die(&format!("{k} needs a value")));
        let n = |s: String| s.parse::<u64>().unwrap_or_else(|_| die(&format!("not a number: {s}")));
        match k.as_str() {
            "--server" => a.server = v().trim_end_matches('/').to_string(),
            "--users" => a.users = n(v()) as usize,
            "--register-concurrency" => a.register_concurrency = n(v()) as usize,
            "--connect-rate" => a.connect_rate = n(v()),
            "--send-rate" => a.send_rate = n(v()),
            "--duration" => a.duration = n(v()),
            "--size" => a.size = n(v()) as usize,
            "--overload-rate" => a.overload_rate = n(v()),
            "--overload-duration" => a.overload_duration = n(v()),
            _ => die(&format!("unknown argument {k}")),
        }
    }
    if a.server.is_empty() || a.users < 2 || a.size < 8 || a.connect_rate == 0 || a.register_concurrency == 0 {
        die("usage: dialog-loadtest --server http://127.0.0.1:PORT [--users N] [--register-concurrency N] [--connect-rate N/s] [--send-rate N/s] [--duration S] [--size BYTES] [--overload-rate N/s] [--overload-duration S] [--reconnect]");
    }
    a
}

fn die(msg: &str) -> ! {
    eprintln!("dialog-loadtest: {msg}");
    std::process::exit(2);
}

struct User {
    account: String,
    device: i64,
    registration_id: i64,
    token: String,
}

/// Times in microseconds, and how many attempts failed.
#[derive(Default)]
struct Timing {
    micros: Mutex<Vec<u64>>,
    failed: AtomicU64,
    /// The failures by what the server answered (status code, or "no answer").
    answers: Mutex<std::collections::BTreeMap<String, u64>>,
}

impl Timing {
    fn add(&self, d: Duration) {
        self.micros.lock().unwrap().push(d.as_micros() as u64);
    }
    fn fail(&self, answer: String) {
        self.failed.fetch_add(1, Ordering::Relaxed);
        *self.answers.lock().unwrap().entry(answer).or_default() += 1;
    }
    fn ok(&self) -> u64 {
        self.micros.lock().unwrap().len() as u64
    }
    fn report(&self) -> Value {
        let mut v = self.micros.lock().unwrap().clone();
        v.sort_unstable();
        let at = |q: f64| v.get(((v.len() as f64 - 1.0) * q).round() as usize).map_or(0.0, |x| (*x as f64 / 100.0).round() / 10.0);
        json!({"ok": v.len(), "failed": self.failed.load(Ordering::Relaxed), "p50_ms": at(0.5), "p95_ms": at(0.95), "p99_ms": at(0.99), "max_ms": at(1.0), "failed_by_answer": *self.answers.lock().unwrap()})
    }
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    b
}

async fn register(http: &reqwest::Client, server: &str) -> Result<User, String> {
    let mut identity = random(33);
    identity[0] = 5;
    let registration_id = rand::rng().random_range(1..=16380);
    let body = json!({
        "kdf": {"alg": "argon2id", "salt": B64.encode(random(16)), "m": 65536, "t": 3, "p": 1},
        "auth_key": B64.encode(random(32)),
        "wrapped_account_key": B64.encode(random(60)),
        "identity_key": B64.encode(identity),
        "recovery_public_key": B64.encode(random(32)),
        "device": {"name": "load test", "platform": "cli", "registration_id": registration_id},
    });
    let r = http.post(format!("{server}/v1/accounts")).json(&body).send().await.map_err(|e| e.to_string())?;
    let status = r.status();
    let v: Value = r.json().await.map_err(|e| format!("{status}: {e}"))?;
    if !status.is_success() {
        return Err(format!("{status}: {v}"));
    }
    Ok(User {
        account: v["account_id"].as_str().unwrap_or_default().to_string(),
        device: v["device_id"].as_i64().unwrap_or(1),
        registration_id,
        token: v["token"].as_str().unwrap_or_default().to_string(),
    })
}

struct Sockets {
    open: AtomicU64,
    dropped: AtomicU64,
    connect: Timing,
    delivery: Timing,
    delivered: AtomicU64,
    /// Connections that could not be made and were tried again.
    retried: AtomicU64,
    stopping: AtomicBool,
    /// Set to true to have every socket close.
    close: tokio::sync::watch::Sender<bool>,
}

impl Sockets {
    fn new() -> Arc<Self> {
        Arc::new(Sockets {
            open: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            connect: Timing::default(),
            delivery: Timing::default(),
            delivered: AtomicU64::new(0),
            retried: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            close: tokio::sync::watch::channel(false).0,
        })
    }

    /// Until every one of `all` sockets is in service or has failed, or `limit` has passed.
    async fn settled(&self, all: u64, limit: Duration) {
        let until = Instant::now() + limit;
        while Instant::now() < until && self.open.load(Ordering::Relaxed) + self.connect.failed.load(Ordering::Relaxed) + self.dropped.load(Ordering::Relaxed) < all {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Opens the socket over a connection that is cut, not closed, when it is dropped: that is what
/// an outage looks like to the server, and it frees the local port at once (closed in good
/// order it stays reserved for half a minute, and one machine has about 16 000 of them).
async fn open(url: &str) -> Result<tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>, String> {
    let host = url.split("://").nth(1).and_then(|r| r.split('/').next()).ok_or("bad address")?;
    let tcp = tokio::net::TcpStream::connect(host).await.map_err(|e| format!("connect: {}", e.kind()))?;
    // (Deprecated in tokio for the waits it causes with a time above zero; zero does not wait.)
    #[allow(deprecated)]
    let _ = tcp.set_linger(Some(Duration::ZERO));
    let _ = tcp.set_nodelay(true);
    let (ws, _) = tokio_tungstenite::client_async(url, tcp).await.map_err(|e| match e {
        tokio_tungstenite::tungstenite::Error::Http(r) => format!("{}", r.status().as_u16()),
        e => format!("handshake: {e}"),
    })?;
    Ok(ws)
}

/// One account's delivery socket: open until the server or the test closes it.
///
/// `retries`: how many more times a connection that could not be made is tried, the way the
/// apps do (after 1, 2, 4... seconds, give or take a half).
async fn socket(url: String, start: Instant, s: Arc<Sockets>, retries: u32) {
    let began = Instant::now();
    let mut attempt = 0;
    let ws = loop {
        let failure = match tokio::time::timeout(Duration::from_secs(30), open(&url)).await {
            Ok(Ok(ws)) => break ws,
            Ok(Err(e)) => e,
            Err(_) => "no answer in 30 s".to_string(),
        };
        if attempt == retries {
            return s.connect.fail(failure);
        }
        s.retried.fetch_add(1, Ordering::Relaxed);
        let wait = (1u64 << attempt.min(4)) as f64 * rand::rng().random_range(0.5..1.5);
        tokio::time::sleep(Duration::from_secs_f64(wait)).await;
        attempt += 1;
    };
    let (mut tx, mut rx) = ws.split();
    let mut ready = false;
    let mut close = s.close.subscribe();
    loop {
        let m = tokio::select! {
            m = rx.next() => m,
            _ = close.changed() => break,
        };
        let Some(Ok(m)) = m else { break };
        let Message::Text(t) = m else { continue };
        let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else { continue };
        match v["type"].as_str() {
            // The queue was handed over: the socket is in service.
            Some("queue_empty") if !ready => {
                ready = true;
                s.connect.add(began.elapsed());
                s.open.fetch_add(1, Ordering::Relaxed);
            }
            Some("envelope") => {
                let e = &v["envelope"];
                // The content starts with when it was sent, in microseconds since `start`.
                if let Some(sent) = e["content"].as_str().and_then(|c| B64.decode(c).ok()).filter(|c| c.len() >= 8) {
                    let sent = u64::from_be_bytes(sent[..8].try_into().unwrap());
                    s.delivery.add(Duration::from_micros((start.elapsed().as_micros() as u64).saturating_sub(sent)));
                    s.delivered.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(id) = e["id"].as_str() {
                    let _ = tx.send(Message::Text(json!({"type": "ack", "id": id}).to_string().into())).await;
                }
            }
            _ => {}
        }
    }
    if ready {
        s.open.fetch_sub(1, Ordering::Relaxed);
        if !s.stopping.load(Ordering::Relaxed) {
            s.dropped.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        s.connect.fail("closed before it was in service".into());
    }
}

#[tokio::main]
async fn main() {
    let a = args();
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(2048)
        .timeout(Duration::from_secs(30))
        .build()
        .expect("http client");
    if http.get(format!("{}/healthz", a.server)).send().await.map(|r| !r.status().is_success()).unwrap_or(true) {
        die(&format!("{} does not answer /healthz", a.server));
    }
    let start = Instant::now();

    // --- 1. accounts -----------------------------------------------------------------------
    eprintln!("==> registering {} accounts ({} at a time)", a.users, a.register_concurrency);
    let reg = Arc::new(Timing::default());
    let gate = Arc::new(Semaphore::new(a.register_concurrency));
    let began = Instant::now();
    let mut tasks = Vec::with_capacity(a.users);
    for _ in 0..a.users {
        let (http, server, reg, gate) = (http.clone(), a.server.clone(), reg.clone(), gate.clone());
        tasks.push(tokio::spawn(async move {
            let _permit = gate.acquire().await.unwrap();
            let t = Instant::now();
            match register(&http, &server).await {
                Ok(u) => {
                    reg.add(t.elapsed());
                    Some(u)
                }
                Err(e) => {
                    if reg.failed.load(Ordering::Relaxed) == 0 {
                        eprintln!("    a registration failed: {e}");
                    }
                    reg.fail(e.split(':').next().unwrap_or_default().to_string());
                    None
                }
            }
        }));
    }
    let mut users = Vec::with_capacity(a.users);
    for t in tasks {
        if let Ok(Some(u)) = t.await {
            users.push(u);
        }
    }
    let register_seconds = began.elapsed().as_secs_f64();
    if users.len() < 2 {
        die("fewer than two accounts could be registered (is the proof-of-work off on this server?)");
    }
    let users = Arc::new(users);

    // --- 2. sockets ------------------------------------------------------------------------
    eprintln!("==> opening {} sockets ({} per second)", users.len(), a.connect_rate);
    let socks = Sockets::new();
    let ws_base = a.server.replacen("http", "ws", 1);
    let began = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_micros(1_000_000 / a.connect_rate));
    for u in users.iter() {
        tick.tick().await;
        tokio::spawn(socket(format!("{ws_base}/v1/ws?token={}", u.token), start, socks.clone(), 0));
    }
    let all = users.len() as u64;
    socks.settled(all, Duration::from_secs(60)).await;
    let connect_seconds = began.elapsed().as_secs_f64();
    let open_at_start = socks.open.load(Ordering::Relaxed);
    eprintln!("    {open_at_start} open, {} failed", socks.connect.failed.load(Ordering::Relaxed));

    // --- 3. messages -----------------------------------------------------------------------
    let ctx = Ctx { http: http.clone(), server: a.server.clone(), users: users.clone(), start, size: a.size };
    let normal = if a.send_rate > 0 && a.duration > 0 { Some(sends(&ctx, &socks, a.send_rate, a.duration).await) } else { None };

    // --- 4. more than it can take, then the normal rate again -------------------------------
    let mut overload = None;
    let mut after = None;
    if a.overload_rate > 0 && a.overload_duration > 0 {
        overload = Some(sends(&ctx, &socks, a.overload_rate, a.overload_duration).await);
        let healthy = http.get(format!("{}/healthz", a.server)).send().await.map(|r| r.status().is_success()).unwrap_or(false);
        eprintln!("    after it: the server {} /healthz", if healthy { "answers" } else { "DOES NOT ANSWER" });
        if a.send_rate > 0 {
            after = Some(sends(&ctx, &socks, a.send_rate, 10).await);
        }
    }
    let open_at_end = socks.open.load(Ordering::Relaxed);
    let dropped = socks.dropped.load(Ordering::Relaxed);

    // --- 5. everybody gone at once, and back at once ----------------------------------------
    let mut reconnect = Value::Null;
    if a.reconnect {
        eprintln!("==> closing every socket");
        socks.stopping.store(true, Ordering::Relaxed);
        let _ = socks.close.send(true);
        for _ in 0..200 {
            if socks.open.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The server notices the closed sockets a moment later.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let n = (users.len() / 2).max(1) as u64;
        eprintln!("==> {n} messages while nobody is connected");
        let away = Arc::new(Timing::default());
        let gate = Arc::new(Semaphore::new(256));
        let mut tasks = Vec::new();
        for _ in 0..n {
            let (ctx, away, permit) = (ctx.clone(), away.clone(), gate.clone().acquire_owned().await.unwrap());
            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                send_one(&ctx, &away).await;
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let stored = away.ok();
        eprintln!("==> opening {} sockets at once", users.len());
        let back = Sockets::new();
        let began = Instant::now();
        for u in users.iter() {
            tokio::spawn(socket(format!("{ws_base}/v1/ws?token={}", u.token), start, back.clone(), 6));
        }
        back.settled(all, Duration::from_secs(120)).await;
        let sockets_seconds = began.elapsed().as_secs_f64();
        for _ in 0..300 {
            if back.delivered.load(Ordering::Relaxed) >= stored {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let got = back.delivered.load(Ordering::Relaxed);
        eprintln!("    {} open again after {sockets_seconds:.1} s, {} failed; {got} of {stored} stored messages arrived", back.open.load(Ordering::Relaxed), back.connect.failed.load(Ordering::Relaxed));
        reconnect = json!({
            "sockets": all,
            "open_again": back.open.load(Ordering::Relaxed),
            "connections_tried_again": back.retried.load(Ordering::Relaxed),
            "connect": back.connect.report(),
            "seconds_until_all_open": (sockets_seconds * 10.0).round() / 10.0,
            "seconds_until_all_delivered": (began.elapsed().as_secs_f64() * 10.0).round() / 10.0,
            "sent_while_away": n,
            "accepted_while_away": stored,
            "send_while_away": away.report(),
            "delivered_after": got,
            // Still kept by the server for receivers that are not connected, if any are not.
            "not_delivered": stored.saturating_sub(got),
        });
        back.stopping.store(true, Ordering::Relaxed);
    }
    socks.stopping.store(true, Ordering::Relaxed);

    let phase = |p: &Option<Phase>| p.as_ref().map_or(Value::Null, Phase::report);
    let out = json!({
        "users": a.users,
        "registered": users.len(),
        "register": reg.report(),
        "registrations_per_second": (users.len() as f64 / register_seconds).round(),
        "connect": socks.connect.report(),
        "connect_seconds": (connect_seconds * 10.0).round() / 10.0,
        "sockets_open_before_messages": open_at_start,
        "sockets_open_at_end": open_at_end,
        "sockets_dropped": dropped,
        "messages": phase(&normal),
        "overload": phase(&overload),
        "after_overload": phase(&after),
        "reconnect": reconnect,
    });
    eprintln!("==> done");
    println!("{out}");
}

#[derive(Clone)]
struct Ctx {
    http: reqwest::Client,
    server: String,
    users: Arc<Vec<User>>,
    start: Instant,
    size: usize,
}

/// One message from a random account to another; its answer time, or how it failed, in `t`.
async fn send_one(c: &Ctx, t: &Timing) {
    let (from, to) = {
        let mut r = rand::rng();
        let from = r.random_range(0..c.users.len());
        let mut to = r.random_range(0..c.users.len() - 1);
        if to >= from {
            to += 1;
        }
        (&c.users[from], &c.users[to])
    };
    let mut content = random(c.size);
    content[..8].copy_from_slice(&(c.start.elapsed().as_micros() as u64).to_be_bytes());
    let body = json!({
        "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64,
        "messages": [{"device_id": to.device, "registration_id": to.registration_id, "type": 2, "content": B64.encode(content)}],
    });
    let began = Instant::now();
    match c.http.put(format!("{}/v1/messages/{}", c.server, to.account)).bearer_auth(&from.token).json(&body).send().await {
        Ok(r) if r.status().is_success() => t.add(began.elapsed()),
        Ok(r) => t.fail(r.status().as_u16().to_string()),
        Err(_) => t.fail("no answer".into()),
    }
}

/// What a stretch of messages at one rate came to.
struct Phase {
    rate: u64,
    seconds: u64,
    started: u64,
    not_started: u64,
    send: Arc<Timing>,
    delivery: Timing,
    delivered: u64,
}

impl Phase {
    fn report(&self) -> Value {
        let accepted = self.send.ok();
        json!({
            "rate_asked": self.rate,
            "seconds": self.seconds,
            "sends_started": self.started,
            "sends_not_started_server_behind": self.not_started,
            "send": self.send.report(),
            "accepted_per_second": (accepted as f64 / self.seconds as f64).round(),
            "delivered": self.delivered,
            "not_delivered": accepted.saturating_sub(self.delivered),
            "delivery": self.delivery.report(),
        })
    }
}

/// Sends `rate` messages per second for `seconds`, then waits for what is under way.
async fn sends(c: &Ctx, socks: &Arc<Sockets>, rate: u64, seconds: u64) -> Phase {
    eprintln!("==> {rate} messages per second for {seconds} s");
    let delivered_before = socks.delivered.load(Ordering::Relaxed);
    let timings_before = socks.delivery.micros.lock().unwrap().len();
    let send = Arc::new(Timing::default());
    let (mut started, mut not_started) = (0u64, 0u64);
    // No more than this many sends wait for their answer at once: beyond it the server is
    // not keeping up, and the sends that could not start are counted apart.
    const IN_FLIGHT: u32 = 4096;
    let in_flight = Arc::new(Semaphore::new(IN_FLIGHT as usize));
    let began = Instant::now();
    let until = began + Duration::from_secs(seconds);
    let mut due = 0u64;
    while Instant::now() < until {
        // Everything that is due by now (a timer per message cannot tick fast enough).
        let target = (began.elapsed().as_secs_f64() * rate as f64) as u64;
        while due < target {
            due += 1;
            let Ok(permit) = in_flight.clone().try_acquire_owned() else {
                not_started += 1;
                continue;
            };
            started += 1;
            let (c, send) = (c.clone(), send.clone());
            tokio::spawn(async move {
                let _permit = permit;
                send_one(&c, &send).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // The sends under way, then what is still on its way to the sockets.
    let _ = tokio::time::timeout(Duration::from_secs(35), in_flight.acquire_many(IN_FLIGHT)).await;
    let accepted = send.ok();
    for _ in 0..300 {
        if socks.delivered.load(Ordering::Relaxed) - delivered_before >= accepted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let delivery = Timing::default();
    delivery.micros.lock().unwrap().extend_from_slice(&socks.delivery.micros.lock().unwrap()[timings_before..]);
    let failed = send.failed.load(Ordering::Relaxed);
    if failed > 0 {
        eprintln!("    {failed} sends failed: {:?}", send.answers.lock().unwrap());
    }
    Phase { rate, seconds, started, not_started, send, delivery, delivered: socks.delivered.load(Ordering::Relaxed) - delivered_before }
}
