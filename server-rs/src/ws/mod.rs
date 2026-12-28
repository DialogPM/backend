//! WebSocket delivery hub: one socket per device, queued envelope delivery, real-time pushes,
//! events and presence. Process-local (horizontal scaling would need a pub/sub bus).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
use std::panic::AssertUnwindSafe;

use futures_util::{FutureExt, SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::MySqlPool;
use tokio::sync::{mpsc, Notify};
use tracing::{debug, warn};

use crate::db::{placeholders, RowExt};
use crate::ids;
use crate::ratelimit::{LocalBucket, Rule};

/// Another socket of the same device connected.
pub const STATUS_REPLACED: u16 = 4000;
/// Device unlinked or account deleted.
pub const STATUS_DEVICE_REMOVED: u16 = 4001;
pub const STATUS_GOING_AWAY: u16 = 1001;
pub const STATUS_INTERNAL: u16 = 1011;

const SEND_BUFFER: usize = 1024;
/// Bytes of frames waiting for one socket: a frame may hold a message of hundreds of KB, so their
/// number alone bounds little. Beyond it the buffer counts as full.
const SEND_BUFFER_BYTES: usize = 8 << 20;
const DRAIN_BATCH: i64 = 200;
const MAX_SUBSCRIPTIONS: usize = 1000;
const MAX_INBOUND_FRAME: usize = 256 << 10;
const MAX_SENT_IDS_TRACKED: usize = 100_000;
const CLOSE_HANDSHAKE_WAIT: Duration = Duration::from_secs(5);
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// Ping every 30 s + 45 s without pong = dead after 75 s.
const PONG_TIMEOUT: Duration = Duration::from_secs(45);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Inbound frames per connection: 500 per second sustained, bursts of 5000 (a client acks
/// every envelope it receives, so a reconnect after a while offline means a burst of acks; the
/// queue holds up to 10 000 per device). Beyond it the reader slows down (the socket is read
/// later) instead of dropping frames: an ack that was dropped would make the envelope come
/// again at the next reconnect. Frames are handled one at a time, so a connection never has
/// more than one database query of its own in flight.
const INBOUND_FRAMES: Rule = Rule::new(5000, Duration::from_secs(10));
/// presence_subscribe frames per connection (each checks up to MAX_SUBSCRIPTIONS access keys
/// in the database): 10 at once, then one per 6 s. Each frame replaces the previous
/// subscription, so beyond it only the latest is kept and applied when the budget allows.
const PRESENCE_SUBSCRIBES: Rule = Rule::new(10, Duration::from_secs(60));

enum OutMsg {
    Data {
        text: String,
        envelope_id: Option<String>,
    },
}

impl OutMsg {
    fn len(&self) -> usize {
        let OutMsg::Data { text, .. } = self;
        text.len()
    }
}

/// Handle to one device socket, shared with the hub.
#[derive(Clone)]
struct ConnHandle {
    id: u64,
    account: String,
    device: i64,
    /// Hash of the token the socket was opened with.
    token_hash: Arc<Vec<u8>>,
    /// The user is at this device (not idle, app in the foreground). An account shows online
    /// only while one of its connected devices is active.
    active: Arc<AtomicBool>,
    tx: mpsc::Sender<OutMsg>,
    /// Bytes of the frames in `tx`.
    buffered: Arc<AtomicUsize>,
    resync: Arc<Notify>,
    closing: Arc<CloseSignal>,
}

#[derive(Default)]
struct CloseSignal {
    requested: AtomicBool,
    reason: Mutex<Option<(u16, String)>>,
    /// One last frame to write before the close (the event that says why).
    last: Mutex<Option<String>>,
    notify: Notify,
}

impl ConnHandle {
    /// Queues a frame without blocking. When the buffer is full, stored envelopes are
    /// recovered by re-reading the queue from the database; other frames are dropped.
    fn enqueue(&self, m: OutMsg) {
        let len = m.len();
        // A frame larger than the whole allowance still goes when nothing else waits.
        let before = self.buffered.fetch_add(len, Ordering::SeqCst);
        let sent = if before > 0 && before + len > SEND_BUFFER_BYTES {
            Err(mpsc::error::TrySendError::Full(m))
        } else {
            self.tx.try_send(m)
        };
        match sent {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(m)) | Err(mpsc::error::TrySendError::Closed(m)) => {
                self.buffered.fetch_sub(len, Ordering::SeqCst);
                match m {
                    OutMsg::Data {
                        envelope_id: Some(_),
                        ..
                    } => self.resync.notify_one(),
                    _ => {}
                }
            }
        }
    }

    /// Asks the writer to close the socket with `code` (first request wins). The frames still
    /// waiting in the buffer are not written.
    fn request_close(&self, code: u16, reason: String) {
        self.request_close_after(None, code, reason);
    }

    /// Like `request_close`, with one frame (`last`) written right before the close.
    fn request_close_after(&self, last: Option<String>, code: u16, reason: String) {
        // The reason is stored under its lock before the flag is seen set by the writer.
        {
            let mut slot = self.closing.reason.lock().unwrap();
            if !self.closing.requested.load(Ordering::SeqCst) {
                *slot = Some((code, reason));
                *self.closing.last.lock().unwrap() = last;
                self.closing.requested.store(true, Ordering::SeqCst);
            }
        }
        self.closing.notify.notify_waiters();
        self.closing.notify.notify_one();
    }
}

#[derive(Default)]
struct HubState {
    closed: bool,
    conns: HashMap<(String, i64), ConnHandle>,
    account_conns: HashMap<String, HashMap<i64, ConnHandle>>,
    /// target account -> subscribed connection ids
    subscribers: HashMap<String, HashSet<u64>>,
    /// connection id -> (handle, subscribed targets)
    subs_of: HashMap<u64, (ConnHandle, HashSet<String>)>,
    /// last-seen privacy of connected accounts
    privacy_nobody: HashMap<String, bool>,
    /// privacy of each connection's own account (as known to the conn)
    active: usize,
}

pub struct Hub {
    db: MySqlPool,
    state: Mutex<HubState>,
    next_id: AtomicU64,
    all_closed: Notify,
}

fn presence_frame(account: &str, online: bool, last_seen: Option<i64>, hidden: bool) -> String {
    let (online, last_seen) = if hidden {
        (false, None)
    } else {
        (online, last_seen)
    };
    json!({"type": "presence", "account_id": account, "online": online, "last_seen": last_seen})
        .to_string()
}

fn envelope_frame(env_json: &str) -> String {
    format!(r#"{{"type":"envelope","envelope":{env_json}}}"#)
}

fn event_frame(event: &Value) -> String {
    json!({"type": "event", "event": event}).to_string()
}

impl Hub {
    pub fn new(db: MySqlPool) -> Arc<Hub> {
        Arc::new(Hub {
            db,
            state: Mutex::new(HubState::default()),
            next_id: AtomicU64::new(1),
            all_closed: Notify::new(),
        })
    }

    /// Whether the account shows online: one of its connected devices is active.
    fn online_locked(st: &HubState, account: &str) -> bool {
        st.account_conns
            .get(account)
            .is_some_and(|d| d.values().any(|h| h.active.load(Ordering::Relaxed)))
    }

    /// Presence frames for all subscribers of `account` (computed under the lock).
    fn presence_change_locked(
        st: &HubState,
        account: &str,
        online: bool,
        last_seen: Option<i64>,
    ) -> Vec<(ConnHandle, String)> {
        let Some(subs) = st.subscribers.get(account) else {
            return Vec::new();
        };
        let last_seen = if online {
            Some(crate::now_millis())
        } else {
            last_seen
        };
        let target_hidden = st.privacy_nobody.get(account).copied().unwrap_or(false);
        subs.iter()
            .filter_map(|id| st.subs_of.get(id))
            .map(|(h, _)| {
                let hidden =
                    target_hidden || st.privacy_nobody.get(&h.account).copied().unwrap_or(false);
                (
                    h.clone(),
                    presence_frame(account, online, last_seen, hidden),
                )
            })
            .collect()
    }

    fn deliver(frames: Vec<(ConnHandle, String)>) {
        for (h, f) in frames {
            h.enqueue(OutMsg::Data {
                text: f,
                envelope_id: None,
            });
        }
    }

    /// Adds the socket, replacing (and closing) a previous socket of the same device.
    fn register(&self, h: &ConnHandle, privacy_nobody: bool) -> bool {
        let (old, notify) = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return false;
            }
            let was_online = Self::online_locked(&st, &h.account);
            let old = st.conns.insert((h.account.clone(), h.device), h.clone());
            st.account_conns.entry(h.account.clone()).or_default().insert(h.device, h.clone());
            let came_online = !was_online && Self::online_locked(&st, &h.account);
            st.privacy_nobody.insert(h.account.clone(), privacy_nobody);
            st.subs_of.insert(h.id, (h.clone(), HashSet::new()));
            st.active += 1;
            crate::metrics::connections(st.conns.len());
            let notify = if came_online {
                Self::presence_change_locked(&st, &h.account, true, None)
            } else {
                Vec::new()
            };
            (old, notify)
        };
        if let Some(old) = old {
            old.request_close(STATUS_REPLACED, "replaced by a new connection".into());
        }
        Self::deliver(notify);
        true
    }

    /// The device reports whether the user is at it (`presence_state` frame). When the last
    /// active device goes away, subscribers see the account offline, last seen `since` (when the
    /// user went idle, at most an hour back).
    async fn set_active(&self, h: &ConnHandle, active: bool, since: Option<i64>) {
        let now = crate::now_millis();
        let since = since.map_or(now, |s| s.clamp(now - 3_600_000, now));
        let (went_away, notify) = {
            let st = self.state.lock().unwrap();
            if st.conns.get(&(h.account.clone(), h.device)).map(|c| c.id) != Some(h.id) {
                return;
            }
            let was = Self::online_locked(&st, &h.account);
            h.active.store(active, Ordering::Relaxed);
            let is = Self::online_locked(&st, &h.account);
            match (was, is) {
                (false, true) => (false, Self::presence_change_locked(&st, &h.account, true, None)),
                (true, false) => (true, Self::presence_change_locked(&st, &h.account, false, Some(since))),
                _ => (false, Vec::new()),
            }
        };
        Self::deliver(notify);
        if went_away {
            if let Err(e) = sqlx::query!("UPDATE accounts SET last_seen_at = ? WHERE id = ?", since, &h.account)
                .execute(&self.db)
                .await
            {
                warn!(error = %e, "set last seen failed");
            }
        }
    }

    /// Removes the socket if it is still the active one of its device.
    async fn unregister(&self, h: &ConnHandle) {
        let now = crate::now_millis();
        let (went_offline, notify) = {
            let mut st = self.state.lock().unwrap();
            let was_online = Self::online_locked(&st, &h.account);
            if let Some((_, targets)) = st.subs_of.remove(&h.id) {
                for t in targets {
                    if let Some(set) = st.subscribers.get_mut(&t) {
                        set.remove(&h.id);
                        if set.is_empty() {
                            st.subscribers.remove(&t);
                        }
                    }
                }
            }
            let key = (h.account.clone(), h.device);
            let mut disconnected = false;
            if st.conns.get(&key).map(|c| c.id) == Some(h.id) {
                st.conns.remove(&key);
                crate::metrics::connections(st.conns.len());
                if let Some(devs) = st.account_conns.get_mut(&h.account) {
                    devs.remove(&h.device);
                    if devs.is_empty() {
                        st.account_conns.remove(&h.account);
                        disconnected = true;
                    }
                }
            }
            // An account that was already away (idle) keeps the last seen of when it went away.
            let went_offline = was_online && !Self::online_locked(&st, &h.account);
            let notify = if went_offline {
                Self::presence_change_locked(&st, &h.account, false, Some(now))
            } else {
                Vec::new()
            };
            if disconnected {
                st.privacy_nobody.remove(&h.account);
            }
            st.active -= 1;
            if st.active == 0 {
                self.all_closed.notify_waiters();
            }
            (went_offline, notify)
        };
        if let Err(e) = sqlx::query!(
            "UPDATE devices SET last_seen_at = ? WHERE account_id = ? AND device_id = ?",
            now,
            &h.account,
            h.device
        )
        .execute(&self.db)
        .await
        {
            warn!(error = %e, "touch device failed");
        }
        // A socket that stayed open for days: the account was active until now.
        crate::auth::touch_account(&self.db, &h.account, now).await;
        if went_offline {
            if let Err(e) = sqlx::query!("UPDATE accounts SET last_seen_at = ? WHERE id = ?", now, &h.account)
                .execute(&self.db)
                .await
            {
                warn!(error = %e, "set last seen failed");
            }
        }
        Self::deliver(notify);
    }

    async fn presence_records(
        &self,
        accounts: &[String],
    ) -> Result<HashMap<String, (bool, Option<i64>)>, sqlx::Error> {
        let mut out = HashMap::new();
        for part in accounts.chunks(500) {
            let sql = format!(
                "SELECT id, privacy_last_seen, last_seen_at FROM accounts WHERE id IN ({})",
                placeholders(part.len())
            );
            let mut q = sqlx::query(&sql);
            for a in part {
                q = q.bind(a);
            }
            for r in q.fetch_all(&self.db).await? {
                out.insert(
                    r.string("id"),
                    (
                        r.string("privacy_last_seen") == "nobody",
                        r.opt_i64("last_seen_at"),
                    ),
                );
            }
        }
        Ok(out)
    }

    /// The requested accounts whose access key was presented correctly (in request order).
    async fn authorized_targets(
        &self,
        requested: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<String>, sqlx::Error> {
        let mut stored: HashMap<String, Option<Vec<u8>>> = HashMap::new();
        for part in requested.chunks(500) {
            let sql = format!(
                "SELECT id, unidentified_access_key FROM accounts WHERE id IN ({})",
                placeholders(part.len())
            );
            let mut q = sqlx::query(&sql);
            for (a, _) in part {
                q = q.bind(a);
            }
            for r in q.fetch_all(&self.db).await? {
                stored.insert(r.string("id"), r.opt_bytes("unidentified_access_key"));
            }
        }
        Ok(requested
            .into_iter()
            .filter(|(id, key)| access_key_matches(stored.get(id).and_then(|k| k.as_deref()), key))
            .map(|(id, _)| id)
            .collect())
    }

    /// Replaces the presence subscriptions of the socket and sends the current presence of
    /// every subscribed (existing) account.
    async fn subscribe(&self, h: &ConnHandle, targets: Vec<String>) {
        let records = match self.presence_records(&targets).await {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "presence lookup failed");
                return;
            }
        };
        let frames = {
            let mut st = self.state.lock().unwrap();
            if st.conns.get(&(h.account.clone(), h.device)).map(|c| c.id) != Some(h.id) {
                return;
            }
            let old: HashSet<String> = st
                .subs_of
                .get(&h.id)
                .map(|(_, t)| t.clone())
                .unwrap_or_default();
            for t in old {
                if let Some(set) = st.subscribers.get_mut(&t) {
                    set.remove(&h.id);
                    if set.is_empty() {
                        st.subscribers.remove(&t);
                    }
                }
            }
            let now = crate::now_millis();
            let self_hidden = st.privacy_nobody.get(&h.account).copied().unwrap_or(false);
            let mut new_subs = HashSet::new();
            let mut frames = Vec::new();
            for t in targets {
                let Some((rec_nobody, rec_last_seen)) = records.get(&t) else {
                    continue;
                };
                new_subs.insert(t.clone());
                st.subscribers.entry(t.clone()).or_default().insert(h.id);
                let online = Self::online_locked(&st, &t);
                let target_hidden = if st.account_conns.contains_key(&t) {
                    st.privacy_nobody.get(&t).copied().unwrap_or(false)
                } else {
                    *rec_nobody
                };
                let last_seen = if online { Some(now) } else { *rec_last_seen };
                frames.push(presence_frame(
                    &t,
                    online,
                    last_seen,
                    target_hidden || self_hidden,
                ));
            }
            if let Some(entry) = st.subs_of.get_mut(&h.id) {
                entry.1 = new_subs;
            }
            frames
        };
        for f in frames {
            h.enqueue(OutMsg::Data {
                text: f,
                envelope_id: None,
            });
        }
    }

    /// Ends every presence subscription to `account` (its access key changed): each
    /// subscriber gets a last "offline, unknown" frame and no further updates.
    pub fn revoke_presence_subscribers(&self, account: &str) {
        let frames = {
            let mut st = self.state.lock().unwrap();
            let Some(subs) = st.subscribers.remove(account) else {
                return;
            };
            let mut frames = Vec::new();
            for id in subs {
                if let Some((h, targets)) = st.subs_of.get_mut(&id) {
                    targets.remove(account);
                    frames.push((h.clone(), presence_frame(account, false, None, true)));
                }
            }
            frames
        };
        Self::deliver(frames);
    }

    /// Updates the cached last-seen privacy of a connected account and re-sends presence
    /// where visibility may have changed.
    pub async fn set_privacy(&self, account: &str, nobody: bool) {
        let (notify, resub) = {
            let mut st = self.state.lock().unwrap();
            let Some(devs) = st.account_conns.get(account) else {
                return;
            };
            if devs.is_empty() {
                return;
            }
            let handles: Vec<ConnHandle> = devs.values().cloned().collect();
            st.privacy_nobody.insert(account.to_string(), nobody);
            let notify = if Self::online_locked(&st, account) {
                Self::presence_change_locked(&st, account, true, None)
            } else {
                Vec::new()
            };
            let resub: Vec<(ConnHandle, Vec<String>)> = handles
                .into_iter()
                .map(|h| {
                    let t = st
                        .subs_of
                        .get(&h.id)
                        .map(|(_, t)| t.iter().cloned().collect())
                        .unwrap_or_default();
                    (h, t)
                })
                .collect();
            (notify, resub)
        };
        Self::deliver(notify);
        for (h, targets) in resub {
            self.subscribe(&h, targets).await;
        }
    }

    fn get(&self, account: &str, device: i64) -> Option<ConnHandle> {
        self.state
            .lock()
            .unwrap()
            .conns
            .get(&(account.to_string(), device))
            .cloned()
    }

    fn account_sockets(&self, account: &str) -> Vec<ConnHandle> {
        self.state
            .lock()
            .unwrap()
            .account_conns
            .get(account)
            .map(|d| d.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Pushes a stored envelope (JSON object) if the device is connected; it stays queued
    /// until acknowledged. Returns whether a socket was found.
    pub fn send_envelope(&self, account: &str, device: i64, id: &str, envelope_json: &str) -> bool {
        match self.get(account, device) {
            Some(h) => {
                h.enqueue(OutMsg::Data {
                    text: envelope_frame(envelope_json),
                    envelope_id: Some(id.to_string()),
                });
                true
            }
            None => false,
        }
    }

    /// Pushes a non-stored envelope (online=true messages) if the device is connected.
    pub fn send_ephemeral(&self, account: &str, device: i64, envelope_json: &str) -> bool {
        match self.get(account, device) {
            Some(h) => {
                h.enqueue(OutMsg::Data {
                    text: envelope_frame(envelope_json),
                    envelope_id: None,
                });
                true
            }
            None => false,
        }
    }

    pub fn is_connected(&self, account: &str, device: i64) -> bool {
        self.get(account, device).is_some()
    }

    /// Pushes `{"type":"event","event":event}` to all connected devices of the account
    /// except `except_device` (0 = none).
    pub fn send_event(&self, account: &str, except_device: i64, event: &Value) {
        let frame = event_frame(event);
        for h in self.account_sockets(account) {
            if h.device != except_device {
                h.enqueue(OutMsg::Data {
                    text: frame.clone(),
                    envelope_id: None,
                });
            }
        }
    }

    /// Pushes an event to every connected device (an operator notice for everyone).
    pub fn broadcast_event(&self, event: &Value) {
        let frame = event_frame(event);
        let all: Vec<ConnHandle> = self.state.lock().unwrap().account_conns.values().flat_map(|d| d.values().cloned()).collect();
        for h in all {
            h.enqueue(OutMsg::Data { text: frame.clone(), envelope_id: None });
        }
    }

    pub fn send_device_event(&self, account: &str, device: i64, event: &Value) {
        if let Some(h) = self.get(account, device) {
            h.enqueue(OutMsg::Data {
                text: event_frame(event),
                envelope_id: None,
            });
        }
    }

    /// Closes the socket of a removed device at once: what is still buffered for it (up to
    /// `SEND_BUFFER` frames) and the rest of its queue are not written to a device that no
    /// longer belongs to the account.
    pub fn close_device(&self, account: &str, device: i64, reason: &str) {
        if let Some(h) = self.get(account, device) {
            h.request_close(STATUS_DEVICE_REMOVED, reason.into());
        }
    }

    /// Writes `event` on every socket of the account and closes them, ahead of what is buffered.
    pub fn close_account(&self, account: &str, event: &Value, reason: &str) {
        let frame = event_frame(event);
        // Not through the buffer: behind up to `SEND_BUFFER` frames the close would come late,
        // or not at all on a socket that reads slowly.
        for h in self.account_sockets(account) {
            h.request_close_after(Some(frame.clone()), STATUS_DEVICE_REMOVED, reason.into());
        }
    }

    /// Closes the sockets of the account whose token is no longer the one of their device.
    /// Called after a change that replaced the account's devices was committed: a socket that
    /// registered while that change was still in its transaction was authorized by the old
    /// rows, and `close_device` ran before it existed.
    pub async fn close_unauthorized(&self, account: &str) {
        for h in self.account_sockets(account) {
            if !still_authorized(&self.db, &h.account, h.device, &h.token_hash).await {
                h.request_close(STATUS_DEVICE_REMOVED, "device removed".into());
            }
        }
    }

    /// Open WebSockets (admin overview).
    pub fn online_count(&self) -> usize {
        self.state.lock().unwrap().conns.len()
    }

    pub fn connected_devices(&self, account: &str) -> Vec<i64> {
        self.account_sockets(account)
            .iter()
            .map(|h| h.device)
            .collect()
    }

    /// Closes all sockets with "going away" and waits (up to `timeout`) for them to finish.
    pub async fn shutdown(&self, timeout: Duration) {
        let (all, waiter) = {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            let all: Vec<ConnHandle> = st.conns.values().cloned().collect();
            let waiter = (st.active > 0).then(|| self.all_closed.notified());
            (all, waiter)
        };
        for h in all {
            h.request_close(STATUS_GOING_AWAY, "server shutting down".into());
        }
        if let Some(w) = waiter {
            let _ = tokio::time::timeout(timeout, w).await;
        }
    }

    /// Runs an upgraded socket of an authenticated device until it closes.
    pub async fn serve(
        self: Arc<Self>,
        socket: WebSocket,
        account: String,
        device: i64,
        token_hash: Vec<u8>,
        privacy_nobody: bool,
        active: bool,
    ) {
        let (tx, rx) = mpsc::channel(SEND_BUFFER);
        let h = ConnHandle {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            account,
            device,
            token_hash: Arc::new(token_hash),
            active: Arc::new(AtomicBool::new(active)),
            tx,
            buffered: Arc::new(AtomicUsize::new(0)),
            resync: Arc::new(Notify::new()),
            closing: Arc::new(CloseSignal::default()),
        };
        let (mut sink, mut stream) = socket.split();
        if !self.register(&h, privacy_nobody) {
            let _ = sink
                .send(Message::Close(Some(CloseFrame {
                    code: STATUS_GOING_AWAY,
                    reason: "server shutting down".into(),
                })))
                .await;
            return;
        }
        // The token was checked before the upgrade. A device removed in between was not yet in
        // the hub when its sockets were closed, so it is checked again now that it is: from here
        // on `close_device` and `close_account` find this socket.
        if !still_authorized(&self.db, &h.account, h.device, &h.token_hash).await {
            h.request_close(STATUS_DEVICE_REMOVED, "device removed".into());
        }
        // Always unregister, even if the connection task panics (Go: defer unregister).
        let run = AssertUnwindSafe(self.clone().run_conn(h.clone(), sink, stream, rx)).catch_unwind();
        if run.await.is_err() {
            tracing::error!(account = %h.account, device = h.device, "panic in websocket connection");
            h.request_close(STATUS_INTERNAL, String::new());
        }
        self.unregister(&h).await;
    }

    async fn run_conn(
        self: Arc<Self>,
        h: ConnHandle,
        sink: Sink,
        mut stream: futures_util::stream::SplitStream<WebSocket>,
        rx: mpsc::Receiver<OutMsg>,
    ) {
        let last_pong = Arc::new(AtomicI64::new(crate::now_millis()));
        let mut writer = tokio::spawn(writer_loop(self.clone(), h.clone(), sink, rx, last_pong.clone()));
        let mut frames = LocalBucket::new(INBOUND_FRAMES);
        let mut subscribes = LocalBucket::new(PRESENCE_SUBSCRIBES);
        // The latest presence_subscribe over budget, and when the budget allows it.
        let mut deferred: Option<(Vec<Value>, tokio::time::Instant)> = None;
        // Reader: stops on close/error, or when the writer finished (socket closing).
        loop {
            let deferred_at = deferred.as_ref().map(|(_, at)| *at);
            tokio::select! {
                _ = sleep_until_opt(deferred_at) => {
                    if let Some((subs, at)) = deferred.take() {
                        match subscribes.take(1) {
                            Ok(()) => self.presence_subscribe(&h, subs).await,
                            Err(wait) => deferred = Some((subs, at.max(tokio::time::Instant::now()) + wait)),
                        }
                    }
                }
                msg = stream.next() => {
                    let msg = match msg {
                        Some(Ok(m)) => m,
                        Some(Err(e)) => {
                            // Frames above the read limit close with 1009, like Go.
                            let text = e.to_string();
                            if text.contains("too long") || text.contains("Space limit") {
                                h.request_close(1009, "message too big".into());
                                let _ = tokio::time::timeout(CLOSE_HANDSHAKE_WAIT, &mut writer).await;
                                writer.abort();
                                return;
                            }
                            break;
                        }
                        None => break,
                    };
                    match msg {
                        Message::Text(t) => {
                            while let Err(wait) = frames.take(1) {
                                tokio::time::sleep(wait).await;
                            }
                            let Some(m) = parse_inbound(t.as_str()) else { continue };
                            if m.kind == "presence_subscribe" {
                                if let Some(d) = deferred.as_mut() {
                                    // Replaces the waiting one; applied at the same time.
                                    d.0 = m.subscriptions;
                                } else {
                                    match subscribes.take(1) {
                                        Ok(()) => self.presence_subscribe(&h, m.subscriptions).await,
                                        Err(wait) => deferred = Some((m.subscriptions, tokio::time::Instant::now() + wait)),
                                    }
                                }
                                continue;
                            }
                            self.handle_inbound(&h, m).await;
                        }
                        Message::Pong(_) => last_pong.store(crate::now_millis(), Ordering::Relaxed),
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                _ = &mut writer => {
                    // The writer sent a close frame or failed: give the peer a moment to
                    // answer the close handshake, then drop the connection.
                    let _ = tokio::time::timeout(CLOSE_HANDSHAKE_WAIT, async {
                        while let Some(Ok(m)) = stream.next().await {
                            if matches!(m, Message::Close(_)) { break; }
                        }
                    }).await;
                    return;
                }
            }
        }
        h.request_close(1000, String::new());
        let _ = tokio::time::timeout(CLOSE_HANDSHAKE_WAIT, &mut writer).await;
        writer.abort();
    }

    /// Replaces the socket's presence subscriptions with those whose access key is right.
    async fn presence_subscribe(&self, h: &ConnHandle, subscriptions: Vec<Value>) {
        let targets = match self.authorized_targets(parse_subscriptions(subscriptions)).await {
            Ok(t) => t,
            Err(e) => {
                warn!(error = %e, "presence access check failed");
                return;
            }
        };
        self.subscribe(h, targets).await;
    }

    /// Frames other than presence_subscribe (handled by the reader, see run_conn).
    async fn handle_inbound(&self, h: &ConnHandle, m: Inbound) {
        match m.kind.as_str() {
            "ack" => {
                let Some(id) = ids::normalize_uuid(&m.id) else {
                    return;
                };
                if let Err(e) = sqlx::query!(
                    "DELETE FROM envelopes WHERE id = ? AND account_id = ? AND device_id = ?",
                    &id,
                    &h.account,
                    h.device
                )
                .execute(&self.db)
                .await
                {
                    warn!(error = %e, "websocket ack failed");
                }
            }
            "presence_subscribe" => self.presence_subscribe(h, m.subscriptions).await,
            "presence_state" => {
                if let Some(active) = m.active {
                    self.set_active(h, active, m.since).await;
                }
            }
            "ping" => h.enqueue(OutMsg::Data {
                text: r#"{"type":"pong"}"#.into(),
                envelope_id: None,
            }),
            _ => {}
        }
    }
}

/// A frame from the client.
#[derive(Deserialize)]
struct Inbound {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    id: String,
    /// presence_subscribe: `{"account_id", "access_key"}` objects (see
    /// `parse_subscriptions`); anything malformed is skipped.
    #[serde(default)]
    subscriptions: Vec<Value>,
    /// presence_state: whether the user is at this device, and since when not.
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    since: Option<i64>,
}

/// Same decoding rules as HTTP bodies (Go: null = zero value, case-insensitive names); None
/// for anything that is not such a frame (ignored).
fn parse_inbound(text: &str) -> Option<Inbound> {
    let v = serde_json::from_str::<Value>(text).ok()?;
    serde_json::from_value::<Inbound>(crate::validate::go_compat(v)).ok()
}

/// Resolves at `at`, never when None.
async fn sleep_until_opt(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Presence subscriptions as sent by clients: `{"account_id", "access_key"}` pairs, deduplicated
/// and capped. The access key is the target's unidentified access key (16 bytes, derived from
/// its profile key, see api/sealed.rs), which an account shares only with the conversations it
/// accepted: strangers cannot watch whether it is online or when it was last seen.
fn parse_subscriptions(raw: Vec<Value>) -> Vec<(String, Vec<u8>)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        if out.len() >= MAX_SUBSCRIPTIONS {
            break;
        }
        let Some(id) = item
            .get("account_id")
            .and_then(Value::as_str)
            .and_then(ids::normalize_uuid)
        else {
            continue;
        };
        let Some(key) = item
            .get("access_key")
            .and_then(Value::as_str)
            .and_then(crate::validate::b64::decode)
            .filter(|k| k.len() == 16)
        else {
            continue;
        };
        if seen.insert(id.clone()) {
            out.push((id, key));
        }
    }
    out
}

/// Constant-time check of a presented access key against the stored one (none stored: no
/// access).
fn access_key_matches(stored: Option<&[u8]>, presented: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    matches!(stored, Some(s) if s.len() == 16 && bool::from(s.ct_eq(presented)))
}

type Sink = futures_util::stream::SplitSink<WebSocket, Message>;

async fn write(sink: &mut Sink, text: String) -> bool {
    matches!(
        tokio::time::timeout(
            WRITE_TIMEOUT,
            sink.send(Message::Text(Utf8Bytes::from(text)))
        )
        .await,
        Ok(Ok(()))
    )
}

async fn close(sink: &mut Sink, code: u16, reason: String) {
    let _ = tokio::time::timeout(
        WRITE_TIMEOUT,
        sink.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await;
}

/// Whether the token the socket was opened with still belongs to this device of an account
/// that is not banned. A database error does not close a socket that was just authenticated.
async fn still_authorized(db: &MySqlPool, account: &str, device: i64, token_hash: &[u8]) -> bool {
    let r = sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM devices d JOIN accounts a ON a.id = d.account_id
         WHERE d.account_id = ? AND d.device_id = ? AND d.token_hash = ? AND a.banned_at IS NULL",
    )
    .bind(account)
    .bind(device)
    .bind(token_hash)
    .fetch_optional(db)
    .await;
    match r {
        Ok(found) => found.is_some(),
        Err(e) => {
            warn!(error = %e, "websocket device check failed");
            true
        }
    }
}

/// Writes the last frame of a requested close, if any, and the close itself.
async fn finish(h: &ConnHandle, sink: &mut Sink) {
    let (code, reason) = h
        .closing
        .reason
        .lock()
        .unwrap()
        .take()
        .unwrap_or((STATUS_GOING_AWAY, String::new()));
    let last = h.closing.last.lock().unwrap().take();
    if let Some(text) = last {
        if !write(sink, text).await {
            return;
        }
    }
    close(sink, code, reason).await;
}

/// Writes every queued envelope not yet written on this socket, oldest first. Stops as soon as
/// the socket is asked to close (a removed device gets nothing more of the queue).
async fn drain(
    hub: &Hub,
    h: &ConnHandle,
    sink: &mut Sink,
    sent: &mut HashSet<String>,
) -> Result<(), String> {
    let mut after = 0i64;
    loop {
        let batch = crate::api::messages::fetch_envelopes(
            &hub.db,
            &h.account,
            h.device,
            after,
            DRAIN_BATCH,
        )
        .await
        .map_err(|e| e.to_string())?;
        let n = batch.len() as i64;
        for (seq, env) in batch {
            if h.closing.requested.load(Ordering::SeqCst) {
                return Ok(());
            }
            after = seq;
            if sent.contains(&env.id) {
                continue;
            }
            mark_sent(sent, &env.id);
            if !write(sink, envelope_frame(&env.to_json())).await {
                return Err("write failed".into());
            }
        }
        if n < DRAIN_BATCH {
            return Ok(());
        }
    }
}

fn mark_sent(sent: &mut HashSet<String>, id: &str) {
    if sent.len() >= MAX_SENT_IDS_TRACKED {
        sent.clear();
    }
    sent.insert(id.to_string());
}

/// Resolves PONG_TIMEOUT after the outstanding ping (never when there is none).
async fn pong_deadline(ping_sent_at: Option<i64>) {
    match ping_sent_at {
        Some(at) => {
            let left = at + PONG_TIMEOUT.as_millis() as i64 - crate::now_millis();
            tokio::time::sleep(Duration::from_millis(left.max(0) as u64)).await;
        }
        None => std::future::pending().await,
    }
}

async fn writer_loop(
    hub: Arc<Hub>,
    h: ConnHandle,
    mut sink: Sink,
    mut rx: mpsc::Receiver<OutMsg>,
    last_pong: Arc<AtomicI64>,
) {
    let mut sent: HashSet<String> = HashSet::new();
    if h.closing.requested.load(Ordering::SeqCst) {
        finish(&h, &mut sink).await;
        return;
    }
    if let Err(e) = drain(&hub, &h, &mut sink, &mut sent).await {
        warn!(error = %e, "websocket queue drain failed");
        close(&mut sink, STATUS_INTERNAL, "queue drain failed".into()).await;
        return;
    }
    if h.closing.requested.load(Ordering::SeqCst) {
        finish(&h, &mut sink).await;
        return;
    }
    if !write(&mut sink, r#"{"type":"queue_empty"}"#.into()).await {
        return;
    }
    let mut ticker = tokio::time::interval(PING_INTERVAL);
    ticker.tick().await;
    let mut ping_sent_at: Option<i64> = None;
    loop {
        if h.closing.requested.load(Ordering::SeqCst) {
            finish(&h, &mut sink).await;
            return;
        }
        tokio::select! {
            _ = h.closing.notify.notified() => continue,
            m = rx.recv() => {
                let Some(m) = m else { return };
                h.buffered.fetch_sub(m.len(), Ordering::SeqCst);
                match m {
                    OutMsg::Data { text, envelope_id } => {
                        if let Some(id) = envelope_id {
                            if sent.contains(&id) {
                                continue;
                            }
                            mark_sent(&mut sent, &id);
                        }
                        if !write(&mut sink, text).await {
                            close(&mut sink, STATUS_GOING_AWAY, "write failed".into()).await;
                            return;
                        }
                    }
                }
            }
            _ = h.resync.notified() => {
                if drain(&hub, &h, &mut sink, &mut sent).await.is_err() {
                    close(&mut sink, STATUS_GOING_AWAY, "resync failed".into()).await;
                    return;
                }
            }
            _ = pong_deadline(ping_sent_at) => {
                // 45 s after a ping without a pong: the connection is dead.
                if ping_sent_at.is_some_and(|at| last_pong.load(Ordering::Relaxed) < at) {
                    debug!(account = %h.account, device = h.device, "websocket ping timeout");
                    return;
                }
                ping_sent_at = None;
            }
            _ = ticker.tick() => {
                let now = crate::now_millis();
                if tokio::time::timeout(WRITE_TIMEOUT, sink.send(Message::Ping(Default::default()))).await.is_err() {
                    return;
                }
                if ping_sent_at.is_none() {
                    ping_sent_at = Some(now);
                }
            }
        }
    }
}

#[cfg(test)]
mod presence_access_tests {
    use super::*;

    const A: &str = "11111111-1111-4111-8111-111111111111";

    #[test]
    fn subscriptions_need_a_well_formed_access_key() {
        let key = crate::validate::b64::encode(&[7u8; 16]);
        let parsed = parse_subscriptions(vec![
            json!({"account_id": A, "access_key": key}),
            json!({"account_id": A, "access_key": key}),
            json!({"account_id": "22222222-2222-4222-8222-222222222222"}),
            json!({"account_id": "33333333-3333-4333-8333-333333333333", "access_key": "c2hvcnQ="}),
            json!(A),
            json!({"account_id": "not-a-uuid", "access_key": key}),
        ]);
        assert_eq!(parsed, vec![(A.to_string(), vec![7u8; 16])]);
    }

    #[test]
    fn the_buffer_is_bounded_in_bytes_too() {
        let (tx, mut rx) = mpsc::channel(SEND_BUFFER);
        let h = ConnHandle {
            id: 1,
            account: A.into(),
            device: 1,
            token_hash: Arc::new(Vec::new()),
            active: Arc::new(AtomicBool::new(true)),
            tx,
            buffered: Arc::new(AtomicUsize::new(0)),
            resync: Arc::new(Notify::new()),
            closing: Arc::new(CloseSignal::default()),
        };
        let frame = |n: usize| OutMsg::Data { text: "x".repeat(n), envelope_id: Some("e".into()) };
        h.enqueue(frame(SEND_BUFFER_BYTES + 1));
        // Not taken, and the queue is read again from the database once there is room.
        h.enqueue(frame(1));
        assert_eq!(rx.len(), 1);
        assert!(h.resync.notified().now_or_never().is_some());
        let m = rx.try_recv().unwrap();
        h.buffered.fetch_sub(m.len(), Ordering::SeqCst);
        assert_eq!(h.buffered.load(Ordering::SeqCst), 0);
        for _ in 0..8 {
            h.enqueue(frame(SEND_BUFFER_BYTES / 8));
        }
        h.enqueue(frame(1));
        assert_eq!(rx.len(), 8);
        assert_eq!(h.buffered.load(Ordering::SeqCst), SEND_BUFFER_BYTES);
    }

    #[test]
    fn inbound_frames() {
        let m = parse_inbound(r#"{"Type":"presence_subscribe","subscriptions":[{"account_id":"x"}]}"#).unwrap();
        assert_eq!((m.kind.as_str(), m.subscriptions.len()), ("presence_subscribe", 1));
        let m = parse_inbound(r#"{"type":"ack","id":null}"#).unwrap();
        assert_eq!((m.kind.as_str(), m.id.as_str()), ("ack", ""));
        assert!(parse_inbound("not json").is_none());
        assert!(parse_inbound(r#"{"type":5}"#).is_none());
    }

    #[test]
    fn honest_bursts_fit_the_inbound_budget() {
        // A reconnect after being offline: a burst of acks goes through without waiting.
        let mut frames = LocalBucket::new(INBOUND_FRAMES);
        for _ in 0..5000 {
            assert!(frames.take(1).is_ok());
        }
        assert!(frames.take(1).unwrap_err() <= Duration::from_millis(3));
        let mut subs = LocalBucket::new(PRESENCE_SUBSCRIBES);
        for _ in 0..10 {
            assert!(subs.take(1).is_ok());
        }
        assert!(subs.take(1).unwrap_err() <= Duration::from_secs(6));
    }

    #[test]
    fn access_key_must_match_the_stored_one() {
        assert!(access_key_matches(Some(&[1u8; 16]), &[1u8; 16]));
        assert!(!access_key_matches(Some(&[1u8; 16]), &[2u8; 16]));
        assert!(!access_key_matches(None, &[1u8; 16]));
        assert!(!access_key_matches(Some(&[]), &[]));
    }
}
