//! Public stories, and the note that an account posted a story (docs/API.md section 7).
//!
//! An ordinary story is sealed and sent to each contact, so the server never sees one. A public
//! story is posted once, by an account the operator marked, for every user of the server: the
//! body is readable here, like a notice's. It is signed by the author's identity key and passed
//! on exactly as it came; the apps verify it, so this server cannot make one up.

use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tracing::warn;

use super::attachments::{ATTACHMENT_GIVEN_UP, ATTACHMENT_UPLOADED, KIND_MESSAGE};
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{bad_request, conflict, forbidden, not_found, too_large, unauthorized, ApiError, ApiResult};
use crate::ids;
use crate::ratelimit::Rule;
use crate::state::AppState;
use crate::validate::{b64, parse_json, path_uuid};

/// How long a public story may last: the author chooses, from an hour to this.
pub const MAX_PUBLIC_STORY_SECONDS: i64 = 7 * 86_400;
const MIN_PUBLIC_STORY_SECONDS: i64 = 3600;
/// Public stories of one account at a time, as for the others in the apps.
const MAX_ACTIVE: i64 = 30;
/// Public stories the list returns, the newest ones.
const MAX_LISTED: i64 = 200;
const MAX_TEXT_CHARS: usize = 500;
const MAX_LINK_BYTES: usize = 2048;
const MAX_PHOTO_BYTES: i64 = 32 << 20;
/// The photo as it is stored: padded and encrypted.
const MAX_STORED_PHOTO_BYTES: i64 = 36 << 20;
/// Bytes of the signed body; the largest things in it are the text, the link and the preview of
/// the photo.
const MAX_BODY: usize = 16 << 10;
/// How far the author's clock may be from ours.
const MAX_CLOCK_DIFF_MS: i64 = 3_600_000;
/// In front of the body in what the author signs.
pub const SIGNATURE_CONTEXT: &str = "dialog-public-story-v1\n";
const DAY_MS: i64 = 86_400_000;
/// How long the notes that an account posted a story are kept (jobs.rs).
pub const STORY_POSTS_KEEP_MS: i64 = 90 * DAY_MS;

const POST_RULE: Rule = Rule::new(30, Duration::from_secs(3600));
/// Each app reads the list when it connects, when it is told of a change and now and then.
const LIST_RULE: Rule = Rule::new(600, Duration::from_secs(3600));
const VIEW_RULE: Rule = Rule::new(600, Duration::from_secs(3600));
const POSTED_RULE: Rule = Rule::new(60, Duration::from_secs(3600));

/// The longest life of a public story here: its photo cannot outlive the other attachments.
pub fn max_ttl_seconds(cfg: &crate::config::Config) -> i64 {
    MAX_PUBLIC_STORY_SECONDS.min(cfg.attachment_ttl_days.max(1) * 86_400)
}

/// Tells the connected apps to read the list again.
pub(crate) fn announce(st: &AppState) {
    st.hub.broadcast_event(&json!({"kind": "public_stories"}));
}

fn require_on(st: &AppState) -> Result<(), ApiError> {
    if st.settings.get().stories_enabled {
        return Ok(());
    }
    Err(forbidden("stories are turned off on this server"))
}

/// What the server reads of a signed body; the rest is for the apps.
#[derive(Deserialize)]
struct PublicStory {
    id: String,
    author: String,
    kind: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    photo: Option<Photo>,
    created_at: i64,
    ttl_seconds: i64,
}

#[derive(Deserialize)]
struct Photo {
    cdn_id: String,
    size: i64,
}

impl PublicStory {
    fn expires_at(&self) -> i64 {
        self.created_at + self.ttl_seconds * 1000
    }

    /// The kind as the statistics have it: a text story may be only a link.
    fn post_kind(&self) -> &'static str {
        match (self.kind.as_str(), &self.text) {
            ("photo", _) => "photo",
            (_, None) => "link",
            _ => "text",
        }
    }
}

/// Reads a signed body and checks it against the account that sends it.
fn parse_story(body: &str, account: &str, now: i64, max_ttl: i64) -> Result<PublicStory, ApiError> {
    if body.len() > MAX_BODY {
        return Err(too_large("the story is too large"));
    }
    let mut s: PublicStory = serde_json::from_str(body).map_err(|e| bad_request(format!("invalid story: {e}")))?;
    if ids::normalize_uuid(&s.id).as_deref() != Some(s.id.as_str()) {
        return Err(bad_request("id must be a lowercase UUID"));
    }
    if s.author != account {
        return Err(forbidden("the story is of another account"));
    }
    if !(MIN_PUBLIC_STORY_SECONDS..=max_ttl).contains(&s.ttl_seconds) {
        return Err(bad_request(format!("ttl_seconds must be in {MIN_PUBLIC_STORY_SECONDS}..{max_ttl}")));
    }
    if (now as i128 - s.created_at as i128).abs() > MAX_CLOCK_DIFF_MS as i128 {
        return Err(bad_request("created_at is too far from the server's time"));
    }
    s.text = s.text.filter(|t| !t.trim().is_empty());
    s.link = s.link.filter(|l| !l.is_empty());
    if s.text.as_ref().is_some_and(|t| t.chars().count() > MAX_TEXT_CHARS) {
        return Err(bad_request(format!("text must be at most {MAX_TEXT_CHARS} characters")));
    }
    if let Some(l) = &s.link {
        let web = url::Url::parse(l).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        if l.len() > MAX_LINK_BYTES || !web {
            return Err(bad_request("link must be an http or https address"));
        }
    }
    match (s.kind.as_str(), &s.photo) {
        ("text", None) if s.text.is_some() || s.link.is_some() => {}
        ("text", None) => return Err(bad_request("the story is empty")),
        ("photo", Some(p)) if ids::valid_attachment_id(&p.cdn_id) && (1..=MAX_PHOTO_BYTES).contains(&p.size) => {}
        _ => return Err(bad_request("a story is a text or one photo")),
    }
    Ok(s)
}

/// Whether the identity key (libsignal serialization) signed the body.
fn signed_by(identity_key: &[u8], body: &str, signature: &[u8]) -> bool {
    let msg = [SIGNATURE_CONTEXT.as_bytes(), body.as_bytes()].concat();
    libsignal_protocol::IdentityKey::decode(identity_key).is_ok_and(|k| k.public_key().verify_signature(&msg, signature))
}

#[derive(Deserialize)]
struct PostRequest {
    body: String,
    #[serde(default, with = "b64")]
    signature: Vec<u8>,
}

/// POST /v1/stories/public {body, signature}: only an account the operator marked. Posting the
/// same story again (its answer was lost) changes nothing.
pub async fn post_public(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    require_on(&st)?;
    st.rate_limit(&format!("pubstory:{}", p.account), POST_RULE)?;
    let req: PostRequest = parse_json(body, 2 * MAX_BODY).await?;
    let now = crate::now_millis();
    let story = parse_story(&req.body, &p.account, now, max_ttl_seconds(&st.cfg))?;
    let answer = |created_at: i64, expires_at: i64| Ok(reply(StatusCode::OK, json!({"id": story.id, "created_at": created_at, "expires_at": expires_at})));

    // The account row is locked: its stories are counted and added one request at a time.
    let mut tx = st.db.begin().await?;
    let account = sqlx::query("SELECT identity_key, public_stories FROM accounts WHERE id = ? FOR UPDATE")
        .bind(&p.account)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| unauthorized("account not found"))?;
    if account.i64("public_stories") == 0 {
        return Err(forbidden("this account does not post public stories"));
    }
    if !signed_by(&account.bytes("identity_key"), &req.body, &req.signature) {
        return Err(bad_request("the signature is not the account's"));
    }
    if let Some(r) = sqlx::query("SELECT account_id, created_at, expires_at FROM public_stories WHERE id = ?").bind(&story.id).fetch_optional(&mut *tx).await? {
        if r.string("account_id") != p.account {
            return Err(conflict("this id is taken"));
        }
        return answer(r.i64("created_at"), r.i64("expires_at"));
    }
    let active = sqlx::query("SELECT COUNT(*) AS v FROM public_stories WHERE account_id = ? AND expires_at > ?")
        .bind(&p.account)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
        .i64("v");
    if active >= MAX_ACTIVE {
        return Err(conflict(format!("at most {MAX_ACTIVE} public stories at a time")));
    }
    let expires_at = story.expires_at();
    if let Some(photo) = &story.photo {
        let r = sqlx::query("SELECT size FROM attachments WHERE id = ? AND owner_id = ? AND kind = ? AND state = ?")
            .bind(&photo.cdn_id)
            .bind(&p.account)
            .bind(KIND_MESSAGE)
            .bind(ATTACHMENT_UPLOADED)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| bad_request("the photo is not uploaded"))?;
        if r.i64("size") > MAX_STORED_PHOTO_BYTES {
            return Err(too_large("the photo is too large"));
        }
        // As long as the story, and a day at least: the daily quota counts what was uploaded in
        // that time (attachments.rs).
        sqlx::query("UPDATE attachments SET expires_at = GREATEST(created_at + 86400000, ?) WHERE id = ?")
            .bind(expires_at)
            .bind(&photo.cdn_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("INSERT INTO public_stories (id, account_id, body, signature, attachment_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&story.id)
        .bind(&p.account)
        .bind(&req.body)
        .bind(&req.signature)
        .bind(story.photo.as_ref().map(|x| x.cdn_id.as_str()))
        .bind(story.created_at)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
    record_post(&mut tx, &p.account, story.post_kind(), true, now).await?;
    tx.commit().await?;
    announce(&st);
    answer(story.created_at, expires_at)
}

/// Notes that the account posted a story: the day, not the time.
async fn record_post(db: &mut sqlx::MySqlConnection, account: &str, kind: &str, public: bool, now: i64) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO story_posts (account_id, kind, is_public, created_at) VALUES (?, ?, ?, ?)")
        .bind(account)
        .bind(kind)
        .bind(public)
        .bind(now - now.rem_euclid(DAY_MS))
        .execute(db)
        .await
        .map(|_| ())
}

/// The public stories shown now: an account the operator took the right from, or banned, has none.
const SHOWN: &str = "public_stories s JOIN accounts a ON a.id = s.account_id WHERE s.expires_at > ? AND a.public_stories = 1 AND a.banned_at IS NULL";

#[derive(Deserialize)]
pub struct ListQuery {
    /// The `version` of the list the caller has.
    #[serde(default)]
    version: String,
}

/// GET /v1/stories/public: the public stories there are now, newest first, and whether the
/// caller may post them. `views` only on the caller's own. For a caller that says which list it
/// has, and has this one, only that it is unchanged.
pub async fn list_public(State(st): State<AppState>, p: Principal, Query(q): Query<ListQuery>) -> ApiResult {
    require_on(&st)?;
    st.rate_limit(&format!("pubstorylist:{}", p.account), LIST_RULE)?;
    let can_post = sqlx::query("SELECT public_stories FROM accounts WHERE id = ?")
        .bind(&p.account)
        .fetch_optional(&st.db)
        .await?
        .is_some_and(|r| r.i64("public_stories") != 0);
    let max_ttl = max_ttl_seconds(&st.cfg);
    let now = crate::now_millis();
    // Without the bodies: enough to tell one list from another, since a body never changes.
    let rows = sqlx::query(&format!("SELECT s.id, s.account_id, s.created_at, s.views FROM {SHOWN} ORDER BY s.created_at DESC, s.id LIMIT ?"))
        .bind(now)
        .bind(MAX_LISTED)
        .fetch_all(&st.db)
        .await?;
    let mut hash = Sha256::new();
    hash.update(format!("{}\n{can_post}\n{max_ttl}\n", p.account));
    for r in &rows {
        let account = r.string("account_id");
        let views = if account == p.account { r.i64("views") } else { 0 };
        hash.update(format!("{}\n{account}\n{}\n{views}\n", r.string("id"), r.i64("created_at")));
    }
    let version = hex::encode(&hash.finalize()[..16]);
    if q.version == version {
        return Ok(reply(StatusCode::OK, json!({"unchanged": true, "version": version})));
    }
    // The bodies of those same stories; one deleted since is left out, and announced.
    let mut stories: Vec<Value> = Vec::new();
    if !rows.is_empty() {
        let marks = crate::db::placeholders(rows.len());
        // nosemgrep: dialog-sql-built-with-format -- only placeholders are joined in
        let sql = format!("SELECT id, account_id, body, signature, views FROM public_stories WHERE id IN ({marks}) ORDER BY created_at DESC, id");
        let mut q = sqlx::query(&sql);
        for r in &rows {
            q = q.bind(r.string("id"));
        }
        for r in q.fetch_all(&st.db).await? {
            let account = r.string("account_id");
            let mut v = json!({"id": r.string("id"), "body": r.string("body"), "signature": b64::encode(&r.bytes("signature"))});
            if account == p.account {
                v["views"] = r.i64("views").into();
            }
            v["account_id"] = account.into();
            stories.push(v);
        }
    }
    Ok(reply(StatusCode::OK, json!({"version": version, "stories": stories, "can_post": can_post, "max_ttl_seconds": max_ttl})))
}

/// Removes a public story, of `account` only when given. Its photo stops being served at once and
/// is erased; its row stays for the daily quota (attachments.rs) until it is a day old, and the
/// maintenance job then removes it, with a photo that could not be erased here. False: there is
/// no such story.
pub(crate) async fn remove_public(st: &AppState, id: &str, account: Option<&str>) -> Result<bool, sqlx::Error> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("SELECT account_id, attachment_id FROM public_stories WHERE id = ? FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
    let Some(row) = row.filter(|r| account.is_none_or(|a| a == r.string("account_id"))) else { return Ok(false) };
    let photo = row.opt_string("attachment_id");
    if let Some(photo) = &photo {
        sqlx::query("UPDATE attachments SET state = ?, expires_at = GREATEST(created_at + 86400000, ?) WHERE id = ?")
            .bind(ATTACHMENT_GIVEN_UP)
            .bind(crate::now_millis())
            .bind(photo)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM public_stories WHERE id = ?").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    if let Some(photo) = &photo {
        if let Err(e) = st.store.delete(photo).await {
            warn!(attachment = %photo, error = %e, "delete the photo of a public story failed");
        }
    }
    announce(st);
    Ok(true)
}

/// DELETE /v1/stories/public/{id}: by its author, also while stories are off. The same answer
/// when there is no such story of theirs.
pub async fn delete_public(State(st): State<AppState>, p: Principal, Path(id): Path<String>) -> ApiResult {
    remove_public(&st, &path_uuid("id", &id)?, Some(&p.account)).await?;
    Ok(no_content())
}

/// The account in the views of a story: says nothing without the server secret, and is another
/// one for every story.
fn viewer_hash(secret: &str, story: &str, account: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(format!("public-story-view\n{story}\n{account}").as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// POST /v1/stories/public/{id}/view: the caller saw it. Raises the count once per account; who
/// saw it is not told to anyone. The author's own view does not count. 404 for a story that is not
/// shown, for whatever reason: it is over, its author may not post any more, stories are off.
pub async fn view_public(State(st): State<AppState>, p: Principal, Path(id): Path<String>) -> ApiResult {
    let id = path_uuid("id", &id)?;
    st.rate_limit(&format!("pubstoryview:{}", p.account), VIEW_RULE)?;
    let gone = || not_found("no such story");
    if !st.settings.get().stories_enabled {
        return Err(gone());
    }
    let mut tx = st.db.begin().await?;
    let row = sqlx::query(&format!("SELECT s.account_id FROM {SHOWN} AND s.id = ? FOR UPDATE OF s"))
        .bind(crate::now_millis())
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(gone)?;
    if row.string("account_id") != p.account {
        let new = sqlx::query("INSERT IGNORE INTO public_story_views (story_id, viewer) VALUES (?, ?)")
            .bind(&id)
            .bind(viewer_hash(&st.cfg.server_secret, &id, &p.account))
            .execute(&mut *tx)
            .await?;
        if new.rows_affected() == 1 {
            sqlx::query("UPDATE public_stories SET views = views + 1 WHERE id = ?").bind(&id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
    }
    Ok(no_content())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Posted {
    kind: String,
}

/// POST /v1/stories/posted {"kind": "text" | "photo" | "link"}: the caller posted an ordinary
/// story. For the operator's statistics (admin/stories.rs): the account, the kind and the day,
/// and nothing else can be said here.
pub async fn posted(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    require_on(&st)?;
    st.rate_limit(&format!("storyposted:{}", p.account), POSTED_RULE)?;
    let req: Posted = parse_json(body, 256).await?;
    if !crate::admin::stories::KINDS.contains(&req.kind.as_str()) {
        return Err(bad_request("kind must be text, photo or link"));
    }
    let mut db = st.db.acquire().await?;
    record_post(&mut db, &p.account, &req.kind, false, crate::now_millis()).await?;
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "11111111-1111-4111-8111-111111111111";
    const NOW: i64 = 1_800_000_000_000;

    fn story(change: Value) -> Result<PublicStory, StatusCode> {
        let mut v = json!({"id": "22222222-2222-4222-8222-222222222222", "author": ME, "kind": "text", "text": "hello", "created_at": NOW, "ttl_seconds": 172_800});
        v.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        parse_story(&v.to_string(), ME, NOW, MAX_PUBLIC_STORY_SECONDS).map_err(|e| e.status)
    }

    #[test]
    fn what_can_be_posted() {
        let photo = |size: i64| json!({"kind": "photo", "photo": {"cdn_id": "a".repeat(32), "size": size, "key": "k"}});
        assert_eq!(story(json!({})).unwrap().expires_at(), NOW + 172_800_000);
        assert_eq!(story(json!({})).unwrap().post_kind(), "text");
        assert_eq!(story(json!({"text": null, "link": "https://example.org/"})).unwrap().post_kind(), "link");
        assert_eq!(story(json!({"link": "https://example.org/"})).unwrap().post_kind(), "text");
        assert_eq!(story(photo(5)).unwrap().post_kind(), "photo");
        for bad in [
            json!({"text": " "}),
            json!({"text": "x".repeat(MAX_TEXT_CHARS + 1)}),
            json!({"link": "javascript:alert(1)"}),
            json!({"link": format!("https://example.org/{}", "a".repeat(MAX_LINK_BYTES))}),
            json!({"kind": "video"}),
            json!({"kind": "photo"}),
            json!({"photo": {"cdn_id": "a".repeat(32), "size": 5}}),
            json!({"id": "x"}),
            json!({"ttl_seconds": 3599}),
            json!({"ttl_seconds": MAX_PUBLIC_STORY_SECONDS + 1}),
            json!({"created_at": NOW - 2 * MAX_CLOCK_DIFF_MS}),
            json!({"created_at": i64::MIN}),
            photo(0),
            photo(MAX_PHOTO_BYTES + 1),
        ] {
            assert_eq!(story(bad.clone()).err(), Some(StatusCode::BAD_REQUEST), "{bad}");
        }
        assert_eq!(story(json!({"author": "33333333-3333-4333-8333-333333333333"})).err(), Some(StatusCode::FORBIDDEN));
        assert_eq!(story(json!({"more": "x".repeat(MAX_BODY)})).err(), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    #[test]
    fn views_are_hashed_per_story() {
        let h = |s, a| viewer_hash("secret", s, a);
        assert_eq!(h("s1", ME), h("s1", ME));
        assert!(h("s1", ME) != h("s2", ME) && h("s1", ME) != h("s1", "other") && h("s1", ME) != viewer_hash("other", "s1", ME));
        assert_eq!(h("s1", ME).len(), 32);
    }

    #[test]
    fn a_short_attachment_lifetime_is_the_limit() {
        let cfg = |days| crate::config::Config { attachment_ttl_days: days, ..Default::default() };
        assert_eq!((max_ttl_seconds(&cfg(30)), max_ttl_seconds(&cfg(3))), (MAX_PUBLIC_STORY_SECONDS, 3 * 86_400));
    }

    // --- with a database, like the tests of phone_confirm.rs

    use crate::api::phone_confirm::tests::Server;

    struct Author {
        id: String,
        token: String,
        key: libsignal_protocol::KeyPair,
    }

    async fn author(s: &Server) -> Author {
        let (id, token) = s.account().await;
        let key = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        sqlx::query("UPDATE accounts SET identity_key = ? WHERE id = ?")
            .bind(key.public_key.serialize().to_vec())
            .bind(&id)
            .execute(&s.st.db)
            .await
            .unwrap();
        Author { id, token, key }
    }

    impl Author {
        async fn call(&self, s: &Server, method: &str, path: &str, body: Value) -> (u16, Value) {
            let body = if body.is_null() { String::new() } else { body.to_string() };
            let (status, b) = s.call(method, path, &[("authorization", format!("Bearer {}", self.token))], body).await;
            (status, serde_json::from_str(&b).unwrap_or_default())
        }

        fn story(&self, change: Value) -> (String, Value) {
            let id = ids::new_uuid();
            let mut v = json!({"id": id, "author": self.id, "kind": "text", "text": "hello", "created_at": crate::now_millis(), "ttl_seconds": 172_800});
            v.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            (id, self.signed(&v.to_string()))
        }

        fn signed(&self, body: &str) -> Value {
            let msg = format!("{SIGNATURE_CONTEXT}{body}");
            let sig = self.key.private_key.calculate_signature(msg.as_bytes(), &mut rand::rng()).unwrap();
            json!({"body": body, "signature": b64::encode(&sig)})
        }

        async fn listed(&self, s: &Server) -> Vec<Value> {
            let (status, v) = self.call(s, "GET", LIST, Value::Null).await;
            assert_eq!(status, 200, "{v}");
            v["stories"].as_array().unwrap().clone()
        }
    }

    const LIST: &str = "/v1/stories/public";

    async fn switch(s: &Server, on: bool) {
        let change = crate::settings::validate_changes(&json!({"stories_enabled": on})).unwrap();
        s.st.settings.save(&s.st.db, &change).await.unwrap();
    }

    async fn count(s: &Server, table: &str) -> i64 {
        sqlx::query(&format!("SELECT COUNT(*) AS v FROM {table}")).fetch_one(&s.st.db).await.unwrap().i64("v")
    }

    async fn json_of(r: ApiResult) -> Value {
        let bytes = axum::body::to_bytes(r.map_err(|e| e.status).unwrap().into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn a_marked_account_posts_for_everyone() {
        use crate::admin::stories as admin;
        let s = Server::start(false).await;
        let (ana, bob) = (author(&s).await, author(&s).await);
        let (id, req) = ana.story(json!({}));
        assert_eq!(ana.call(&s, "POST", LIST, req.clone()).await.0, 403, "stories are off");
        assert_eq!(ana.call(&s, "GET", LIST, Value::Null).await.0, 403);
        switch(&s, true).await;
        assert_eq!(ana.call(&s, "POST", LIST, req.clone()).await.0, 403, "not marked");
        assert_eq!(ana.call(&s, "GET", LIST, Value::Null).await.1["can_post"], false);
        admin::allow(State(s.st.clone()), Path(ana.id.clone())).await.map_err(|e| e.status).unwrap();
        assert!(admin::allow(State(s.st.clone()), Path(ids::new_uuid())).await.is_err());
        let v = ana.call(&s, "GET", LIST, Value::Null).await.1;
        assert_eq!((&v["can_post"], &v["max_ttl_seconds"]), (&json!(true), &json!(MAX_PUBLIC_STORY_SECONDS)));

        // Signed by someone else, or changed after it was signed.
        let theirs = bob.signed(req["body"].as_str().unwrap());
        assert_eq!(ana.call(&s, "POST", LIST, theirs).await.0, 400);
        let mut changed = req.clone();
        changed["body"] = req["body"].as_str().unwrap().replace("hello", "goodbye").into();
        assert_eq!(ana.call(&s, "POST", LIST, changed).await.0, 400);

        let (status, first) = ana.call(&s, "POST", LIST, req.clone()).await;
        assert_eq!((status, &first["id"]), (200, &json!(id)), "{first}");
        assert_eq!(first["expires_at"].as_i64().unwrap() - first["created_at"].as_i64().unwrap(), 172_800_000);
        assert_eq!(ana.call(&s, "POST", LIST, req.clone()).await, (200, first), "the same again");
        assert_eq!((count(&s, "public_stories").await, count(&s, "story_posts").await), (1, 1));
        let listed = bob.listed(&s).await;
        assert_eq!((listed.len(), &listed[0]["body"], &listed[0]["signature"]), (1, &req["body"], &req["signature"]), "as it came");
        assert_eq!((&listed[0]["account_id"], listed[0].get("views")), (&json!(ana.id), None));

        // Views: once per account, not the author's, and nothing says whose.
        let view = format!("{LIST}/{id}/view");
        for who in [&bob, &bob, &ana] {
            assert_eq!(who.call(&s, "POST", &view, Value::Null).await.0, 204);
        }
        assert_eq!(ana.listed(&s).await[0]["views"], 1);
        assert_eq!(author(&s).await.call(&s, "POST", &view, Value::Null).await.0, 204);
        assert_eq!(ana.listed(&s).await[0]["views"], 2);
        assert_eq!(bob.call(&s, "POST", &format!("{LIST}/{}/view", ids::new_uuid()), Value::Null).await.0, 404);

        // The same list is not sent again to who has it; a view changes it for the author only.
        async fn ask(s: &Server, who: &Author, v: &Value) -> (u16, Value) {
            who.call(s, "GET", &format!("{LIST}?version={}", v["version"].as_str().unwrap()), Value::Null).await
        }
        let (of_ana, of_bob) = (ana.call(&s, "GET", LIST, Value::Null).await.1, bob.call(&s, "GET", LIST, Value::Null).await.1);
        assert_eq!(ask(&s, &bob, &of_bob).await, (200, json!({"unchanged": true, "version": of_bob["version"]})));
        assert_eq!(ask(&s, &ana, &of_ana).await.1["unchanged"], true);
        assert_eq!(ask(&s, &ana, &of_bob).await.1["stories"], of_ana["stories"]);
        assert_eq!(author(&s).await.call(&s, "POST", &view, Value::Null).await.0, 204);
        assert_eq!(ask(&s, &bob, &of_bob).await.1["unchanged"], true);
        assert_eq!(ask(&s, &ana, &of_ana).await.1["stories"][0]["views"], 3);

        // A view of one that is not shown does not count.
        switch(&s, false).await;
        assert_eq!(bob.call(&s, "POST", &view, Value::Null).await.0, 404);
        switch(&s, true).await;
        for (hidden, shown) in [("public_stories = 0", "public_stories = 1"), ("banned_at = 1", "banned_at = NULL")] {
            for (change, status) in [(hidden, 404), (shown, 204)] {
                sqlx::query(&format!("UPDATE accounts SET {change} WHERE id = ?")).bind(&ana.id).execute(&s.st.db).await.unwrap();
                assert_eq!(author(&s).await.call(&s, "POST", &view, Value::Null).await.0, status, "{change}");
            }
        }
        assert_eq!(ana.listed(&s).await[0]["views"], 5);
        assert_eq!(ask(&s, &bob, &of_bob).await.1["unchanged"], true);

        // Deleted by its author only, with the views.
        assert_eq!(bob.call(&s, "DELETE", &format!("{LIST}/{id}"), Value::Null).await.0, 204);
        assert_eq!(bob.listed(&s).await.len(), 1);
        assert_eq!(ask(&s, &bob, &of_bob).await.1["unchanged"], true);
        switch(&s, false).await;
        assert_eq!(ana.call(&s, "DELETE", &format!("{LIST}/{id}"), Value::Null).await.0, 204, "also while stories are off");
        switch(&s, true).await;
        assert!(bob.listed(&s).await.is_empty());
        assert_eq!(ask(&s, &bob, &of_bob).await.1["stories"], json!([]));
        assert_eq!(count(&s, "public_story_views").await, 0);

        // Not shown once the right is taken away; the operator deletes too.
        let (id, req) = ana.story(json!({"text": null, "link": "https://example.org/"}));
        assert_eq!(ana.call(&s, "POST", LIST, req).await.0, 200);
        admin::disallow(State(s.st.clone()), Path(ana.id.clone())).await.map_err(|e| e.status).unwrap();
        assert!(bob.listed(&s).await.is_empty());
        let shown = json_of(admin::public(State(s.st.clone())).await).await;
        assert_eq!((&shown["items"][0]["id"], &shown["items"][0]["shown"], &shown["items"][0]["link"]), (&json!(id), &json!(false), &json!("https://example.org/")));
        assert!(admin::delete(State(s.st.clone()), Path(id.clone())).await.is_ok());
        assert!(admin::delete(State(s.st.clone()), Path(id)).await.is_err());
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn photos_limits_and_the_end() {
        let s = Server::start(false).await;
        switch(&s, true).await;
        let (ana, bob) = (author(&s).await, author(&s).await);
        sqlx::query("UPDATE accounts SET public_stories = 1").execute(&s.st.db).await.unwrap();
        let created = crate::now_millis() - 1000;
        let upload = |id: String| {
            let (db, owner) = (s.st.db.clone(), ana.id.clone());
            async move {
                sqlx::query("INSERT INTO attachments (id, owner_id, kind, size, state, created_at, expires_at) VALUES (?, ?, 'message', 900, 1, ?, ?)")
                    .bind(&id)
                    .bind(&owner)
                    .bind(created)
                    .bind(created + 86_400_000)
                    .execute(&db)
                    .await
                    .unwrap();
            }
        };
        let (photo, second) = ("b".repeat(32), "c".repeat(32));
        upload(photo.clone()).await;
        let photo_story = |photo: &str, ttl: i64| json!({"kind": "photo", "text": null, "photo": {"cdn_id": photo, "size": 800}, "ttl_seconds": ttl});
        let with_photo = |ttl: i64| photo_story(&photo, ttl);
        assert_eq!(ana.call(&s, "POST", LIST, ana.story(with_photo(172_800)).1).await.0, 400, "not uploaded yet");
        sqlx::query("UPDATE attachments SET state = 2").execute(&s.st.db).await.unwrap();
        assert_eq!(bob.call(&s, "POST", LIST, bob.story(with_photo(172_800)).1).await.0, 400, "someone else's");
        let kept = |id: &str| {
            let (db, id) = (s.st.db.clone(), id.to_string());
            async move { sqlx::query("SELECT expires_at FROM attachments WHERE id = ?").bind(id).fetch_one(&db).await.unwrap().i64("expires_at") }
        };
        let (st, get) = (&s.st, format!("/v1/attachments/{photo}"));
        st.store.put(&photo, Box::pin(&[7u8; 900][..]), 900).await.unwrap();
        let (id, req) = ana.story(with_photo(172_800));
        let (_, v) = ana.call(&s, "POST", LIST, req).await;
        let served = || async { s.call("GET", &get, &[("authorization", format!("Bearer {}", bob.token))], String::new()).await.0 };
        assert_eq!(kept(&photo).await, v["expires_at"].as_i64().unwrap(), "as long as the story");
        assert_eq!(served().await, 200);
        ana.call(&s, "DELETE", &format!("{LIST}/{id}"), Value::Null).await;
        // Not served any more, and counted in the author's uploads until it is a day old.
        assert!(served().await == 404 && st.store.get(&photo).await.is_err());
        assert_eq!(kept(&photo).await, created + 86_400_000);
        crate::jobs::run_once(&s.st).await;
        assert_eq!(count(&s, "attachments").await, 1);
        sqlx::query("UPDATE attachments SET created_at = created_at - 86400000, expires_at = expires_at - 86400000").execute(&s.st.db).await.unwrap();
        crate::jobs::run_once(&s.st).await;
        assert_eq!(count(&s, "attachments").await, 0);
        upload(second.clone()).await;
        sqlx::query("UPDATE attachments SET state = 2").execute(&s.st.db).await.unwrap();
        assert_eq!(ana.call(&s, "POST", LIST, ana.story(photo_story(&second, 3600)).1).await.0, 200);
        assert_eq!(kept(&second).await, created + 86_400_000, "a day at least");

        // Over: not listed, not counted, and gone after the maintenance.
        let (id, _) = (sqlx::query("SELECT id FROM public_stories").fetch_one(&s.st.db).await.unwrap().string("id"), ());
        assert_eq!(bob.call(&s, "POST", &format!("{LIST}/{id}/view"), Value::Null).await.0, 204);
        sqlx::query("UPDATE public_stories SET expires_at = 5").execute(&s.st.db).await.unwrap();
        assert!(bob.listed(&s).await.is_empty());
        assert_eq!(bob.call(&s, "POST", &format!("{LIST}/{id}/view"), Value::Null).await.0, 404);
        sqlx::query("INSERT INTO story_posts (account_id, kind, created_at) VALUES (?, 'text', ?)")
            .bind(&bob.id)
            .bind(crate::now_millis() - STORY_POSTS_KEEP_MS - 1000)
            .execute(&s.st.db)
            .await
            .unwrap();
        let notes = count(&s, "story_posts").await;
        crate::jobs::run_once(&s.st).await;
        assert_eq!((count(&s, "public_stories").await, count(&s, "public_story_views").await), (0, 0));
        assert_eq!(count(&s, "story_posts").await, notes - 1);

        sqlx::query(
            "INSERT INTO public_stories (id, account_id, body, signature, created_at, expires_at)
             WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 30) SELECT CONCAT('id', i), ?, '{}', REPEAT('x', 64), 1, 9000000000000 FROM n",
        )
        .bind(&ana.id)
        .execute(&s.st.db)
        .await
        .unwrap();
        assert_eq!(ana.call(&s, "POST", LIST, ana.story(json!({})).1).await.0, 409, "as many as there may be");
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs MySQL"]
    async fn story_posts_are_counted_without_their_content() {
        use crate::admin::stories as admin;
        let s = Server::start(false).await;
        let (ana, bob) = (author(&s).await, author(&s).await);
        let posted = "/v1/stories/posted";
        assert_eq!(ana.call(&s, "POST", posted, json!({"kind": "text"})).await.0, 403, "stories are off");
        switch(&s, true).await;
        for (who, kind) in [(&ana, "text"), (&ana, "photo"), (&ana, "photo"), (&bob, "link")] {
            assert_eq!(who.call(&s, "POST", posted, json!({"kind": kind})).await.0, 204);
        }
        let days = sqlx::query("SELECT COUNT(*) AS v FROM story_posts WHERE MOD(created_at, 86400000) = 0").fetch_one(&s.st.db).await.unwrap();
        assert_eq!(days.i64("v"), 4, "the day, not the time");
        assert_eq!(ana.call(&s, "POST", posted, json!({"kind": "video"})).await.0, 400);
        assert_eq!(ana.call(&s, "POST", posted, json!({"kind": "text", "text": "hello"})).await.0, 400, "nothing more is taken");
        sqlx::query("UPDATE accounts SET public_stories = 1 WHERE id = ?").bind(&bob.id).execute(&s.st.db).await.unwrap();
        assert_eq!(bob.call(&s, "POST", LIST, bob.story(json!({})).1).await.0, 200);

        let q = |q: &str| axum::extract::RawQuery(Some(q.to_string()));
        let v = json_of(admin::stats(State(s.st.clone()), q("days=7")).await).await;
        assert_eq!((&v["total"], &v["authors"], v["series"].as_array().unwrap().len()), (&json!(5), &json!(2), 7), "{v}");
        assert_eq!((&v["private"], &v["public"]), (&json!({"text": 1, "photo": 2, "link": 1}), &json!({"text": 1, "photo": 0, "link": 0})));
        let today = &v["series"][6];
        assert_eq!((&today["authors"], &today["private"]["photo"], &v["series"][5]["authors"]), (&json!(2), &json!(2), &json!(0)));
        let v = json_of(admin::authors(State(s.st.clone()), q("days=7&limit=1")).await).await;
        assert_eq!((&v["total"], v["items"].as_array().unwrap().len()), (&json!(2), 1));
        assert_eq!((&v["items"][0]["account_id"], &v["items"][0]["stories"], &v["items"][0]["public"]), (&json!(ana.id), &json!(3), &json!(0)));
        let v = json_of(admin::authors(State(s.st.clone()), q("offset=1")).await).await;
        assert_eq!((&v["items"][0]["account_id"], &v["items"][0]["public"], &v["items"][0]["public_stories"]), (&json!(bob.id), &json!(1), &json!(true)));
        assert!(admin::stats(State(s.st.clone()), q("days=91")).await.is_err(), "nothing is kept that long");
        s.end().await;
    }
}
