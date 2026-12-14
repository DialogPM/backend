//! Public usernames (API section 6).

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sqlx::{MySql, Transaction};

use super::directory::{directory_entry, write_directory_entry};
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::{is_duplicate_key, RowExt};
use crate::error::{bad_request, conflict, not_found, unauthorized, ApiResult};
use crate::ids;
use crate::state::AppState;
use crate::validate::{b64, parse_json, path_uuid, MAX_JSON_BODY};

/// Largest accepted encrypted username of a username link (nonce + padded name + tag is 60
/// bytes with the current client; some room for future formats).
const MAX_ENCRYPTED_USERNAME: usize = 128;

/// Usernames: 3-32 chars, a-z 0-9 _ . starting with a letter, stored lowercase
/// (Go: `^[a-z][a-z0-9_.]{2,31}$` and no ".."). Only ASCII input is accepted: lowercasing
/// Unicode would map look-alikes such as the Kelvin sign (U+212A) onto ASCII letters, and
/// mixed-script names are a classic impersonation trick.
pub(crate) fn normalize_username(u: &str) -> (String, bool) {
    let t = u.trim();
    let u = t.strip_prefix('@').unwrap_or(t).trim().to_ascii_lowercase();
    let b = u.as_bytes();
    let ok = (3..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'.')
        && !u.contains("..");
    (u, ok)
}

/// Signal-style discriminator rules (`nickname.01`), checked only when a username is *set*:
/// a trailing `.<digits>` segment must have 2-9 digits, must not be all zeros and may start
/// with 0 only in the 2-digit form ("01".."09"). Usernames without a numeric suffix stay
/// valid, and existing usernames are still looked up by their exact string (a stored
/// "bob.1" keeps resolving; it just cannot be newly chosen).
fn discriminator_ok(u: &str) -> bool {
    let Some((_, d)) = u.rsplit_once('.') else {
        return true;
    };
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return true; // not a discriminator ("a.b", "x_1.y")
    }
    (2..=9).contains(&d.len()) && d.bytes().any(|c| c != b'0') && !(d.len() > 2 && d.starts_with('0'))
}

#[derive(Deserialize)]
struct SetUsernameRequest {
    #[serde(default)]
    username: Option<String>,
}

/// Keeps the current username of `account` (locked by tx) reserved for it, so that after a
/// change, removal or account deletion nobody else can take it over right away.
pub(crate) async fn reserve_released_username(
    st: &AppState,
    tx: &mut Transaction<'_, MySql>,
    account: &str,
) -> Result<(), sqlx::Error> {
    if st.cfg.username_reservation_days == 0 {
        return Ok(());
    }
    let expires_at = crate::now_millis() + st.cfg.username_reservation_days * 86_400_000;
    sqlx::query!(
        "INSERT INTO username_reservations (username, account_id, expires_at)
         SELECT username, id, ? FROM accounts WHERE id = ? AND username IS NOT NULL
         ON DUPLICATE KEY UPDATE account_id = VALUES(account_id), expires_at = VALUES(expires_at)",
        expires_at,
        account
    )
    .execute(&mut **tx)
    .await?;
    trim_reservations(tx, account).await?;
    Ok(())
}

/// How many released names stay reserved for one account. Without a cap, an account changing
/// its username in a loop would keep every name it touched out of reach for the whole period.
pub(crate) const MAX_RESERVATIONS_PER_ACCOUNT: i64 = 5;

/// Keeps only the latest reservations of `account` (the caller holds the account row).
pub(crate) async fn trim_reservations(tx: &mut Transaction<'_, MySql>, account: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM username_reservations WHERE account_id = ? AND username NOT IN (
           SELECT username FROM (
             SELECT username FROM username_reservations WHERE account_id = ?
             ORDER BY expires_at DESC, username LIMIT ?) kept)",
    )
    .bind(account)
    .bind(account)
    .bind(MAX_RESERVATIONS_PER_ACCOUNT)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Whether `name` was released recently by an account other than `account`. A locking read: it
/// sees a reservation committed after this transaction started (the previous holder releasing
/// the name at the same moment), which a plain read would miss.
async fn reserved_for_another(tx: &mut Transaction<'_, MySql>, name: &str, account: &str) -> Result<bool, sqlx::Error> {
    let row = sqlx::query("SELECT account_id FROM username_reservations WHERE username = ? AND expires_at >= ? FOR UPDATE")
        .bind(name)
        .bind(crate::now_millis())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.is_some_and(|r| r.string("account_id") != account))
}

/// Uses up the reservation of a name `account` just took: its own, or an expired one. Never
/// someone else's live reservation.
async fn use_up_reservation(tx: &mut Transaction<'_, MySql>, name: &str, account: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM username_reservations WHERE username = ? AND (account_id = ? OR expires_at < ?)")
        .bind(name)
        .bind(account)
        .bind(crate::now_millis())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// PUT /v1/account/username {"username": "name" | null}
pub async fn set_username(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    st.rate_limit(&format!("username:change:{}", p.account), st.limits.username_change_account)?;
    let req: SetUsernameRequest = parse_json(body, MAX_JSON_BODY).await?;
    let mut value: Option<String> = None;
    if let Some(u) = req.username.as_deref().filter(|u| !u.trim().is_empty()) {
        let (u, ok) = normalize_username(u);
        if !ok {
            return Err(bad_request(
                "username must be 3-32 characters: letters, digits, _ or ., starting with a letter",
            ));
        }
        if !discriminator_ok(&u) {
            return Err(bad_request(
                "the number after the last . must have 2-9 digits, not all zeros, and no leading zero unless it has 2 digits",
            ));
        }
        value = Some(u);
    }
    let mut tx = st.db.begin().await?;
    let row = sqlx::query!("SELECT username AS `username: String` FROM accounts WHERE id = ? FOR UPDATE", &p.account)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Err(unauthorized("account not found"));
    };
    let current = row.username;
    if current == value {
        return Ok(no_content());
    }
    if let Some(v) = &value {
        // Kept free by the operator (names that would pass for the service itself).
        if crate::admin::usernames::is_blocked(&mut tx, v).await? {
            return Err(conflict("this username is not available"));
        }
        // Released recently by someone else: still theirs.
        if reserved_for_another(&mut tx, v, &p.account).await? {
            return Err(conflict("this username is taken"));
        }
        if super::bots::username_is_bot(&mut tx, v).await? || super::group_names::name_is_group(&mut tx, v).await? {
            return Err(conflict("this username is taken"));
        }
        // An alias, of this account or of another one (locking read: see add_alias).
        if alias_owner(&mut tx, v).await?.is_some() {
            return Err(conflict("this username is taken"));
        }
    }
    reserve_released_username(&st, &mut tx, &p.account).await?;
    match sqlx::query!("UPDATE accounts SET username = ? WHERE id = ?", &value, &p.account)
        .execute(&mut *tx)
        .await
    {
        Err(e) if is_duplicate_key(&e) => return Err(conflict("this username is taken")),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    // A username link encrypts the old username: it would now point to the wrong name.
    sqlx::query!("DELETE FROM username_links WHERE account_id = ?", &p.account)
        .execute(&mut *tx)
        .await?;
    if let Some(v) = &value {
        // Our own (or an expired) reservation of the new name is used up.
        use_up_reservation(&mut tx, v, &p.account).await?;
    }
    tx.commit().await?;
    Ok(no_content())
}

/// GET /v1/directory/username/{username}
pub async fn directory_username(
    State(st): State<AppState>,
    p: Principal,
    Path(username): Path<String>,
) -> ApiResult {
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let (u, ok) = normalize_username(&username);
    if !ok {
        return Err(not_found("unknown account"));
    }
    match write_directory_entry(&st, "username", &u).await {
        // Nobody's username: maybe an alias. The entry then names the alias in place of the
        // account's username (`via_alias` tells apps it is one), so whoever looked up an
        // alias is not handed the main name with it. That is a courtesy, not secrecy: the
        // entry is the same account, with the same number and identity key.
        Err(e) if e.status == StatusCode::NOT_FOUND => {
            let owner = sqlx::query("SELECT account_id, display_name FROM username_aliases WHERE alias = ?")
                .bind(&u)
                .fetch_optional(&st.db)
                .await?;
            let Some(owner) = owner else {
                return Err(e);
            };
            let mut entry = directory_entry(&st, "id", &owner.string("account_id")).await?;
            entry["username"] = json!(u);
            entry["via_alias"] = json!(u);
            // The name the owner gave this alias (migration 0025), if any.
            if let Some(name) = owner.opt_string("display_name") {
                entry["alias_name"] = json!(name);
            }
            Ok(reply(StatusCode::OK, entry))
        }
        r => r,
    }
}

#[derive(Deserialize)]
struct UsernameLinkRequest {
    #[serde(with = "b64")]
    encrypted_username: Vec<u8>,
}

/// PUT /v1/account/username/link {"encrypted_username": b64} -> {"handle": uuid}
///
/// Creates (or replaces, which is how a link is reset) the account's username link. The
/// blob is encrypted by the client with a key that only exists in the link itself, so the
/// server learns nothing beyond "this random handle belongs to this account".
pub async fn put_username_link(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let req: UsernameLinkRequest = parse_json(body, MAX_JSON_BODY).await?;
    if req.encrypted_username.len() < 28 || req.encrypted_username.len() > MAX_ENCRYPTED_USERNAME {
        return Err(bad_request("encrypted_username has an invalid size"));
    }
    let mut tx = st.db.begin().await?;
    let row = sqlx::query!("SELECT username AS `username: String` FROM accounts WHERE id = ? FOR UPDATE", &p.account)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Err(unauthorized("account not found"));
    };
    if row.username.is_none() {
        return Err(conflict("set a username first"));
    }
    let handle = ids::new_uuid();
    sqlx::query!("DELETE FROM username_links WHERE account_id = ?", &p.account)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "INSERT INTO username_links (handle, account_id, encrypted_username, created_at) VALUES (?, ?, ?, ?)",
        &handle,
        &p.account,
        &req.encrypted_username,
        crate::now_millis()
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(reply(StatusCode::OK, json!({ "handle": handle })))
}

/// GET /v1/account/username/link -> {"handle": uuid} (404 when there is none)
pub async fn get_own_username_link(State(st): State<AppState>, p: Principal) -> ApiResult {
    let row = sqlx::query!("SELECT handle AS `handle: String` FROM username_links WHERE account_id = ?", &p.account)
        .fetch_optional(&st.db)
        .await?;
    match row {
        Some(r) => Ok(reply(StatusCode::OK, json!({ "handle": r.handle }))),
        None => Err(not_found("no username link")),
    }
}

/// DELETE /v1/account/username/link
pub async fn delete_username_link(State(st): State<AppState>, p: Principal) -> ApiResult {
    sqlx::query!("DELETE FROM username_links WHERE account_id = ?", &p.account)
        .execute(&st.db)
        .await?;
    Ok(no_content())
}

/// GET /v1/username/link/{handle} -> {"encrypted_username": b64}
pub async fn resolve_username_link(
    State(st): State<AppState>,
    p: Principal,
    Path(handle): Path<String>,
) -> ApiResult {
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let handle = path_uuid("handle", &handle)?;
    let row = sqlx::query!("SELECT encrypted_username FROM username_links WHERE handle = ?", &handle)
        .fetch_optional(&st.db)
        .await?;
    if let Some(r) = row {
        return Ok(reply(
            StatusCode::OK,
            json!({ "encrypted_username": b64::encode(&r.encrypted_username) }),
        ));
    }
    // The link of an alias: same reply, the app cannot tell (and need not).
    let row = sqlx::query("SELECT encrypted_alias FROM username_aliases WHERE link_handle = ?")
        .bind(&handle)
        .fetch_optional(&st.db)
        .await?;
    match row.and_then(|r| r.opt_bytes("encrypted_alias")) {
        Some(blob) => Ok(reply(StatusCode::OK, json!({ "encrypted_username": b64::encode(&blob) }))),
        None => Err(not_found("unknown username link")),
    }
}

// --- aliases ---------------------------------------------------------------------------
//
// More names that lead to the same account (migration 0024). An alias obeys the rules of a
// username and shares its namespace: it is never equal to a username, another alias, a
// bot's name, a blocked name or a name still reserved for someone else. An account holds at
// most `username_alias_limit` of them; official accounts (the operator's badge) any number.
// A removed alias stays reserved for its account like a released username.
//
// An alias may have a display name (migration 0025), shown to whoever finds the account
// through it. It is public like the alias: the directory hands it to anyone who looks the
// alias up.

#[derive(Deserialize)]
struct AliasRequest {
    #[serde(default)]
    alias: String,
    /// Absent: no name (on an alias the account already has: its name is left alone).
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct AliasNameRequest {
    /// null or empty: the alias has no name any more.
    #[serde(default)]
    name: Option<String>,
}

/// Longest display name of an alias, in characters (as a profile name in the apps).
const ALIAS_NAME_MAX: usize = 64;

/// A display name as it is stored: no control or invisible formatting characters, runs of
/// white space as one space, trimmed, at most ALIAS_NAME_MAX characters. None: no name.
fn clean_alias_name(input: &str) -> Option<String> {
    let visible: String = input
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        // Bidirectional overrides and zero-width characters: a name must look like what it is.
        .filter(|c| !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'))
        .collect();
    let name: String = visible.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(ALIAS_NAME_MAX).collect();
    let name = name.trim_end().to_string();
    (!name.is_empty()).then_some(name)
}

/// The account that holds `name` as an alias. A locking read: together with the locking
/// read of `accounts.username` in `add_alias`, a username and an alias being set to the same
/// name at the same moment cannot both go through (one of the two transactions fails).
pub(crate) async fn alias_owner(tx: &mut Transaction<'_, MySql>, name: &str) -> Result<Option<String>, sqlx::Error> {
    Ok(sqlx::query("SELECT account_id FROM username_aliases WHERE alias = ? FOR UPDATE")
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.string("account_id")))
}

/// Keeps the aliases of `account` reserved for it (its deletion is about to remove them).
pub(crate) async fn reserve_released_aliases(
    st: &AppState,
    tx: &mut Transaction<'_, MySql>,
    account: &str,
) -> Result<(), sqlx::Error> {
    if st.cfg.username_reservation_days == 0 {
        return Ok(());
    }
    let expires_at = crate::now_millis() + st.cfg.username_reservation_days * 86_400_000;
    sqlx::query(
        "INSERT INTO username_reservations (username, account_id, expires_at)
         SELECT alias, account_id, ? FROM username_aliases WHERE account_id = ?
         ON DUPLICATE KEY UPDATE account_id = VALUES(account_id), expires_at = VALUES(expires_at)",
    )
    .bind(expires_at)
    .bind(account)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// How many aliases `account` may hold; None: any number (an official account).
async fn alias_limit(st: &AppState, tx: &mut Transaction<'_, MySql>, account: &str) -> Result<Option<i64>, sqlx::Error> {
    let official = sqlx::query("SELECT 1 FROM operator_badges WHERE account_id = ?")
        .bind(account)
        .fetch_optional(&mut **tx)
        .await?
        .is_some();
    Ok(if official { None } else { Some(st.cfg.username_alias_limit) })
}

/// GET /v1/account/aliases -> {"aliases": [{"alias", "name", "created_at", "link_handle"}], "limit": n | null}
pub async fn list_aliases(State(st): State<AppState>, p: Principal) -> ApiResult {
    let mut tx = st.db.begin().await?;
    let rows = sqlx::query("SELECT alias, display_name, created_at, link_handle FROM username_aliases WHERE account_id = ? ORDER BY created_at, alias")
        .bind(&p.account)
        .fetch_all(&mut *tx)
        .await?;
    let limit = alias_limit(&st, &mut tx, &p.account).await?;
    let aliases: Vec<_> = rows
        .iter()
        .map(|r| json!({"alias": r.string("alias"), "name": r.opt_string("display_name"), "created_at": r.i64("created_at"), "link_handle": r.opt_string("link_handle")}))
        .collect();
    Ok(reply(StatusCode::OK, json!({ "aliases": aliases, "limit": limit })))
}

/// POST /v1/account/aliases {"alias": "name", "name"?: "display name"} -> {"alias", "name", "created_at"}
pub async fn add_alias(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    st.rate_limit(&format!("username:change:{}", p.account), st.limits.username_change_account)?;
    let req: AliasRequest = parse_json(body, MAX_JSON_BODY).await?;
    let (alias, ok) = normalize_username(&req.alias);
    if !ok {
        return Err(bad_request(
            "an alias must be 3-32 characters: letters, digits, _ or ., starting with a letter",
        ));
    }
    if !discriminator_ok(&alias) {
        return Err(bad_request(
            "the number after the last . must have 2-9 digits, not all zeros, and no leading zero unless it has 2 digits",
        ));
    }
    let name = req.name.as_deref().and_then(clean_alias_name);
    let taken = || conflict("this username is taken").with("reason", "username_taken");
    let mut tx = st.db.begin().await?;
    // The account row is the lock that orders this account's alias changes (the count below).
    if sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE").bind(&p.account).fetch_optional(&mut *tx).await?.is_none() {
        return Err(unauthorized("account not found"));
    }
    match alias_owner(&mut tx, &alias).await? {
        Some(owner) if owner == p.account => {
            // Adding it again changes nothing, except a name that came with the request.
            if req.name.is_some() {
                sqlx::query("UPDATE username_aliases SET display_name = ? WHERE alias = ?").bind(&name).bind(&alias).execute(&mut *tx).await?;
            }
            let row = sqlx::query("SELECT created_at, display_name FROM username_aliases WHERE alias = ?").bind(&alias).fetch_one(&mut *tx).await?;
            tx.commit().await?;
            return Ok(reply(
                StatusCode::OK,
                json!({"alias": alias, "name": row.opt_string("display_name"), "created_at": row.i64("created_at")}),
            ));
        }
        Some(_) => return Err(taken()),
        None => {}
    }
    if let Some(limit) = alias_limit(&st, &mut tx, &p.account).await? {
        let count = sqlx::query("SELECT COUNT(*) AS v FROM username_aliases WHERE account_id = ?")
            .bind(&p.account)
            .fetch_one(&mut *tx)
            .await?
            .i64("v");
        if count >= limit {
            return Err(conflict(format!("an account can have at most {limit} aliases"))
                .with("reason", "alias_limit")
                .with("limit", limit));
        }
    }
    if crate::admin::usernames::is_blocked(&mut tx, &alias).await? {
        return Err(conflict("this username is not available").with("reason", "username_taken"));
    }
    if reserved_for_another(&mut tx, &alias, &p.account).await? {
        return Err(taken());
    }
    if super::bots::username_is_bot(&mut tx, &alias).await? || super::group_names::name_is_group(&mut tx, &alias).await? {
        return Err(taken());
    }
    // Someone's username, this account's included (locking read, see alias_owner).
    if sqlx::query("SELECT id FROM accounts WHERE username = ? FOR UPDATE").bind(&alias).fetch_optional(&mut *tx).await?.is_some() {
        return Err(taken());
    }
    let now = crate::now_millis();
    match sqlx::query("INSERT INTO username_aliases (alias, account_id, created_at, display_name) VALUES (?, ?, ?, ?)")
        .bind(&alias)
        .bind(&p.account)
        .bind(now)
        .bind(&name)
        .execute(&mut *tx)
        .await
    {
        Err(e) if is_duplicate_key(&e) => return Err(taken()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    // Our own (or an expired) reservation of the name is used up.
    use_up_reservation(&mut tx, &alias, &p.account).await?;
    tx.commit().await?;
    Ok(reply(StatusCode::OK, json!({"alias": alias, "name": name, "created_at": now})))
}

/// PUT /v1/account/aliases/{alias} {"name": "display name" | null} -> {"alias", "name"}
///
/// Sets, changes or (null / empty) removes the display name of one of the account's aliases.
pub async fn update_alias(State(st): State<AppState>, p: Principal, Path(alias): Path<String>, body: Body) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let req: AliasNameRequest = parse_json(body, MAX_JSON_BODY).await?;
    let (alias, ok) = normalize_username(&alias);
    if !ok {
        return Err(not_found("unknown alias"));
    }
    let name = req.name.as_deref().and_then(clean_alias_name);
    // Not rows_affected: setting the name it already has is not an unknown alias.
    let mut tx = st.db.begin().await?;
    let held = sqlx::query("SELECT alias FROM username_aliases WHERE alias = ? AND account_id = ? FOR UPDATE")
        .bind(&alias)
        .bind(&p.account)
        .fetch_optional(&mut *tx)
        .await?;
    if held.is_none() {
        return Err(not_found("unknown alias"));
    }
    sqlx::query("UPDATE username_aliases SET display_name = ? WHERE alias = ?").bind(&name).bind(&alias).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(reply(StatusCode::OK, json!({"alias": alias, "name": name})))
}

/// DELETE /v1/account/aliases/{alias}
pub async fn delete_alias(State(st): State<AppState>, p: Principal, Path(alias): Path<String>) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    st.rate_limit(&format!("username:change:{}", p.account), st.limits.username_change_account)?;
    let (alias, ok) = normalize_username(&alias);
    if !ok {
        return Err(not_found("unknown alias"));
    }
    let mut tx = st.db.begin().await?;
    // The account row orders this account's alias and reservation changes.
    if sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE").bind(&p.account).fetch_optional(&mut *tx).await?.is_none() {
        return Err(unauthorized("account not found"));
    }
    let done = sqlx::query("DELETE FROM username_aliases WHERE alias = ? AND account_id = ?")
        .bind(&alias)
        .bind(&p.account)
        .execute(&mut *tx)
        .await?;
    if done.rows_affected() == 0 {
        return Err(not_found("unknown alias"));
    }
    // Still this account's for a while: an alias already printed somewhere cannot be taken
    // over by someone else the moment it is removed.
    if st.cfg.username_reservation_days > 0 {
        let expires_at = crate::now_millis() + st.cfg.username_reservation_days * 86_400_000;
        sqlx::query(
            "INSERT INTO username_reservations (username, account_id, expires_at) VALUES (?, ?, ?)
             ON DUPLICATE KEY UPDATE account_id = VALUES(account_id), expires_at = VALUES(expires_at)",
        )
        .bind(&alias)
        .bind(&p.account)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        trim_reservations(&mut tx, &p.account).await?;
    }
    tx.commit().await?;
    Ok(no_content())
}

/// PUT /v1/account/aliases/{alias}/link {"encrypted_username": b64} -> {"handle": uuid}
///
/// The shareable link of one alias: like `put_username_link`, with the alias as the name.
/// Asking again replaces the handle, so links shared before stop working.
pub async fn put_alias_link(
    State(st): State<AppState>,
    p: Principal,
    Path(alias): Path<String>,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("username:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let req: UsernameLinkRequest = parse_json(body, MAX_JSON_BODY).await?;
    if req.encrypted_username.len() < 28 || req.encrypted_username.len() > MAX_ENCRYPTED_USERNAME {
        return Err(bad_request("encrypted_username has an invalid size"));
    }
    let (alias, ok) = normalize_username(&alias);
    if !ok {
        return Err(not_found("unknown alias"));
    }
    let handle = ids::new_uuid();
    let done = sqlx::query("UPDATE username_aliases SET link_handle = ?, encrypted_alias = ? WHERE alias = ? AND account_id = ?")
        .bind(&handle)
        .bind(&req.encrypted_username)
        .bind(&alias)
        .bind(&p.account)
        .execute(&st.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(not_found("unknown alias"));
    }
    Ok(reply(StatusCode::OK, json!({ "handle": handle })))
}

#[cfg(test)]
mod tests {
    use super::{clean_alias_name, discriminator_ok, normalize_username};

    #[test]
    fn alias_names_are_cleaned() {
        assert_eq!(clean_alias_name("  Ana \t Pop\n"), Some("Ana Pop".into()));
        assert_eq!(clean_alias_name("Sup\u{202E}port\u{200B}\u{0007}"), Some("Support".into()));
        assert_eq!(clean_alias_name(" \u{200B} "), None);
        assert_eq!(clean_alias_name(""), None);
        let long = clean_alias_name(&"é".repeat(200)).unwrap();
        assert_eq!(long.chars().count(), 64);
    }

    #[test]
    fn discriminators() {
        for ok in ["alice", "alice.01", "alice.09", "alice.10", "alice.123456789", "a.b", "a_b.c1", "a.b.42"] {
            assert!(discriminator_ok(ok), "{ok}");
        }
        for bad in ["alice.0", "alice.1", "alice.00", "alice.000", "alice.012", "alice.1234567890"] {
            assert!(!discriminator_ok(bad), "{bad}");
        }
        // Old-style names with a dotted number are still accepted by the lookup normalizer.
        assert!(normalize_username("bob.1").1);
    }

    #[test]
    fn usernames() {
        assert_eq!(normalize_username(" @Alice_1 "), ("alice_1".into(), true));
        assert!(!normalize_username("al").1);
        assert!(!normalize_username("1alice").1);
        assert!(!normalize_username("a..b").1);
        // Look-alikes and other scripts are refused, not folded onto ASCII.
        assert!(!normalize_username("\u{212A}ate").1);
        assert!(!normalize_username("p\u{0430}ypal").1);
        assert!(!normalize_username("\u{130}nes").1);
    }
}
