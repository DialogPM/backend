//! Registration, login, recovery and account settings (API sections 3-4).

use std::collections::BTreeSet;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use sqlx::{MySql, Transaction};
use subtle::ConstantTimeEq;
use tracing::{error, info, warn};

use super::groups::{lock_group, push_group_updated, remove_members_tx, GroupChange};
use super::totp::{check_totp, totp_enabled};
use super::{no_content, query_strings, reply};
use crate::auth::Principal;
use crate::db::{is_duplicate_key, RowExt};
use crate::error::{bad_request, forbidden, internal_from, unauthorized, ApiError, ApiResult};
use crate::ids;
use crate::state::AppState;
use crate::validate::{
    b64, hash_auth_key, parse_json, parse_kdf, require_len, require_range, valid_phone, DeviceInfo,
    AUTH_KEY_LEN, EC_PUBLIC_KEY_LEN, MAX_DEVICE_ID, MAX_JSON_BODY, MAX_WRAPPED_KEY_LEN,
    RECOVERY_PUB_KEY_LEN,
};

const RECOVERY_CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;
const RECOVERY_CONTEXT: &str = "chatapp-recover-v1:";
const PHONE_CODE_TTL_MS: i64 = 10 * 60 * 1000;
const PHONE_CODE_MAX_ATTEMPTS: i64 = 5;
const MAX_NUMBER_ATTEMPTS: usize = 20;
pub(super) const ED25519_SIGNATURE_LEN: usize = 64;

/// A login with a wrong number or password (counted for the admin security overview).
fn failed_login() -> ApiError {
    crate::metrics::inc(&crate::metrics::FAILED_AUTH_LOGINS);
    unauthorized("invalid number or password")
}

fn too_many_devices() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "too_many_devices",
        "device limit reached",
    )
}

/// Compared against when the account does not exist, so that unknown numbers and wrong
/// passwords take the same code path.
fn dummy_auth_hash() -> Vec<u8> {
    Sha256::digest(b"chatapp-dummy-auth-key").to_vec()
}

fn raw_json(s: String) -> Result<Box<RawValue>, ApiError> {
    RawValue::from_string(s).map_err(|e| internal_from("invalid stored json", e))
}

/// Allocates the smallest free device id for `account` (which must be locked by the caller's
/// transaction) and inserts the device with a fresh token. An account at its device limit is
/// refused.
pub async fn create_device(
    st: &AppState,
    tx: &mut Transaction<'_, MySql>,
    account: &str,
    d: &DeviceInfo,
) -> Result<(i64, String), ApiError> {
    let (device_id, token, _) = create_device_or_replace(st, tx, account, d, false).await?;
    Ok((device_id, token))
}

/// Like [`create_device`], for a login whose password (and second factor) was checked: whoever
/// signs in with the password has no device at hand to unlink another from, so at the device
/// limit the device idle the longest gives up its place, if it is idle enough
/// ([`idle_device`]). Returns the replaced device too: once the transaction is committed, the
/// caller passes it to [`login_replaced`].
pub(super) async fn create_login_device(
    st: &AppState,
    tx: &mut Transaction<'_, MySql>,
    account: &str,
    d: &DeviceInfo,
) -> Result<(i64, String, Option<i64>), ApiError> {
    create_device_or_replace(st, tx, account, d, true).await
}

/// After the commit of a login that took the place of `replaced` (if any).
pub(super) fn login_replaced(st: &AppState, account: &str, device_id: i64, replaced: Option<i64>) {
    let Some(old) = replaced else { return };
    super::devices::after_unlink(st, account, old);
    info!(account = %account, device = old, new_device = device_id, "idle device unlinked to make room for a login");
}

/// The device a login may replace: the one idle the longest among those without an open
/// connection, if it was not used for `hours` (0 = never). `devices`: (id, last activity).
fn idle_device(devices: &[(i64, i64)], connected: &[i64], now: i64, hours: i64) -> Option<i64> {
    if hours <= 0 {
        return None;
    }
    // The last activity is noted at most once per interval: it may be that much later.
    let idle_ms = hours * 3_600_000 + crate::auth::LAST_SEEN_UPDATE_INTERVAL;
    devices
        .iter()
        .filter(|(id, seen)| !connected.contains(id) && now - seen >= idle_ms)
        .min_by_key(|(id, seen)| (*seen, *id))
        .map(|(id, _)| *id)
}

async fn create_device_or_replace(
    st: &AppState,
    tx: &mut Transaction<'_, MySql>,
    account: &str,
    d: &DeviceInfo,
    replace_idle: bool,
) -> Result<(i64, String, Option<i64>), ApiError> {
    // Banned accounts (admin CLI `reports ban-account`) cannot log in or link devices.
    let banned = sqlx::query!("SELECT id FROM accounts WHERE id = ? AND banned_at IS NOT NULL", account)
        .fetch_optional(&mut **tx)
        .await?;
    if banned.is_some() {
        return Err(forbidden("this account has been banned"));
    }
    let rows = sqlx::query!("SELECT device_id AS `device_id: i64` FROM devices WHERE account_id = ? FOR UPDATE", account)
        .fetch_all(&mut **tx)
        .await?;
    let used: BTreeSet<i64> = rows.iter().map(|r| r.device_id).collect();
    let settings = st.settings.get();
    let mut replaced = None;
    if used.len() as i64 >= settings.max_devices {
        if !replace_idle {
            return Err(too_many_devices());
        }
        // (Locking, like the read above: the current values, not those of the snapshot.)
        let devices: Vec<(i64, i64)> = sqlx::query(
            "SELECT device_id, GREATEST(last_seen_at, created_at) AS active_at FROM devices WHERE account_id = ? FOR UPDATE",
        )
        .bind(account)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|r| (r.i64("device_id"), r.i64("active_at")))
        .collect();
        let old = idle_device(
            &devices,
            &st.hub.connected_devices(account),
            crate::now_millis(),
            settings.login_replaces_idle_device_hours,
        )
        .ok_or_else(too_many_devices)?;
        super::devices::unlink_tx(tx, account, old).await?;
        replaced = Some(old);
    }
    // `used` still has the replaced device: its id is not given to the new one (unless no other
    // is left), so that nobody takes one for the other.
    let device_id = (1..=MAX_DEVICE_ID)
        .find(|id| !used.contains(id))
        .or(replaced)
        .ok_or_else(too_many_devices)?;
    let (device_id, token) = insert_device(tx, account, device_id, d).await?;
    Ok((device_id, token, replaced))
}

/// The first device of an account created in this same transaction: nothing to look up (the
/// account cannot be banned and has no devices), and above all nothing to lock. The locking
/// read of `create_device` finds no rows for a new account and so locks a gap of the index,
/// which the inserts of other registrations running at the same time then wait on, each for
/// the other: under a wave of registrations MySQL ended some of them as deadlocks.
async fn create_first_device(
    tx: &mut Transaction<'_, MySql>,
    account: &str,
    d: &DeviceInfo,
) -> Result<(i64, String), ApiError> {
    insert_device(tx, account, 1, d).await
}

async fn insert_device(
    tx: &mut Transaction<'_, MySql>,
    account: &str,
    device_id: i64,
    d: &DeviceInfo,
) -> Result<(i64, String), ApiError> {
    let (token, hash) = ids::new_token();
    let now = crate::now_millis();
    sqlx::query!(
        "INSERT INTO devices
         (account_id, device_id, name, platform, registration_id, token_hash, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        account,
        device_id,
        &d.name,
        &d.platform,
        d.registration_id,
        &hash,
        now,
        now
    )
    .execute(&mut **tx)
    .await?;
    // A new device (registration, login, recovery, link) is activity of the account.
    sqlx::query("UPDATE accounts SET last_active_at = ? WHERE id = ?")
        .bind(now)
        .bind(account)
        .execute(&mut **tx)
        .await?;
    crate::metrics::bump(crate::metrics::NEW_DEVICES, 1);
    Ok((device_id, token))
}

#[derive(Deserialize)]
struct RegisterRequest {
    #[serde(default)]
    kdf: Option<Box<RawValue>>,
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default, with = "b64")]
    wrapped_account_key: Vec<u8>,
    #[serde(default, with = "b64")]
    identity_key: Vec<u8>,
    #[serde(default, with = "b64")]
    recovery_public_key: Vec<u8>,
    #[serde(default)]
    device: Option<DeviceInfo>,
    /// Solution of a POST /v1/accounts/challenge proof-of-work (when the server requires one).
    #[serde(default)]
    pow: Option<super::security::PowSolution>,
}

pub async fn register(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("register:ip:{}", st.client_ip(&headers, peer)),
        st.limits.register_ip,
    )?;
    if !st.settings.get().registration_enabled {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "registration_disabled",
            "registration is disabled on this server",
        ));
    }
    let req: RegisterRequest = parse_json(body, MAX_JSON_BODY).await?;
    let kdf = parse_kdf(req.kdf.as_deref())?;
    require_len("auth_key", &req.auth_key, AUTH_KEY_LEN)?;
    require_range(
        "wrapped_account_key",
        &req.wrapped_account_key,
        1,
        MAX_WRAPPED_KEY_LEN,
    )?;
    require_len("identity_key", &req.identity_key, EC_PUBLIC_KEY_LEN)?;
    require_len(
        "recovery_public_key",
        &req.recovery_public_key,
        RECOVERY_PUB_KEY_LEN,
    )?;
    let device = DeviceInfo::validate(req.device.as_ref())?;
    super::security::check_registration_pow(&st, req.pow.as_ref()).await?;

    let account_id = ids::new_uuid();
    let mut tx = st.db.begin().await?;
    let now = crate::now_millis();
    let mut number = String::new();
    for _ in 0..MAX_NUMBER_ATTEMPTS {
        let candidate = ids::new_account_number();
        let res = sqlx::query!(
            "INSERT INTO account_numbers (number, account_id, created_at) VALUES (?, ?, ?)",
            &candidate,
            &account_id,
            now
        )
        .execute(&mut *tx)
        .await;
        match res {
            Err(e) if is_duplicate_key(&e) => continue, // collision with an existing or deleted number
            Err(e) => return Err(e.into()),
            Ok(_) => {
                number = candidate;
                break;
            }
        }
    }
    if number.is_empty() {
        return Err(internal_from(
            "register",
            "could not allocate a unique account number",
        ));
    }
    sqlx::query!(
        "INSERT INTO accounts
         (id, number, auth_key_hash, kdf, wrapped_account_key, identity_key, recovery_public_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &account_id,
        &number,
        hash_auth_key(&req.auth_key),
        &kdf,
        &req.wrapped_account_key,
        &req.identity_key,
        &req.recovery_public_key,
        now
    )
    .execute(&mut *tx)
    .await?;
    let (device_id, token) = create_first_device(&mut tx, &account_id, device).await?;
    tx.commit().await?;
    crate::metrics::bump(crate::metrics::REGISTRATIONS, 1);
    if let Some(country) = st.client_country(&headers, peer) {
        crate::metrics::bump_country(crate::metrics::COUNTRY_REGISTRATIONS, country);
    }
    info!(account = %account_id, "account registered");
    // Into the key transparency log right away, so contacts can verify the key at once.
    crate::keytrans::sequence_now(&st.db, &account_id, &req.identity_key, now).await;
    Ok(reply(
        StatusCode::OK,
        json!({"account_id": account_id, "number": number, "device_id": device_id, "token": token}),
    ))
}

#[derive(Deserialize)]
struct NumberRequest {
    #[serde(default)]
    number: String,
}

#[derive(Serialize)]
struct KdfResponse {
    kdf: Box<RawValue>,
}

pub async fn prelogin(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("prelogin:ip:{}", st.client_ip(&headers, peer)),
        st.limits.login_ip,
    )?;
    let req: NumberRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !ids::valid_number(&req.number) {
        return Err(bad_request("number must be 16 digits"));
    }
    st.rate_limit(
        &format!("prelogin:number:{}", req.number),
        st.limits.login_number,
    )?;
    let row = sqlx::query!("SELECT kdf AS `kdf: String` FROM accounts WHERE number = ?", &req.number)
        .fetch_optional(&st.db)
        .await?;
    let kdf = match row {
        Some(r) => r.kdf,
        None => crate::validate::fake_kdf(&st.cfg.server_secret, &req.number),
    };
    Ok(reply(
        StatusCode::OK,
        KdfResponse {
            kdf: raw_json(kdf)?,
        },
    ))
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default)]
    number: String,
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default)]
    device: Option<DeviceInfo>,
    /// Current two-step verification code, when the account has it enabled.
    #[serde(default)]
    totp: String,
    /// Name shown to the account's devices when the login needs their approval (clients
    /// that encrypt device names send only a placeholder in `device`).
    #[serde(default)]
    display_name: String,
}

struct AccountSecrets {
    id: String,
    auth_key_hash: Vec<u8>,
    wrapped_account_key: Vec<u8>,
    identity_key: Vec<u8>,
    recovery_public_key: Vec<u8>,
}

async fn load_account_by_number(
    st: &AppState,
    number: &str,
) -> Result<Option<AccountSecrets>, sqlx::Error> {
    let row = sqlx::query!(
        "SELECT id AS `id: String`, auth_key_hash, wrapped_account_key, identity_key, recovery_public_key
         FROM accounts WHERE number = ?",
        number
    )
    .fetch_optional(&st.db)
    .await?;
    Ok(row.map(|r| AccountSecrets {
        id: r.id,
        auth_key_hash: r.auth_key_hash,
        wrapped_account_key: r.wrapped_account_key,
        identity_key: r.identity_key,
        recovery_public_key: r.recovery_public_key,
    }))
}

pub async fn login(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("login:ip:{}", st.client_ip(&headers, peer)),
        st.limits.login_ip,
    )?;
    let req: LoginRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !ids::valid_number(&req.number) {
        return Err(bad_request("number must be 16 digits"));
    }
    st.rate_limit(
        &format!("login:number:{}", req.number),
        st.limits.login_number,
    )?;
    require_len("auth_key", &req.auth_key, AUTH_KEY_LEN)?;
    let device = DeviceInfo::validate(req.device.as_ref())?;
    let acct = load_account_by_number(&st, &req.number).await?;
    let expected = match &acct {
        Some(a) => a.auth_key_hash.clone(),
        None => dummy_auth_hash(),
    };
    let matches = bool::from(hash_auth_key(&req.auth_key).as_slice().ct_eq(&expected));
    let acct = match acct {
        Some(a) if matches => a,
        _ => return Err(failed_login()),
    };

    let mut tx = st.db.begin().await?;
    // Lock the account row and re-check the password inside the transaction (it may have
    // been changed or the account deleted concurrently).
    let row = sqlx::query!("SELECT auth_key_hash FROM accounts WHERE id = ? FOR UPDATE", &acct.id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Err(failed_login());
    };
    if !bool::from(
        row.auth_key_hash
            .as_slice()
            .ct_eq(&hash_auth_key(&req.auth_key)),
    ) {
        return Err(failed_login());
    }
    check_totp(&st, &mut tx, &acct.id, &req.totp).await?;
    if super::security::login_approval_required(&mut tx, &acct.id).await? {
        // The device is created (and the wrapped account key handed out) only once one of
        // the account's devices approves (POST /v1/auth/login/poll).
        let pending = super::security::create_login_request(&mut tx, &acct.id, device, &req.display_name).await?;
        tx.commit().await?;
        st.hub
            .send_event(&acct.id, 0, &json!({"kind": "login_request"}));
        info!(account = %acct.id, "login waiting for approval");
        return Ok(reply(StatusCode::ACCEPTED, pending));
    }
    let (device_id, token, replaced) = create_login_device(&st, &mut tx, &acct.id, device).await?;
    tx.commit().await?;
    login_replaced(&st, &acct.id, device_id, replaced);
    st.hub
        .send_event(&acct.id, device_id, &json!({"kind": "devices_changed"}));
    Ok(reply(
        StatusCode::OK,
        json!({
            "account_id": acct.id,
            "number": req.number,
            "device_id": device_id,
            "token": token,
            "wrapped_account_key": b64::encode(&acct.wrapped_account_key),
            "identity_key": b64::encode(&acct.identity_key),
        }),
    ))
}

pub async fn recover_challenge(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("recover:ip:{}", st.client_ip(&headers, peer)),
        st.limits.recover_ip,
    )?;
    let req: NumberRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !ids::valid_number(&req.number) {
        return Err(bad_request("number must be 16 digits"));
    }
    let challenge = ids::random_bytes(32);
    let row = sqlx::query!("SELECT id AS `id: String` FROM accounts WHERE number = ?", &req.number)
        .fetch_optional(&st.db)
        .await?;
    // Unknown number: return a random challenge and store nothing.
    if row.is_none() && restorable(&st, &req.number).await?.is_some() {
        // Deleted for inactivity: the recovery phrase restores the account.
        let now = crate::now_millis();
        sqlx::query("DELETE FROM account_restore_challenges WHERE number = ? AND expires_at < ?")
            .bind(&req.number)
            .bind(now)
            .execute(&st.db)
            .await?;
        sqlx::query("INSERT INTO account_restore_challenges (challenge, number, expires_at) VALUES (?, ?, ?)")
            .bind(&challenge)
            .bind(&req.number)
            .bind(now + RECOVERY_CHALLENGE_TTL_MS)
            .execute(&st.db)
            .await?;
    }
    if let Some(row) = row {
        let account_id = row.id;
        let now = crate::now_millis();
        sqlx::query!("DELETE FROM recovery_challenges WHERE account_id = ? AND expires_at < ?", &account_id, now)
            .execute(&st.db)
            .await?;
        sqlx::query!(
            "INSERT INTO recovery_challenges (challenge, account_id, expires_at) VALUES (?, ?, ?)",
            &challenge,
            &account_id,
            now + RECOVERY_CHALLENGE_TTL_MS
        )
        .execute(&st.db)
        .await?;
    }
    Ok(reply(
        StatusCode::OK,
        json!({"challenge": b64::encode(&challenge)}),
    ))
}

#[derive(Deserialize)]
struct RecoverRequest {
    #[serde(default)]
    number: String,
    #[serde(default, with = "b64")]
    challenge: Vec<u8>,
    #[serde(default, with = "b64")]
    signature: Vec<u8>,
    #[serde(default)]
    kdf: Option<Box<RawValue>>,
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default, with = "b64")]
    wrapped_account_key: Vec<u8>,
    #[serde(default)]
    device: Option<DeviceInfo>,
    /// The recovery key of the new recovery phrase the client made, and the copy of the
    /// account secret that phrase opens (both or neither; apps before the audit of
    /// 17 December 2026 send neither and the phrase stays as it was).
    #[serde(default, with = "b64")]
    new_recovery_public_key: Vec<u8>,
    #[serde(default, with = "b64")]
    recovery_box: Vec<u8>,
}

/// Largest copy of the account secret kept for the recovery phrase (accounts.recovery_box).
const MAX_RECOVERY_BOX_LEN: usize = 256;

impl RecoverRequest {
    /// The new recovery key and copy, if the client replaces the recovery phrase.
    fn new_phrase(&self) -> Result<Option<(&[u8], &[u8])>, ApiError> {
        if self.new_recovery_public_key.is_empty() && self.recovery_box.is_empty() {
            return Ok(None);
        }
        require_len("new_recovery_public_key", &self.new_recovery_public_key, RECOVERY_PUB_KEY_LEN)?;
        require_range("recovery_box", &self.recovery_box, 1, MAX_RECOVERY_BOX_LEN)?;
        Ok(Some((&self.new_recovery_public_key, &self.recovery_box)))
    }
}

/// The recovery phrase of an account recovered before opens a copy of the account secret
/// (recovery_box), not the secret itself. An app that does not know this would store what
/// the phrase derives as the account secret and break the account: it must be updated.
fn phrase_needs_newer_app() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "update_required",
        "this account's recovery phrase needs a newer version of the app",
    )
}

/// The transactional part of recovery (retried on deadlock; the challenge stays consumed).
async fn recover_tx(st: &AppState, account: &str, req: &RecoverRequest, kdf: &str, device: &DeviceInfo) -> Result<(i64, String, Vec<i64>), ApiError> {
    let mut tx = st.db.begin().await?;
    let exists = sqlx::query!("SELECT id FROM accounts WHERE id = ? FOR UPDATE", account)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_none() {
        return Err(unauthorized("recovery failed"));
    }
    sqlx::query!("UPDATE accounts SET auth_key_hash = ?, kdf = ?, wrapped_account_key = ?, totp_secret = NULL, totp_pending = NULL WHERE id = ?", hash_auth_key(&req.auth_key), kdf, &req.wrapped_account_key, account)
        .execute(&mut *tx)
        .await?;
    // Whoever recovers may be evicting someone who holds the account secret (from a stolen
    // device, or through a passkey). The old phrase stops working once the client gives a new
    // one, and every passkey goes: each holds a copy of the secret its holder can open.
    if let Some((public_key, recovery_box)) = req.new_phrase()? {
        sqlx::query("UPDATE accounts SET recovery_public_key = ?, recovery_box = ? WHERE id = ?")
            .bind(public_key)
            .bind(recovery_box)
            .bind(account)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM account_passkeys WHERE account_id = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    let old_devices: Vec<i64> =
        sqlx::query!("SELECT device_id AS `device_id: i64` FROM devices WHERE account_id = ? FOR UPDATE", account)
            .fetch_all(&mut *tx)
            .await?
            .iter()
            .map(|r| r.device_id)
            .collect();
    // The old devices (one may be lost or stolen: the reason to recover) wipe themselves.
    super::devices::record_revocations(&mut tx, account, None).await?;
    // Cascades to keys and queued envelopes.
    sqlx::query!("DELETE FROM devices WHERE account_id = ?", account)
        .execute(&mut *tx)
        .await?;
    // Logins waiting for approval were made with the old password.
    sqlx::query!("DELETE FROM login_requests WHERE account_id = ?", account)
        .execute(&mut *tx)
        .await?;
    let (device_id, token) = create_device(&st, &mut tx, account, device).await?;
    // Close the old sockets before the new device's token becomes valid, so the new device
    // (which may reuse an old device id) is never affected.
    for d in &old_devices {
        st.hub.close_device(account, *d, "account recovered");
    }
    tx.commit().await?;
    Ok((device_id, token, old_devices))
}

pub async fn recover(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("recover:ip:{}", st.client_ip(&headers, peer)),
        st.limits.recover_ip,
    )?;
    let req: RecoverRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !ids::valid_number(&req.number) {
        return Err(bad_request("number must be 16 digits"));
    }
    require_len("challenge", &req.challenge, 32)?;
    require_len("signature", &req.signature, ED25519_SIGNATURE_LEN)?;
    let kdf = parse_kdf(req.kdf.as_deref())?;
    require_len("auth_key", &req.auth_key, AUTH_KEY_LEN)?;
    require_range(
        "wrapped_account_key",
        &req.wrapped_account_key,
        1,
        MAX_WRAPPED_KEY_LEN,
    )?;
    let device = DeviceInfo::validate(req.device.as_ref())?;
    let new_phrase = req.new_phrase()?.is_some();
    let failed = || unauthorized("recovery failed");
    let Some(acct) = load_account_by_number(&st, &req.number).await? else {
        return restore_deleted(&st, &req, &kdf, device).await;
    };

    // Consume the challenge first: it is single-use even if the signature is wrong.
    let res = sqlx::query!("DELETE FROM recovery_challenges WHERE challenge = ? AND account_id = ? AND expires_at >= ?", &req.challenge, &acct.id, crate::now_millis())
        .execute(&st.db)
        .await?;
    if res.rows_affected() != 1 {
        return Err(failed());
    }
    let mut msg = RECOVERY_CONTEXT.as_bytes().to_vec();
    msg.extend_from_slice(&req.challenge);
    if !ed25519::verify(&acct.recovery_public_key, &msg, &req.signature) {
        return Err(failed());
    }
    if !new_phrase && recovery_box_of(&st, &acct.id).await?.is_some() {
        return Err(phrase_needs_newer_app());
    }

    let (device_id, token, old_devices) = crate::db::retry_tx(|| recover_tx(&st, &acct.id, &req, &kdf, device)).await?;
    // A socket of an old device that registered while the recovery was in its transaction.
    st.hub.close_unauthorized(&acct.id).await;
    // Links approved by the devices that were just removed.
    st.prov.revoke(&acct.id, None);
    info!(account = %acct.id, removed_devices = old_devices.len(), "account recovered");
    Ok(reply(
        StatusCode::OK,
        json!({
            "account_id": acct.id,
            "number": req.number,
            "device_id": device_id,
            "token": token,
            "wrapped_account_key": b64::encode(&req.wrapped_account_key),
            "identity_key": b64::encode(&acct.identity_key),
        }),
    ))
}

async fn recovery_box_of(st: &AppState, account: &str) -> Result<Option<Vec<u8>>, sqlx::Error> {
    Ok(sqlx::query("SELECT recovery_box FROM accounts WHERE id = ?")
        .bind(account)
        .fetch_optional(&st.db)
        .await?
        .and_then(|r| r.opt_bytes("recovery_box")))
}

#[derive(Deserialize)]
struct RecoverBoxRequest {
    #[serde(default)]
    number: String,
    #[serde(default, with = "b64")]
    challenge: Vec<u8>,
    #[serde(default, with = "b64")]
    signature: Vec<u8>,
}

/// POST /v1/auth/recover/box: for a client that signed a recovery challenge with the key of
/// the recovery phrase, the copy of the account secret that phrase opens (null when the
/// phrase still derives the secret itself). The challenge is not consumed: the client signs
/// it again for POST /v1/auth/recover. Unknown numbers and wrong signatures look the same.
pub async fn recover_box(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    st.rate_limit(
        &format!("recover:ip:{}", st.client_ip(&headers, peer)),
        st.limits.recover_ip,
    )?;
    let req: RecoverBoxRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !ids::valid_number(&req.number) {
        return Err(bad_request("number must be 16 digits"));
    }
    require_len("challenge", &req.challenge, 32)?;
    require_len("signature", &req.signature, ED25519_SIGNATURE_LEN)?;
    let failed = || unauthorized("recovery failed");
    let now = crate::now_millis();
    let (public_key, recovery_box) = if let Some(acct) = load_account_by_number(&st, &req.number).await? {
        let live = sqlx::query("SELECT 1 AS ok FROM recovery_challenges WHERE challenge = ? AND account_id = ? AND expires_at >= ?")
            .bind(&req.challenge)
            .bind(&acct.id)
            .bind(now)
            .fetch_optional(&st.db)
            .await?;
        if live.is_none() {
            return Err(failed());
        }
        let recovery_box = recovery_box_of(&st, &acct.id).await?;
        (acct.recovery_public_key, recovery_box)
    } else {
        let live = sqlx::query("SELECT 1 AS ok FROM account_restore_challenges WHERE challenge = ? AND number = ? AND expires_at >= ?")
            .bind(&req.challenge)
            .bind(&req.number)
            .bind(now)
            .fetch_optional(&st.db)
            .await?;
        let old = match live {
            Some(_) => restorable(&st, &req.number).await?,
            None => None,
        };
        let Some(old) = old else {
            return Err(failed());
        };
        (old.recovery_public_key, old.recovery_box)
    };
    let mut msg = RECOVERY_CONTEXT.as_bytes().to_vec();
    msg.extend_from_slice(&req.challenge);
    if !ed25519::verify(&public_key, &msg, &req.signature) {
        return Err(failed());
    }
    Ok(reply(
        StatusCode::OK,
        json!({"recovery_box": recovery_box.map(|b| b64::encode(&b))}),
    ))
}

/// What is kept of an account deleted for inactivity (account_numbers), to restore it.
struct Restorable {
    account_id: String,
    recovery_public_key: Vec<u8>,
    identity_key: Vec<u8>,
    recovery_box: Option<Vec<u8>>,
}

async fn restorable(st: &AppState, number: &str) -> Result<Option<Restorable>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT account_id, recovery_public_key, identity_key, recovery_box FROM account_numbers
         WHERE number = ? AND deleted_at IS NOT NULL AND recovery_public_key IS NOT NULL AND identity_key IS NOT NULL",
    )
    .bind(number)
    .fetch_optional(&st.db)
    .await?;
    Ok(row.map(|r| Restorable {
        account_id: r.string("account_id"),
        recovery_public_key: r.bytes("recovery_public_key"),
        identity_key: r.bytes("identity_key"),
        recovery_box: r.opt_bytes("recovery_box"),
    }))
}

/// Recovery of an account that was deleted for inactivity: the recovery phrase creates it
/// again with the same number, account id and identity key, a new password and one device.
/// Nothing else comes back (the server deleted it): profile, username, groups, bots, vault.
async fn restore_deleted(st: &AppState, req: &RecoverRequest, kdf: &str, device: &DeviceInfo) -> ApiResult {
    let failed = || unauthorized("recovery failed");
    // Single-use, also when the signature is wrong.
    let res = sqlx::query("DELETE FROM account_restore_challenges WHERE challenge = ? AND number = ? AND expires_at >= ?")
        .bind(&req.challenge)
        .bind(&req.number)
        .bind(crate::now_millis())
        .execute(&st.db)
        .await?;
    if res.rows_affected() != 1 {
        return Err(failed());
    }
    let Some(old) = restorable(st, &req.number).await? else {
        return Err(failed());
    };
    let mut msg = RECOVERY_CONTEXT.as_bytes().to_vec();
    msg.extend_from_slice(&req.challenge);
    if !ed25519::verify(&old.recovery_public_key, &msg, &req.signature) {
        return Err(failed());
    }
    // As in recover_tx: a new phrase replaces the old one.
    let (recovery_public_key, recovery_box) = match req.new_phrase()? {
        Some((public_key, recovery_box)) => (public_key.to_vec(), Some(recovery_box.to_vec())),
        None if old.recovery_box.is_some() => return Err(phrase_needs_newer_app()),
        None => (old.recovery_public_key.clone(), None),
    };

    let mut tx = st.db.begin().await?;
    // Under the lock of the number: two restores at once create one account.
    let still = sqlx::query("SELECT deleted_at FROM account_numbers WHERE number = ? AND recovery_public_key IS NOT NULL FOR UPDATE")
        .bind(&req.number)
        .fetch_optional(&mut *tx)
        .await?;
    if !still.is_some_and(|r| r.opt_i64("deleted_at").is_some()) {
        return Err(failed());
    }
    let now = crate::now_millis();
    sqlx::query(
        "INSERT INTO accounts
         (id, number, auth_key_hash, kdf, wrapped_account_key, identity_key, recovery_public_key, recovery_box, created_at, last_active_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&old.account_id)
    .bind(&req.number)
    .bind(hash_auth_key(&req.auth_key))
    .bind(kdf)
    .bind(&req.wrapped_account_key)
    .bind(&old.identity_key)
    .bind(&recovery_public_key)
    .bind(&recovery_box)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE account_numbers SET deleted_at = NULL, recovery_public_key = NULL, identity_key = NULL, recovery_box = NULL WHERE number = ?")
        .bind(&req.number)
        .execute(&mut *tx)
        .await?;
    let (device_id, token) = create_device(st, &mut tx, &old.account_id, device).await?;
    tx.commit().await?;
    info!(account = %old.account_id, "account restored after its deletion for inactivity");
    // (An account that comes back keeps the leaf it has: nothing is appended then.)
    crate::keytrans::sequence_now(&st.db, &old.account_id, &old.identity_key, now).await;
    Ok(reply(
        StatusCode::OK,
        json!({
            "account_id": old.account_id,
            "number": req.number,
            "device_id": device_id,
            "token": token,
            "wrapped_account_key": b64::encode(&req.wrapped_account_key),
            "identity_key": b64::encode(&old.identity_key),
        }),
    ))
}

/// GET /v1/account body (keys in Go's sorted map order).
#[derive(Serialize)]
struct AccountView {
    account_id: String,
    created_at: i64,
    discoverable_by_phone: bool,
    /// The account asks for the password before security changes (api/fresh_auth.rs).
    fresh_auth: bool,
    /// Days without any connection after which the account is deleted; 0 = never.
    inactive_delete_days: i64,
    kdf: Box<RawValue>,
    login_approval: bool,
    number: String,
    phone: Option<String>,
    phone_verified: bool,
    privacy: serde_json::Value,
    /// The copy of the account secret the recovery phrase opens (null: the phrase derives the
    /// secret). Tells a device whether the phrase needs the seed passphrase.
    recovery_box: Option<String>,
    totp_enabled: bool,
    username: Option<String>,
    #[serde(with = "b64")]
    wrapped_account_key: Vec<u8>,
}

pub async fn get_account(State(st): State<AppState>, p: Principal) -> ApiResult {
    let row = sqlx::query!(
        "SELECT number AS `number: String`, created_at, phone AS `phone: String`,
         discoverable_by_phone AS `discoverable_by_phone: bool`, privacy_last_seen AS `privacy_last_seen: String`,
         username AS `username: String`,
         kdf AS `kdf: String`, wrapped_account_key, login_approval AS `login_approval: bool`
         FROM accounts WHERE id = ?",
        &p.account
    )
    .fetch_optional(&st.db)
    .await?;
    let Some(row) = row else {
        return Err(unauthorized("account not found"));
    };
    let totp_enabled = totp_enabled(&st, &p.account).await?;
    let inactive_delete_days = sqlx::query("SELECT inactive_delete_days FROM accounts WHERE id = ?")
        .bind(&p.account)
        .fetch_optional(&st.db)
        .await?
        .map_or(DEFAULT_INACTIVE_DELETE_DAYS, |r| r.i64("inactive_delete_days"));
    let phone = row.phone;
    Ok(reply(
        StatusCode::OK,
        AccountView {
            account_id: p.account.clone(),
            created_at: row.created_at,
            discoverable_by_phone: row.discoverable_by_phone,
            fresh_auth: super::fresh_auth::is_on(&st, &p.account).await?,
            inactive_delete_days,
            // Lets a logged-in device notice a password change made on another device. The
            // wrapped key is useless without the password (and the device already has the key).
            kdf: raw_json(row.kdf)?,
            login_approval: row.login_approval,
            number: row.number,
            phone_verified: phone.is_some(),
            phone,
            privacy: json!({"last_seen": row.privacy_last_seen}),
            recovery_box: recovery_box_of(&st, &p.account).await?.map(|b| b64::encode(&b)),
            totp_enabled,
            username: row.username,
            wrapped_account_key: row.wrapped_account_key,
        },
    ))
}

const SELECT_AUTH_KEY: &str = "SELECT auth_key_hash FROM accounts WHERE id = ?";
const SELECT_AUTH_KEY_LOCKED: &str = "SELECT auth_key_hash FROM accounts WHERE id = ? FOR UPDATE";

/// Checks the current password auth key of the account (403 on mismatch).
pub(super) async fn verify_auth_key<'e, E>(
    st: &AppState,
    db: E,
    account: &str,
    auth_key: &[u8],
    lock: bool,
) -> Result<(), ApiError>
where
    E: sqlx::Executor<'e, Database = MySql>,
{
    require_len("auth_key", auth_key, AUTH_KEY_LEN)?;
    // A stolen session token must not allow guessing the password online.
    st.rate_limit(
        &format!("password:acct:{account}"),
        st.limits.password_account,
    )?;
    let q = if lock {
        SELECT_AUTH_KEY_LOCKED
    } else {
        SELECT_AUTH_KEY
    };
    let row = sqlx::query(q).bind(account).fetch_optional(db).await?;
    let Some(row) = row else {
        return Err(unauthorized("account not found"));
    };
    if !bool::from(
        row.bytes("auth_key_hash")
            .as_slice()
            .ct_eq(&hash_auth_key(auth_key)),
    ) {
        return Err(forbidden("wrong auth_key"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default)]
    kdf: Option<Box<RawValue>>,
    #[serde(default, with = "b64")]
    new_auth_key: Vec<u8>,
    /// Two-step code (api/fresh_auth.rs `check_code`); released apps send none.
    #[serde(default)]
    totp_code: String,
    #[serde(default, with = "b64")]
    wrapped_account_key: Vec<u8>,
}

/// PUT /v1/account/password. The other devices stay: a token is a device here, and revoking it
/// unlinks the device, which then wipes itself.
pub async fn change_password(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: ChangePasswordRequest = parse_json(body, MAX_JSON_BODY).await?;
    let kdf = parse_kdf(req.kdf.as_deref())?;
    require_len("new_auth_key", &req.new_auth_key, AUTH_KEY_LEN)?;
    require_range(
        "wrapped_account_key",
        &req.wrapped_account_key,
        1,
        MAX_WRAPPED_KEY_LEN,
    )?;
    require_len("auth_key", &req.auth_key, AUTH_KEY_LEN)?;
    let mut tx = st.db.begin().await?;
    verify_auth_key(&st, &mut *tx, &p.account, &req.auth_key, true).await?;
    super::fresh_auth::check_code(&st, &mut tx, &p.account, &req.totp_code).await?;
    sqlx::query!(
        "UPDATE accounts SET auth_key_hash = ?, kdf = ?, wrapped_account_key = ? WHERE id = ?",
        hash_auth_key(&req.new_auth_key),
        &kdf,
        &req.wrapped_account_key,
        &p.account
    )
    .execute(&mut *tx)
    .await?;
    // A login waiting for approval would get a key wrapped with the new password.
    sqlx::query!("DELETE FROM login_requests WHERE account_id = ?", &p.account)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct PrivacyRequest {
    #[serde(default)]
    last_seen: String,
}

pub async fn set_privacy(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: PrivacyRequest = parse_json(body, MAX_JSON_BODY).await?;
    if req.last_seen != "everyone" && req.last_seen != "nobody" {
        return Err(bad_request("last_seen must be everyone or nobody"));
    }
    sqlx::query!("UPDATE accounts SET privacy_last_seen = ? WHERE id = ?", &req.last_seen, &p.account)
        .execute(&st.db)
        .await?;
    // Not tied to the request: finishes even if the client goes away.
    let (hub, account, nobody) = (st.hub.clone(), p.account.clone(), req.last_seen == "nobody");
    let _ = tokio::spawn(async move { hub.set_privacy(&account, nobody).await }).await;
    Ok(no_content())
}

/// The periods a user may choose for the deletion of their inactive account, in days
/// (0 = never). New accounts start with [`DEFAULT_INACTIVE_DELETE_DAYS`].
pub const INACTIVE_DELETE_CHOICES: [i64; 8] = [30, 60, 90, 365, 730, 1095, 1825, 0];
pub const DEFAULT_INACTIVE_DELETE_DAYS: i64 = 365;
const DAY_MS: i64 = 86_400_000;

/// When an account with this period and last activity is deleted if it stays away (ms);
/// None = never. The maintenance job deletes it on its first run after that moment.
pub fn inactive_delete_at(days: i64, last_active_at: i64, created_at: i64) -> Option<i64> {
    (days > 0).then(|| last_active_at.max(created_at) + days * DAY_MS)
}

#[derive(Deserialize)]
struct InactiveDeletionRequest {
    #[serde(default)]
    days: Option<i64>,
}

/// PUT /v1/account/inactive-deletion {"days": 30|60|90|365|730|1095|1825|0}
pub async fn set_inactive_deletion(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: InactiveDeletionRequest = parse_json(body, MAX_JSON_BODY).await?;
    let Some(days) = req.days.filter(|d| INACTIVE_DELETE_CHOICES.contains(d)) else {
        return Err(bad_request("days must be one of 30, 60, 90, 365, 730, 1095, 1825 or 0 (never)"));
    };
    // The request itself is activity: a shorter period never deletes the account at once.
    sqlx::query("UPDATE accounts SET inactive_delete_days = ?, last_active_at = ? WHERE id = ?")
        .bind(days)
        .bind(crate::now_millis())
        .bind(&p.account)
        .execute(&st.db)
        .await?;
    Ok(reply(StatusCode::OK, json!({"inactive_delete_days": days})))
}

#[derive(Deserialize)]
struct DeleteAccountRequest {
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    /// Why, for the apps that ask (deletion_reasons.rs). Of any type: a value that is not
    /// understood is left out and the account is deleted all the same.
    #[serde(default)]
    reason: serde_json::Value,
    #[serde(default)]
    reason_comment: serde_json::Value,
}

pub async fn delete_account(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: DeleteAccountRequest = parse_json(body, MAX_JSON_BODY).await?;
    verify_auth_key(&st, &st.db, &p.account, &req.auth_key, false).await?;
    let why = match super::deletion_reasons::Answer::parse(&req.reason, &req.reason_comment) {
        Some(answer) => super::deletion_reasons::prepare(&st.db, &p.account, p.device, answer)
            .await
            .inspect_err(|e| warn!(error = %e, "prepare the reason of a deletion failed"))
            .ok(),
        None => None,
    };
    // Not tied to the request: the deletion completes even if the client goes away.
    let st2 = st.clone();
    tokio::spawn(async move {
        delete_account_data(&st2, &p.account, Deletion::Requested { auth_key: &req.auth_key }).await?;
        crate::metrics::bump(crate::metrics::ACCOUNTS_DELETED_SELF, 1);
        if let Some(row) = why {
            if let Err(e) = super::deletion_reasons::store(&st2.db, &row).await {
                warn!(error = %e, "store the reason of a deletion failed");
            }
        }
        Ok::<(), ApiError>(())
    })
    .await
    .map_err(|e| internal_from("delete account task", e))??;
    Ok(no_content())
}

/// Why an account is deleted: decides what is checked under the lock of the account's row.
pub(crate) enum Deletion<'a> {
    /// DELETE /v1/account: the password is checked again.
    Requested { auth_key: &'a [u8] },
    /// The maintenance job (jobs.rs): the account must still be due at `now`.
    Inactive { now: i64 },
    /// The operator, from the admin API: nothing is checked but that the account exists.
    Admin,
}

/// Removes the account and everything it owns. The account number stays in account_numbers
/// (tombstone) so it is never reused; of an account deleted for inactivity the tombstone also
/// keeps the public keys its recovery phrase can restore it with. Ok(false): an inactive account that is no longer due
/// (it came back, changed its period or is gone already) or an account the admin named that does not exist; nothing was deleted.
pub(crate) async fn delete_account_data(
    st: &AppState,
    account: &str,
    why: Deletion<'_>,
) -> Result<bool, ApiError> {
    let mut tx = st.db.begin().await?;
    let reason = match why {
        Deletion::Requested { auth_key } => {
            verify_auth_key(st, &mut *tx, account, auth_key, true).await?;
            "requested"
        }
        Deletion::Inactive { now } => {
            let row = sqlx::query(
                "SELECT inactive_delete_days, last_active_at, created_at, banned_at FROM accounts WHERE id = ? FOR UPDATE",
            )
            .bind(account)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                return Ok(false);
            };
            let due = inactive_delete_at(row.i64("inactive_delete_days"), row.i64("last_active_at"), row.i64("created_at"));
            if !due.is_some_and(|at| at < now) || row.opt_i64("banned_at").is_some() {
                return Ok(false);
            }
            "inactive"
        }
        Deletion::Admin => {
            let row = sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE")
                .bind(account)
                .fetch_optional(&mut *tx)
                .await?;
            if row.is_none() {
                return Ok(false);
            }
            "admin"
        }
    };
    let attachments = query_strings(
        &mut *tx,
        sqlx::query("SELECT id FROM attachments WHERE owner_id = ?").bind(account),
    )
    .await?;
    let mut groups = query_strings(
        &mut *tx,
        sqlx::query("SELECT group_id FROM group_members WHERE account_id = ?").bind(account),
    )
    .await?;
    groups.sort(); // consistent lock order
    let mut changes: Vec<GroupChange> = Vec::new();
    for g in &groups {
        if let Err(e) = lock_group(&mut tx, g).await {
            if e.status == StatusCode::NOT_FOUND {
                continue;
            }
            return Err(e);
        }
        changes.push(remove_members_tx(&mut tx, g, &[account.to_string()]).await?);
    }
    // The username stays reserved for a while so nobody can impersonate the deleted account.
    super::username::reserve_released_username(st, &mut tx, account).await?;
    super::username::reserve_released_aliases(st, &mut tx, account).await?;
    sqlx::query!("UPDATE account_numbers SET deleted_at = ? WHERE account_id = ?", crate::now_millis(), account)
        .execute(&mut *tx)
        .await?;
    if reason == "inactive" {
        // What the recovery phrase is checked against to restore the account (`restore_deleted`).
        sqlx::query(
            "UPDATE account_numbers n JOIN accounts a ON a.id = n.account_id
             SET n.recovery_public_key = a.recovery_public_key, n.identity_key = a.identity_key,
                 n.recovery_box = a.recovery_box
             WHERE a.id = ?",
        )
        .bind(account)
        .execute(&mut *tx)
        .await?;
    }
    // The account's other devices wipe themselves.
    super::devices::record_revocations(&mut tx, account, None).await?;
    // Cascades to devices, keys, envelopes, profile, vault, phone codes, challenges,
    // memberships and attachment rows.
    sqlx::query!("DELETE FROM accounts WHERE id = ?", account)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    // A link approved moments before still holds the account's keys for the new device.
    st.prov.revoke(account, None);
    st.hub.close_account(
        account,
        &json!({"kind": "account_deleted"}),
        "account deleted",
    );
    for ch in &changes {
        push_group_updated(st, ch);
    }
    for id in &attachments {
        if let Err(e) = st.store.delete(id).await {
            warn!(attachment = %id, error = %e, "delete attachment object failed");
        }
    }
    // The pieces of its unfinished uploads have no attachment any more.
    if let Err(e) = super::attachment_uploads::sweep_pieces(st, crate::now_millis(), 1000).await {
        warn!(error = %e, "remove pieces of attachments failed");
    }
    info!(
        account,
        reason,
        groups = changes.len(),
        attachments = attachments.len(),
        "account deleted"
    );
    Ok(true)
}

#[derive(Deserialize)]
struct PhoneRequest {
    #[serde(default)]
    phone: String,
}

pub async fn set_phone(
    State(st): State<AppState>,
    p: Principal,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let Some(sms) = st.sms.clone() else {
        return Err(forbidden("phone verification is disabled on this server"));
    };
    let req: PhoneRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !valid_phone(&req.phone) {
        return Err(bad_request("phone must be in E.164 format"));
    }
    st.rate_limit(&format!("phone:acct:{}", p.account), st.limits.phone_code)?;
    // Per address too: the per-account limit alone lets many accounts of one sender add up.
    st.rate_limit(&format!("phone:ip:{}", st.client_ip(&headers, peer)), st.limits.phone_ip)?;
    // Also per destination: many accounts must not be able to flood one phone with SMS.
    st.rate_limit(&format!("phone:num:{}", req.phone), st.limits.phone_number)?;
    // And the whole server per day: every SMS costs money, and numbers that pay the sender
    // for each one received ("SMS pumping") are what the limits above cannot tell apart.
    // Last, so that requests the other limits refuse do not use it up.
    st.rate_limit("sms:day", st.limits.sms_daily)?;
    let code = ids::new_numeric_code(6);
    sqlx::query!(
        "INSERT INTO phone_codes (account_id, phone, code_hash, attempts, expires_at)
         VALUES (?, ?, ?, 0, ?)
         ON DUPLICATE KEY UPDATE phone = VALUES(phone), code_hash = VALUES(code_hash), attempts = 0, expires_at = VALUES(expires_at)",
        &p.account,
        &req.phone,
        phone_code_hash(&st, &p.account, &req.phone, &code),
        crate::now_millis() + PHONE_CODE_TTL_MS
    )
    .execute(&st.db)
    .await?;
    if let Err(e) = sms
        .send(
            &req.phone,
            &format!("Your Dialog verification code is {code}"),
        )
        .await
    {
        crate::metrics::SMS_FAILURE_STREAK.failed();
        error!(error = %e, "sms send failed");
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "internal",
            "could not send verification code",
        ));
    }
    crate::metrics::SMS_FAILURE_STREAK.ok();
    Ok(reply(StatusCode::OK, json!({"sent": true})))
}

fn phone_code_hash(st: &AppState, account: &str, phone: &str, code: &str) -> Vec<u8> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(st.cfg.server_secret.as_bytes()).expect("hmac key");
    mac.update(format!("phone-code\x00{account}\x00{phone}\x00{code}").as_bytes());
    mac.finalize().into_bytes().to_vec()
}

#[derive(Deserialize)]
struct VerifyPhoneRequest {
    #[serde(default)]
    phone: String,
    #[serde(default)]
    code: String,
}

pub async fn verify_phone(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: VerifyPhoneRequest = parse_json(body, MAX_JSON_BODY).await?;
    if !valid_phone(&req.phone) {
        return Err(bad_request("phone must be in E.164 format"));
    }
    if req.code.len() != 6 {
        return Err(bad_request("code must be 6 digits"));
    }
    let invalid = || bad_request("invalid or expired code");
    let mut tx = st.db.begin().await?;
    let row = sqlx::query!("SELECT phone AS `phone: String`, code_hash, attempts AS `attempts: i64`, expires_at AS `expires_at: i64` FROM phone_codes WHERE account_id = ? FOR UPDATE", &p.account)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return Err(invalid());
    };
    if row.expires_at < crate::now_millis()
        || row.attempts >= PHONE_CODE_MAX_ATTEMPTS
        || row.phone != req.phone
    {
        return Err(invalid());
    }
    let expected = phone_code_hash(&st, &p.account, &req.phone, &req.code);
    if !bool::from(row.code_hash.as_slice().ct_eq(&expected)) {
        // The attempt counter is committed before failing.
        sqlx::query!("UPDATE phone_codes SET attempts = attempts + 1 WHERE account_id = ?", &p.account)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(invalid());
    }
    let displaced = set_verified_phone(&mut tx, &p.account, &req.phone).await?;
    sqlx::query!("DELETE FROM phone_codes WHERE account_id = ?", &p.account)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if let Some(displaced) = displaced {
        announce_moved(&st, &displaced);
    }
    Ok(no_content())
}

/// Makes `phone` the verified number of `account`, taking it from the account that had it. Used
/// by every way of verifying a number: by SMS here, by message in api/phone_confirm.rs. Returns the
/// account that had it, for [`announce_moved`]: it reads that its number is gone with its devices.
pub(super) async fn set_verified_phone(tx: &mut Transaction<'_, MySql>, account: &str, phone: &str) -> Result<Option<String>, sqlx::Error> {
    let phone_hash = Sha256::digest(phone.as_bytes()).to_vec();
    let displaced =
        sqlx::query!("SELECT id AS `id: String` FROM accounts WHERE phone_hash = ? AND id <> ? FOR UPDATE", &phone_hash, account)
            .fetch_optional(&mut **tx)
            .await?
            .map(|r| r.id);
    if let Some(displaced) = &displaced {
        sqlx::query("UPDATE accounts SET phone = NULL, phone_hash = NULL, phone_lang = NULL, phone_moved_at = ? WHERE id = ?")
            .bind(crate::now_millis())
            .bind(displaced)
            .execute(&mut **tx)
            .await?;
    }
    // A verified number is findable by others (search box, their phone contacts) only while
    // `discoverable_by_phone` is on (PUT /v1/account/discoverable). Storing it here changes
    // nothing; confirming by message turns it on (api/phone_confirm.rs).
    sqlx::query("UPDATE accounts SET phone = ?, phone_hash = ?, phone_moved_at = NULL WHERE id = ?")
        .bind(phone)
        .bind(&phone_hash)
        .bind(account)
        .execute(&mut **tx)
        .await?;
    Ok(displaced)
}

/// Tells the connected devices of an account that another one confirmed its number.
pub(super) fn announce_moved(st: &AppState, displaced: &str) {
    st.hub.send_event(displaced, 0, &json!({"kind": "phone_moved"}));
}

pub async fn delete_phone(State(st): State<AppState>, p: Principal) -> ApiResult {
    sqlx::query("UPDATE accounts SET phone = NULL, phone_hash = NULL, phone_lang = NULL, phone_moved_at = NULL WHERE id = ?")
        .bind(&p.account)
        .execute(&st.db)
        .await?;
    sqlx::query!("DELETE FROM phone_codes WHERE account_id = ?", &p.account)
        .execute(&st.db)
        .await?;
    super::phone_confirm::forget(&st, &p.account).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct DiscoverableRequest {
    #[serde(default)]
    discoverable: Option<bool>,
}

pub async fn set_discoverable(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: DiscoverableRequest = parse_json(body, MAX_JSON_BODY).await?;
    let Some(discoverable) = req.discoverable else {
        return Err(bad_request("discoverable is required"));
    };
    sqlx::query!("UPDATE accounts SET discoverable_by_phone = ? WHERE id = ?", discoverable, &p.account)
        .execute(&st.db)
        .await?;
    Ok(no_content())
}

/// Ed25519 verification of recovery signatures (ed25519-dalek, cofactorless like Go's
/// crypto/ed25519.Verify; non-canonical S is rejected).
pub(super) mod ed25519 {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(sig))
        else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk) else {
            return false;
        };
        vk.verify(msg, &Signature::from_bytes(&sig)).is_ok()
    }

    #[cfg(test)]
    mod tests {
        use ed25519_dalek::{Signer, SigningKey};


        #[test]
        fn verifies() {
            let sk = SigningKey::from_bytes(&[7u8; 32]);
            let sig = sk.sign(b"challenge");
            let pk = sk.verifying_key().to_bytes();
            assert!(super::verify(&pk, b"challenge", &sig.to_bytes()));
            assert!(!super::verify(&pk, b"other", &sig.to_bytes()));
            assert!(!super::verify(&pk[..31], b"challenge", &sig.to_bytes()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_a_login_replaces() {
        let hour = 3_600_000;
        let now = 1_000 * hour;
        let ago = |h: i64| now - h * hour;
        let devices = [(1, ago(30)), (2, ago(72)), (3, ago(48)), (4, ago(1))];
        assert_eq!(idle_device(&devices, &[], now, 24), Some(2), "the one idle the longest");
        assert_eq!(idle_device(&devices, &[2], now, 24), Some(3), "not one that is connected");
        assert_eq!(idle_device(&devices, &[1, 2, 3], now, 24), None, "nor one used lately");
        assert_eq!(idle_device(&devices, &[], now, 73), None);
        assert_eq!(idle_device(&devices, &[], now, 0), None, "0: never");
        // Its last activity may be a minute later than what is noted.
        let edge = now - 24 * hour;
        assert_eq!(idle_device(&[(1, edge)], &[], now, 24), None);
        assert_eq!(idle_device(&[(1, edge - crate::auth::LAST_SEEN_UPDATE_INTERVAL)], &[], now, 24), Some(1));
        assert_eq!(idle_device(&[(5, ago(50)), (4, ago(50))], &[], now, 24), Some(4), "a tie: the smaller id");
        assert_eq!(idle_device(&[], &[], now, 24), None);
    }

    #[test]
    fn inactive_deletion_date() {
        assert!(INACTIVE_DELETE_CHOICES.contains(&DEFAULT_INACTIVE_DELETE_DAYS));
        // Never.
        assert_eq!(inactive_delete_at(0, 1_000, 500), None);
        assert_eq!(inactive_delete_at(30, 1_000, 500), Some(1_000 + 30 * DAY_MS));
        // An account that never recorded activity counts from its creation.
        assert_eq!(inactive_delete_at(365, 0, 500), Some(500 + 365 * DAY_MS));
    }

    fn recover_request(extra: serde_json::Value) -> RecoverRequest {
        let mut body = json!({"number": "1234567890123456"});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn a_new_recovery_phrase_comes_whole_or_not_at_all() {
        let key = b64::encode(&[1u8; 32]);
        let rbox = b64::encode(&[2u8; 72]);
        // Apps before the audit of 17 December 2026: the phrase stays.
        assert!(recover_request(json!({})).new_phrase().unwrap().is_none());
        let both = recover_request(json!({"new_recovery_public_key": key, "recovery_box": rbox}));
        let (k, b) = both.new_phrase().unwrap().unwrap();
        assert_eq!((k, b), (&[1u8; 32][..], &[2u8; 72][..]));
        // Half of it, or something of the wrong size, is refused (never a silent keep).
        assert!(recover_request(json!({"new_recovery_public_key": key})).new_phrase().is_err());
        assert!(recover_request(json!({"recovery_box": rbox})).new_phrase().is_err());
        let short = b64::encode(&[1u8; 31]);
        assert!(recover_request(json!({"new_recovery_public_key": short, "recovery_box": rbox})).new_phrase().is_err());
        let huge = b64::encode(&vec![2u8; MAX_RECOVERY_BOX_LEN + 1]);
        assert!(recover_request(json!({"new_recovery_public_key": key, "recovery_box": huge})).new_phrase().is_err());
    }
}
