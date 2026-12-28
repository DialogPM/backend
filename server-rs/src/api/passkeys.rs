//! Account recovery with a passkey (optional; docs/API.md, "Recovery with a passkey").
//!
//! A user may add passkeys to their account. For each, the server keeps the passkey's public
//! key and a copy of the account secret that only that passkey opens (the client wraps it
//! under the secret the passkey derives, WebAuthn PRF extension; the server never sees that
//! secret). To recover, a client proves it holds the passkey (a WebAuthn assertion over a
//! challenge of this server) and gets the account number and the wrapped copy back; with the
//! account secret it then recovers exactly as with the 24 words (POST /v1/auth/recover).
//!
//! The same passkey can instead add a device and leave everything else as it is (other
//! devices, password, passkeys, recovery phrase): POST /v1/auth/passkey/device. That takes the
//! assertion and also a signature with the recovery key, which only the opened copy gives.
//!
//! What is checked of an assertion: the challenge, the relying party, that the user was
//! verified (biometrics or device PIN), and the signature. The origin in the client data is
//! not checked: apps report their own (an app signature on Android, the domain on Apple
//! systems), and the relying party id already ties the passkey to our domain.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::info;

use super::accounts::{create_login_device, ed25519, login_replaced, ED25519_SIGNATURE_LEN};
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::{is_duplicate_key, RowExt};
use crate::error::{bad_request, conflict, internal_from, not_found, unauthorized, ApiError, ApiResult};
use crate::state::AppState;
use crate::validate::{b64, parse_json, require_len, require_range, DeviceInfo, MAX_JSON_BODY, MAX_WRAPPED_KEY_LEN};

/// Passkeys one account may have (one per ecosystem and a spare or two).
const MAX_PASSKEYS: i64 = 5;
/// WebAuthn allows credential ids of up to 1023 bytes.
const MAX_CREDENTIAL_ID_LEN: usize = 1023;
const MAX_ATTESTATION_LEN: usize = 16 * 1024;
const MAX_CLIENT_DATA_LEN: usize = 4096;
const MAX_AUTH_DATA_LEN: usize = 2048;
/// DER ECDSA P-256 signatures are at most 72 bytes.
const MAX_SIGNATURE_LEN: usize = 80;
const CHALLENGE_TTL_MS: i64 = 5 * 60 * 1000;
/// What the recovery key signs to add a device: this, the recovery challenge, the passkey's
/// challenge. Another context than the recovery's, so neither signature stands for the other.
const DEVICE_CONTEXT: &[u8] = b"chatapp-passkey-device-v1:";
const PLATFORMS: [&str; 3] = ["ios", "android", "macos"];

/// Authenticator data flags (WebAuthn §6.1).
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED_DATA: u8 = 0x40;

// ---------------------------------------------------------------------------
// Parsing what authenticators produce
// ---------------------------------------------------------------------------

/// The little of CBOR (RFC 8949) that attestation objects and COSE keys use: integers, byte
/// and text strings, arrays and maps of definite length. Anything else is refused.
struct Cbor<'a> {
    data: &'a [u8],
    pos: usize,
}

#[derive(Debug, PartialEq)]
enum Item<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    Array(usize),
    Map(usize),
    Other,
}

impl<'a> Cbor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    /// The next item's head; for strings also the content, for arrays and maps the count.
    fn next(&mut self) -> Option<Item<'a>> {
        let first = *self.take(1)?.first()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let arg: u64 = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            _ => return None,
        };
        let len = usize::try_from(arg).ok()?;
        Some(match major {
            0 => Item::Int(i64::try_from(arg).ok()?),
            1 => Item::Int(-1 - i64::try_from(arg).ok()?),
            2 => Item::Bytes(self.take(len)?),
            3 => Item::Text(self.take(len)?),
            4 => Item::Array(len),
            5 => Item::Map(len),
            // Simple values (false, true, null): one byte, nothing follows.
            7 if info < 24 => Item::Other,
            _ => return None,
        })
    }

    /// Skips one whole item, however nested (bounded: an attestation is small).
    fn skip(&mut self, depth: u8) -> Option<()> {
        if depth > 8 {
            return None;
        }
        match self.next()? {
            Item::Array(n) => {
                for _ in 0..n {
                    self.skip(depth + 1)?;
                }
            }
            Item::Map(n) => {
                for _ in 0..n.checked_mul(2)? {
                    self.skip(depth + 1)?;
                }
            }
            _ => {}
        }
        Some(())
    }
}

/// The authenticator data inside an attestation object (`{"fmt", "attStmt", "authData"}`).
fn attestation_auth_data(attestation: &[u8]) -> Option<&[u8]> {
    let mut c = Cbor::new(attestation);
    let Item::Map(n) = c.next()? else { return None };
    for _ in 0..n {
        let key = c.next()?;
        if key == Item::Text(b"authData") {
            let Item::Bytes(b) = c.next()? else { return None };
            return Some(b);
        }
        c.skip(0)?;
    }
    None
}

/// An uncompressed P-256 point (0x04 || x || y) from a COSE key: EC2 (kty 2), ES256 (alg -7),
/// curve P-256 (crv 1).
fn cose_p256(c: &mut Cbor<'_>) -> Option<[u8; 65]> {
    let Item::Map(n) = c.next()? else { return None };
    let (mut kty, mut alg, mut crv) = (None, None, None);
    let (mut x, mut y) = (None, None);
    for _ in 0..n {
        let Item::Int(label) = c.next()? else { return None };
        match (label, c.next()?) {
            (1, Item::Int(v)) => kty = Some(v),
            (3, Item::Int(v)) => alg = Some(v),
            (-1, Item::Int(v)) => crv = Some(v),
            (-2, Item::Bytes(b)) => x = Some(b),
            (-3, Item::Bytes(b)) => y = Some(b),
            // Only scalar values are expected in an EC2 key.
            (_, Item::Array(_) | Item::Map(_)) => return None,
            _ => {}
        }
    }
    if (kty, alg, crv) != (Some(2), Some(-7), Some(1)) {
        return None;
    }
    let (x, y) = (x?, y?);
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    Some(out)
}

struct NewCredential {
    id: Vec<u8>,
    public_key: [u8; 65],
}

/// Reads the new credential out of an attestation object made for `rp_id`. The attestation
/// statement itself (who built the authenticator) is not looked at: any passkey will do.
fn parse_attestation(attestation: &[u8], rp_id: &str) -> Option<NewCredential> {
    let auth = attestation_auth_data(attestation)?;
    // rpIdHash(32) flags(1) signCount(4) aaguid(16) credentialIdLength(2) credentialId key
    if auth.len() < 55 || auth[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return None;
    }
    if auth[32] & FLAG_ATTESTED_DATA == 0 {
        return None;
    }
    let id_len = usize::from(u16::from_be_bytes([auth[53], auth[54]]));
    if id_len == 0 || id_len > MAX_CREDENTIAL_ID_LEN {
        return None;
    }
    let id = auth.get(55..55 + id_len)?;
    let public_key = cose_p256(&mut Cbor::new(&auth[55 + id_len..]))?;
    Some(NewCredential { id: id.to_vec(), public_key })
}

#[derive(Deserialize)]
struct ClientData<'a> {
    #[serde(rename = "type", borrow)]
    kind: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    challenge: std::borrow::Cow<'a, str>,
}

/// Checks a WebAuthn assertion (§7.2) against the stored public key.
fn verify_assertion(
    public_key: &[u8],
    rp_id: &str,
    challenge: &[u8],
    auth_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(client) = serde_json::from_slice::<ClientData>(client_data_json) else {
        return false;
    };
    let Ok(signed_challenge) = URL_SAFE_NO_PAD.decode(client.challenge.trim_end_matches('=')) else {
        return false;
    };
    if client.kind != "webauthn.get" || !bool::from(signed_challenge.ct_eq(challenge)) {
        return false;
    }
    if auth_data.len() < 37 || auth_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return false;
    }
    let need = FLAG_USER_PRESENT | FLAG_USER_VERIFIED;
    if auth_data[32] & need != need {
        return false;
    }
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&Sha256::digest(client_data_json));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, public_key)
        .verify(&signed, signature)
        .is_ok()
}

// ---------------------------------------------------------------------------
// Challenges
// ---------------------------------------------------------------------------

/// A challenge is its expiry time and a MAC of it under the server secret, so none is stored.
/// It may be answered more than once before it expires; an answer gives nothing that the
/// first one did not (a wrapped key only the passkey opens).
fn make_challenge(st: &AppState, expires_at: i64) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(st.cfg.server_secret.as_bytes()).expect("hmac key");
    mac.update(b"chatapp/passkey-challenge/v1");
    mac.update(&expires_at.to_be_bytes());
    let mut out = expires_at.to_be_bytes().to_vec();
    out.extend_from_slice(&mac.finalize().into_bytes()[..24]);
    out
}

fn challenge_valid(st: &AppState, challenge: &[u8], now: i64) -> bool {
    let Some(head) = challenge.get(..8) else { return false };
    let expires_at = i64::from_be_bytes(head.try_into().expect("8 bytes"));
    bool::from(make_challenge(st, expires_at).ct_eq(challenge)) && now <= expires_at && expires_at <= now + CHALLENGE_TTL_MS
}

/// Passkey challenges that already added a device, until they expire: adding a device is
/// quiet, so one answer of the passkey adds at most one. In memory, like the link sessions
/// (the server is a single instance; a restart forgets at most five minutes of them, and the
/// recovery challenge asked for as well is single-use in the database).
#[derive(Default)]
pub struct UsedChallenges(Mutex<HashMap<Vec<u8>, i64>>);

impl UsedChallenges {
    /// Marks a valid challenge as used; false when it already was.
    fn take(&self, challenge: &[u8], now: i64) -> bool {
        let mut used = self.0.lock().unwrap();
        used.retain(|_, expires_at| *expires_at >= now);
        used.insert(challenge.to_vec(), now + CHALLENGE_TTL_MS).is_none()
    }
}

fn credential_hash(id: &[u8]) -> Vec<u8> {
    Sha256::digest(id).to_vec()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /v1/account/passkeys
pub async fn list(State(st): State<AppState>, p: Principal) -> ApiResult {
    let rows = sqlx::query("SELECT credential_id, platform, created_at FROM account_passkeys WHERE account_id = ? ORDER BY created_at, credential_hash")
        .bind(&p.account)
        .fetch_all(&st.db)
        .await?;
    let passkeys: Vec<_> = rows
        .iter()
        .map(|r| json!({"id": b64::encode(&r.bytes("credential_id")), "platform": r.string("platform"), "created_at": r.i64("created_at")}))
        .collect();
    Ok(reply(StatusCode::OK, json!({"passkeys": passkeys, "rp_id": st.cfg.passkey_rp_id, "max": MAX_PASSKEYS})))
}

#[derive(Deserialize)]
struct AddRequest {
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default, with = "b64")]
    attestation_object: Vec<u8>,
    #[serde(default, with = "b64")]
    wrapped_key: Vec<u8>,
    #[serde(default)]
    platform: String,
}

/// POST /v1/account/passkeys. Asks for the password again: a passkey can take the whole
/// account over, so a stolen session token must not be enough to add one.
pub async fn add(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: AddRequest = parse_json(body, MAX_ATTESTATION_LEN * 2).await?;
    require_range("attestation_object", &req.attestation_object, 1, MAX_ATTESTATION_LEN)?;
    require_range("wrapped_key", &req.wrapped_key, 1, MAX_WRAPPED_KEY_LEN)?;
    if !PLATFORMS.contains(&req.platform.as_str()) {
        return Err(bad_request("unknown platform"));
    }
    super::accounts::verify_auth_key(&st, &st.db, &p.account, &req.auth_key, false).await?;
    let cred = parse_attestation(&req.attestation_object, &st.cfg.passkey_rp_id)
        .ok_or_else(|| bad_request("not a passkey of this server (ES256, with its public key)"))?;

    let mut tx = st.db.begin().await?;
    // The account's row serialises additions, so the limit holds.
    sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE").bind(&p.account).fetch_one(&mut *tx).await?;
    let count = sqlx::query("SELECT COUNT(*) AS n FROM account_passkeys WHERE account_id = ?")
        .bind(&p.account)
        .fetch_one(&mut *tx)
        .await?
        .i64("n");
    if count >= MAX_PASSKEYS {
        return Err(conflict("this account already has the most passkeys allowed"));
    }
    let now = crate::now_millis();
    let res = sqlx::query("INSERT INTO account_passkeys (credential_hash, account_id, credential_id, public_key, wrapped_key, platform, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(credential_hash(&cred.id))
        .bind(&p.account)
        .bind(&cred.id)
        .bind(&cred.public_key[..])
        .bind(&req.wrapped_key)
        .bind(&req.platform)
        .bind(now)
        .execute(&mut *tx)
        .await;
    match res {
        Ok(_) => {}
        Err(e) if is_duplicate_key(&e) => return Err(conflict("this passkey is already in use")),
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    info!(account = %p.account, platform = %req.platform, "passkey added");
    Ok(reply(
        StatusCode::CREATED,
        json!({"id": b64::encode(&cred.id), "platform": req.platform, "created_at": now}),
    ))
}

/// DELETE /v1/account/passkeys/{id} (the credential id, base64url without padding).
pub async fn remove(State(st): State<AppState>, p: Principal, Path(id): Path<String>, body: Body) -> ApiResult {
    let id = URL_SAFE_NO_PAD.decode(id.trim_end_matches('=')).map_err(|_| bad_request("invalid passkey id"))?;
    let proof = super::fresh_auth::read_proof(body).await?;
    super::fresh_auth::check(&st, &p.account, &proof.auth_key).await?;
    let res = sqlx::query("DELETE FROM account_passkeys WHERE credential_hash = ? AND account_id = ?")
        .bind(credential_hash(&id))
        .bind(&p.account)
        .execute(&st.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(not_found("no such passkey"));
    }
    info!(account = %p.account, "passkey removed");
    Ok(no_content())
}

/// POST /v1/auth/passkey/challenge
pub async fn challenge(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> ApiResult {
    st.rate_limit(&format!("recover:ip:{}", st.client_ip(&headers, peer)), st.limits.recover_ip)?;
    let challenge = make_challenge(&st, crate::now_millis() + CHALLENGE_TTL_MS);
    Ok(reply(StatusCode::OK, json!({"challenge": b64::encode(&challenge), "rp_id": st.cfg.passkey_rp_id})))
}

#[derive(Deserialize)]
struct AssertionRequest {
    #[serde(default, with = "b64")]
    challenge: Vec<u8>,
    #[serde(default, with = "b64")]
    credential_id: Vec<u8>,
    #[serde(default, with = "b64")]
    authenticator_data: Vec<u8>,
    #[serde(default, with = "b64")]
    client_data_json: Vec<u8>,
    #[serde(default, with = "b64")]
    signature: Vec<u8>,
}

impl AssertionRequest {
    fn check_sizes(&self) -> Result<(), ApiError> {
        require_range("challenge", &self.challenge, 32, 32)?;
        require_range("credential_id", &self.credential_id, 1, MAX_CREDENTIAL_ID_LEN)?;
        require_range("authenticator_data", &self.authenticator_data, 37, MAX_AUTH_DATA_LEN)?;
        require_range("client_data_json", &self.client_data_json, 1, MAX_CLIENT_DATA_LEN)?;
        require_range("signature", &self.signature, 1, MAX_SIGNATURE_LEN)
    }

    /// The assertion answers `challenge` with the passkey `public_key` belongs to.
    fn signed_by(&self, st: &AppState, public_key: &[u8]) -> bool {
        verify_assertion(public_key, &st.cfg.passkey_rp_id, &self.challenge, &self.authenticator_data, &self.client_data_json, &self.signature)
    }
}

/// Whatever the reason, so that it says nothing about which passkeys exist.
fn not_accepted() -> ApiError {
    unauthorized("passkey not accepted")
}

/// POST /v1/auth/passkey: the account number and the wrapped account secret of the passkey
/// that signed the challenge. Changes nothing: the recovery itself is POST /v1/auth/recover.
pub async fn assert(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> ApiResult {
    st.rate_limit(&format!("recover:ip:{}", st.client_ip(&headers, peer)), st.limits.recover_ip)?;
    let req: AssertionRequest = parse_json(body, MAX_JSON_BODY).await?;
    req.check_sizes()?;
    if !challenge_valid(&st, &req.challenge, crate::now_millis()) {
        return Err(not_accepted());
    }
    let row = sqlx::query("SELECT p.public_key, p.wrapped_key, a.number FROM account_passkeys p JOIN accounts a ON a.id = p.account_id WHERE p.credential_hash = ?")
        .bind(credential_hash(&req.credential_id))
        .fetch_optional(&st.db)
        .await?;
    let Some(row) = row else { return Err(not_accepted()) };
    if !req.signed_by(&st, &row.bytes("public_key")) {
        return Err(not_accepted());
    }
    Ok(reply(
        StatusCode::OK,
        json!({"number": row.string("number"), "wrapped_key": b64::encode(&row.bytes("wrapped_key"))}),
    ))
}

fn device_message(recover_challenge: &[u8], passkey_challenge: &[u8]) -> Vec<u8> {
    [DEVICE_CONTEXT, recover_challenge, passkey_challenge].concat()
}

#[derive(Deserialize)]
struct AddDeviceRequest {
    #[serde(flatten)]
    assertion: AssertionRequest,
    /// From POST /v1/auth/recover/challenge for the account's number.
    #[serde(default, with = "b64")]
    recover_challenge: Vec<u8>,
    /// Signature of [`device_message`] with the key of the recovery phrase.
    #[serde(default, with = "b64")]
    recover_signature: Vec<u8>,
    #[serde(default)]
    device: Option<DeviceInfo>,
}

/// POST /v1/auth/passkey/device: adds a device to the passkey's account and changes nothing
/// else. The passkey's signature alone is not enough: the recovery key, which the client has
/// only once it opened the wrapped copy (with the passkey's own secret), signs as well.
/// Answers like a linked device's login; the other devices are told (`devices_changed`).
pub async fn add_device(State(st): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, body: Body) -> ApiResult {
    st.rate_limit(&format!("recover:ip:{}", st.client_ip(&headers, peer)), st.limits.recover_ip)?;
    let req: AddDeviceRequest = parse_json(body, MAX_JSON_BODY).await?;
    req.assertion.check_sizes()?;
    require_len("recover_challenge", &req.recover_challenge, 32)?;
    require_len("recover_signature", &req.recover_signature, ED25519_SIGNATURE_LEN)?;
    let device = DeviceInfo::validate(req.device.as_ref())?;
    let now = crate::now_millis();
    if !challenge_valid(&st, &req.assertion.challenge, now) {
        return Err(not_accepted());
    }
    let hash = credential_hash(&req.assertion.credential_id);
    let row = sqlx::query("SELECT account_id, public_key FROM account_passkeys WHERE credential_hash = ?")
        .bind(&hash)
        .fetch_optional(&st.db)
        .await?;
    let Some(row) = row else { return Err(not_accepted()) };
    if !req.assertion.signed_by(&st, &row.bytes("public_key")) {
        return Err(not_accepted());
    }
    let account = row.string("account_id");
    // Both challenges are single-use, even if what follows is refused.
    if !st.passkey_challenges.take(&req.assertion.challenge, now) {
        return Err(not_accepted());
    }
    let res = sqlx::query("DELETE FROM recovery_challenges WHERE challenge = ? AND account_id = ? AND expires_at >= ?")
        .bind(&req.recover_challenge)
        .bind(&account)
        .bind(now)
        .execute(&st.db)
        .await?;
    if res.rows_affected() != 1 {
        return Err(not_accepted());
    }
    let msg = device_message(&req.recover_challenge, &req.assertion.challenge);

    // Retry only the transaction: the challenges are already consumed.
    let (row, device_id, token, replaced) = crate::db::retry_tx(|| async {
        let mut tx = st.db.begin().await?;
        let row = sqlx::query("SELECT number, wrapped_account_key, identity_key, kdf, recovery_public_key FROM accounts WHERE id = ? FOR UPDATE")
            .bind(&account)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(row) = row else { return Err(not_accepted()) };
        // Under the account's lock: a recovery or a removal that took the passkey away in the
        // meantime wins (and the recovery key is the current phrase's).
        let still = sqlx::query("SELECT 1 AS ok FROM account_passkeys WHERE credential_hash = ? AND account_id = ? FOR UPDATE")
            .bind(&hash)
            .bind(&account)
            .fetch_optional(&mut *tx)
            .await?;
        if still.is_none() || !ed25519::verify(&row.bytes("recovery_public_key"), &msg, &req.recover_signature) {
            return Err(not_accepted());
        }
        // Like a login: there may be no other device at hand to make room with.
        let (device_id, token, replaced) = create_login_device(&st, &mut tx, &account, device).await?;
        tx.commit().await?;
        Ok((row, device_id, token, replaced))
    })
    .await?;
    login_replaced(&st, &account, device_id, replaced);
    st.hub.send_event(&account, device_id, &json!({"kind": "devices_changed"}));
    info!(account = %account, device = device_id, "device added with a passkey");
    let kdf = RawValue::from_string(row.string("kdf")).map_err(|e| internal_from("invalid stored kdf", e))?;
    Ok(reply(
        StatusCode::OK,
        json!({
            "account_id": account,
            "number": row.string("number"),
            "device_id": device_id,
            "token": token,
            "wrapped_account_key": b64::encode(&row.bytes("wrapped_account_key")),
            "identity_key": b64::encode(&row.bytes("identity_key")),
            "kdf": kdf,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    const RP: &str = "dialog.pm";

    fn key() -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap()
    }

    fn bytes(b: &[u8]) -> Vec<u8> {
        let mut out = match b.len() {
            n @ 0..=23 => vec![0x40 | n as u8],
            n @ 24..=255 => vec![0x58, n as u8],
            n => vec![0x59, (n >> 8) as u8, n as u8],
        };
        out.extend_from_slice(b);
        out
    }

    fn text(s: &str) -> Vec<u8> {
        let mut out = vec![0x60 | s.len() as u8];
        out.extend_from_slice(s.as_bytes());
        out
    }

    /// An attestation object as authenticators build it ("none" format).
    fn attestation(rp: &str, credential_id: &[u8], public_key: &[u8], alg: u8) -> Vec<u8> {
        let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_DATA);
        auth.extend_from_slice(&[0; 4]);
        auth.extend_from_slice(&[0; 16]);
        auth.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(credential_id);
        // {1: 2, 3: alg, -1: 1, -2: x, -3: y}
        auth.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, alg, 0x20, 0x01, 0x21]);
        auth.extend_from_slice(&bytes(&public_key[1..33]));
        auth.push(0x22);
        auth.extend_from_slice(&bytes(&public_key[33..]));
        let mut out = vec![0xa3];
        out.extend_from_slice(&text("fmt"));
        out.extend_from_slice(&text("none"));
        out.extend_from_slice(&text("attStmt"));
        out.push(0xa0);
        out.extend_from_slice(&text("authData"));
        out.extend_from_slice(&bytes(&auth));
        out
    }

    fn assertion(key: &EcdsaKeyPair, rp: &str, challenge: &[u8], flags: u8, kind: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut auth = Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(flags);
        auth.extend_from_slice(&[0; 4]);
        let client = format!(r#"{{"type":"{kind}","challenge":"{}","origin":"https://dialog.pm"}}"#, URL_SAFE_NO_PAD.encode(challenge)).into_bytes();
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(&client));
        let sig = key.sign(&SystemRandom::new(), &signed).unwrap().as_ref().to_vec();
        (auth, client, sig)
    }

    const ES256: u8 = 0x26; // -7

    #[test]
    fn a_challenge_adds_one_device() {
        let used = UsedChallenges::default();
        assert!(used.take(&[1; 32], 1000));
        assert!(!used.take(&[1; 32], 1001));
        assert!(used.take(&[2; 32], 1001));
        // Forgotten once no challenge of that age is valid any more.
        used.take(&[3; 32], 1002 + CHALLENGE_TTL_MS);
        assert_eq!(used.0.lock().unwrap().len(), 1);
    }

    /// What signs a recovery does not add a device, and the other way round.
    #[test]
    fn the_device_signature_has_its_own_context() {
        let msg = device_message(&[1; 32], &[2; 32]);
        assert_eq!(msg.len(), DEVICE_CONTEXT.len() + 64);
        assert!(!msg.starts_with(b"chatapp-recover-v1:"));
        assert_ne!(msg, device_message(&[2; 32], &[1; 32]));
    }

    #[test]
    fn a_new_passkey_is_read_from_its_attestation() {
        let k = key();
        let id = [5u8; 20];
        let cred = parse_attestation(&attestation(RP, &id, k.public_key().as_ref(), ES256), RP).unwrap();
        assert_eq!(cred.id, id);
        assert_eq!(&cred.public_key[..], k.public_key().as_ref());
        // A long credential id (two-byte CBOR length around it).
        let long = [6u8; 300];
        assert_eq!(parse_attestation(&attestation(RP, &long, k.public_key().as_ref(), ES256), RP).unwrap().id, long);
    }

    #[test]
    fn other_attestations_are_refused() {
        let k = key();
        let pk = k.public_key().as_ref().to_vec();
        // Made for another site.
        assert!(parse_attestation(&attestation("example.org", &[5; 20], &pk, ES256), RP).is_none());
        // Another algorithm (RS256 = -257 would not even fit; here EdDSA = -8).
        assert!(parse_attestation(&attestation(RP, &[5; 20], &pk, 0x27), RP).is_none());
        // Cut short, empty, or not CBOR at all.
        let good = attestation(RP, &[5; 20], &pk, ES256);
        for n in [0, 1, 10, good.len() - 1] {
            assert!(parse_attestation(&good[..n], RP).is_none(), "{n} bytes");
        }
        assert!(parse_attestation(&[0xff; 64], RP).is_none());
    }

    #[test]
    fn an_assertion_is_accepted_only_whole() {
        let k = key();
        let pk = k.public_key().as_ref();
        let ch = [3u8; 32];
        let ok = FLAG_USER_PRESENT | FLAG_USER_VERIFIED;
        let (auth, client, sig) = assertion(&k, RP, &ch, ok, "webauthn.get");
        assert!(verify_assertion(pk, RP, &ch, &auth, &client, &sig));
        // Another challenge, another passkey, another site.
        assert!(!verify_assertion(pk, RP, &[4u8; 32], &auth, &client, &sig));
        assert!(!verify_assertion(key().public_key().as_ref(), RP, &ch, &auth, &client, &sig));
        assert!(!verify_assertion(pk, "example.org", &ch, &auth, &client, &sig));
        // The user was not verified (no biometrics or PIN).
        let (a, c, s) = assertion(&k, RP, &ch, FLAG_USER_PRESENT, "webauthn.get");
        assert!(!verify_assertion(pk, RP, &ch, &a, &c, &s));
        // The signature of a registration is not an assertion.
        let (a, c, s) = assertion(&k, RP, &ch, ok, "webauthn.create");
        assert!(!verify_assertion(pk, RP, &ch, &a, &c, &s));
        // Changed after signing.
        let mut tampered = auth.clone();
        tampered[36] ^= 1;
        assert!(!verify_assertion(pk, RP, &ch, &tampered, &client, &sig));
        assert!(!verify_assertion(pk, RP, &ch, &auth, &client, &sig[..sig.len() - 1]));
        assert!(!verify_assertion(pk, RP, &ch, &auth, b"not json", &sig));
    }
}
