//! Directory lookups and profiles (API sections 6 and 8).

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::keys::null_default;
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::{placeholders, RowExt};
use crate::error::{bad_request, not_found, too_large, ApiResult};
use crate::ids;
use crate::ratelimit::{Limiter, Rules};
use crate::state::AppState;
use crate::validate::{
    b64, optional_attachment_id, parse_json, path_uuid, MAX_JSON_BODY, MAX_PHONE_HASHES,
    MAX_PROFILE_DATA,
};

const PHONE_HASH_LEN: usize = 32;

/// Go's base64.RawURLEncoding: no padding, non-zero trailing bits accepted.
const RAW_URL_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Replies with the directory entry of the account whose `column` equals `value`.
pub(crate) async fn write_directory_entry(st: &AppState, column: &str, value: &str) -> ApiResult {
    Ok(reply(StatusCode::OK, directory_entry(st, column, value).await?))
}

/// The directory entry of the account whose `column` equals `value` (404 when there is none).
pub(crate) async fn directory_entry(st: &AppState, column: &str, value: &str) -> Result<serde_json::Value, crate::error::ApiError> {
    // nosemgrep: dialog-sql-built-with-format -- only a column name given as a literal by every caller is joined in
    let row = sqlx::query(&format!(
        "SELECT id, number, identity_key, username FROM accounts WHERE {column} = ?"
    ))
    .bind(value)
    .fetch_optional(&st.db)
    .await?;
    let Some(r) = row else {
        return Err(not_found("unknown account"));
    };
    // The badge of an official account, with the operator's signature (operator.rs): absent
    // for everyone else.
    let badge = super::operator::badge_of(st, &r.string("id")).await?;
    let mut entry = json!({
        "account_id": r.string("id"),
        "number": r.string("number"),
        "identity_key": r.opt_bytes("identity_key").map(|b| b64::encode(&b)),
        "username": r.opt_string("username"),
    });
    if let Some(badge) = badge {
        entry["badge"] = badge;
    }
    Ok(entry)
}

pub async fn by_number(
    State(st): State<AppState>,
    p: Principal,
    Path(number): Path<String>,
) -> ApiResult {
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    if !ids::valid_number(&number) {
        return Err(bad_request("number must be 16 digits"));
    }
    write_directory_entry(&st, "number", &number).await
}

pub async fn by_account(
    State(st): State<AppState>,
    p: Principal,
    Path(account_id): Path<String>,
) -> ApiResult {
    // Resolves an account id (seen in groups, envelopes or the key transparency log) to its
    // login number: same budget as the other directory lookups.
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let id = path_uuid("account_id", &account_id)?;
    write_directory_entry(&st, "id", &id).await
}

/// Finds one account by the SHA-256 of its phone number (search box), only if the owner keeps
/// the number findable. Older apps: the hash is in the path, which proxies may log; current
/// apps use [`phone_post`].
pub async fn phone(
    State(st): State<AppState>,
    p: Principal,
    Path(hash): Path<String>,
) -> ApiResult {
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let cleaned: String = hash.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    let hash = match RAW_URL_LENIENT.decode(cleaned) {
        Ok(h) if h.len() == PHONE_HASH_LEN => h,
        _ => return Err(bad_request("hash must be a base64url SHA-256 value")),
    };
    charge_phone_hash(&st, &p.account)?;
    phone_entry(&st, &hash).await
}

#[derive(Deserialize)]
struct PhoneRequest {
    #[serde(default)]
    hash: String,
}

/// [`phone`] with the hash in the body (`{"hash": "<base64 or base64url SHA-256>"}`), so it
/// is not in any URL a proxy or access log keeps. Same budget and answer.
pub async fn phone_post(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(
        &format!("dir-number:acct:{}", p.account),
        st.limits.directory_number,
    )?;
    let req: PhoneRequest = parse_json(body, MAX_JSON_BODY).await?;
    let hash = b64::decode(&req.hash)
        .or_else(|| RAW_URL_LENIENT.decode(req.hash.trim_end_matches('=')).ok())
        .filter(|h| h.len() == PHONE_HASH_LEN)
        .ok_or_else(|| bad_request("hash must be a base64 SHA-256 value"))?;
    charge_phone_hash(&st, &p.account)?;
    phone_entry(&st, &hash).await
}

/// Whether `account` may look up one more phone hash now with [`phone`] or [`phone_post`]: one
/// hash of the same `directory_phone_hashes` budget that [`phones`] draws from, so that asking
/// for the hashes one at a time tests no more of the phone directory than asking in batches.
/// (Not the `directory_phones` request budget: that one counts whole address books.)
pub(crate) fn phone_hash_allowed(limiter: &Limiter, rules: &Rules, account: &str) -> Result<(), std::time::Duration> {
    limiter.allow_n(&format!("dir-phone-hashes:acct:{account}"), rules.directory_phone_hashes, 1)
}

fn charge_phone_hash(st: &AppState, account: &str) -> Result<(), crate::error::ApiError> {
    phone_hash_allowed(&st.limiter, &st.limits, account).map_err(|wait| {
        crate::metrics::rate_limited("dir-phone-hashes");
        crate::error::rate_limited(wait)
    })
}

/// The directory entry of the account with this phone hash, if its owner made it findable.
/// The hash is only compared: never stored, never logged.
async fn phone_entry(st: &AppState, hash: &[u8]) -> ApiResult {
    let row = sqlx::query!("SELECT id AS `id: String`, number AS `number: String`, identity_key, username AS `username: String` FROM accounts WHERE phone_hash = ? AND discoverable_by_phone = 1", hash)
        .fetch_optional(&st.db)
        .await?;
    let Some(r) = row else {
        return Err(not_found("unknown account"));
    };
    Ok(reply(
        StatusCode::OK,
        json!({
            "account_id": r.id,
            "number": r.number,
            "identity_key": Some(r.identity_key).map(|b| b64::encode(&b)),
            "username": r.username,
        }),
    ))
}

#[derive(Deserialize)]
struct PhonesRequest {
    #[serde(default, deserialize_with = "null_default")]
    hashes: Vec<Option<String>>,
}

#[derive(Serialize)]
struct PhoneMatch {
    #[serde(with = "b64")]
    hash: Vec<u8>,
    account_id: String,
    number: String,
}

/// Whether `account` may look up `hashes` more phone hashes now: one request of the
/// `directory_phones` budget and `hashes` of the `directory_phone_hashes` budget. On refusal,
/// how long until it may.
pub(crate) fn phone_lookup_allowed(limiter: &Limiter, rules: &Rules, account: &str, hashes: usize) -> Result<(), std::time::Duration> {
    limiter.allow(&format!("dir-phones:acct:{account}"), rules.directory_phones)?;
    let n = u32::try_from(hashes).unwrap_or(u32::MAX);
    limiter.allow_n(&format!("dir-phone-hashes:acct:{account}"), rules.directory_phone_hashes, n)
}

/// Contact discovery. The hashes are compared with the accounts that made their verified number
/// findable and dropped with the request: never stored, never logged (only the counts would
/// be, and are not).
pub async fn phones(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: PhonesRequest = parse_json(body, MAX_JSON_BODY).await?;
    // Decoded like Go's [][]byte: null entries are empty, bad base64 fails the whole body.
    let mut hashes = Vec::with_capacity(req.hashes.len());
    for h in &req.hashes {
        match h {
            None => hashes.push(Vec::new()),
            Some(s) => hashes.push(
                b64::decode(s)
                    .ok_or_else(|| bad_request("invalid JSON body: illegal base64 data"))?,
            ),
        }
    }
    if hashes.len() > MAX_PHONE_HASHES {
        return Err(bad_request("at most 1000 hashes per request"));
    }
    let mut unique: Vec<Vec<u8>> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for h in hashes {
        if h.len() != PHONE_HASH_LEN {
            return Err(bad_request("hashes must be 32-byte SHA-256 values"));
        }
        if seen.insert(h.clone()) {
            unique.push(h);
        }
    }
    phone_lookup_allowed(&st.limiter, &st.limits, &p.account, unique.len()).map_err(|wait| {
        crate::metrics::rate_limited("dir-phones");
        crate::error::rate_limited(wait)
    })?;
    let mut matches = Vec::new();
    if !unique.is_empty() {
        // phone_hash is only set for verified phones.
        let sql = format!(
            "SELECT phone_hash, id, number FROM accounts WHERE discoverable_by_phone = 1 AND phone_hash IN ({})",
            placeholders(unique.len())
        );
        let mut q = sqlx::query(&sql);
        for h in &unique {
            q = q.bind(h);
        }
        for r in q.fetch_all(&st.db).await? {
            matches.push(PhoneMatch {
                hash: r.bytes("phone_hash"),
                account_id: r.string("id"),
                number: r.string("number"),
            });
        }
    }
    Ok(reply(StatusCode::OK, json!({"matches": matches})))
}

#[derive(Deserialize)]
struct PutProfileRequest {
    #[serde(default, with = "b64")]
    data: Vec<u8>,
    #[serde(default)]
    avatar_id: Option<String>,
}

pub async fn put_profile(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: PutProfileRequest = parse_json(body, MAX_JSON_BODY).await?;
    if req.data.is_empty() {
        return Err(bad_request("data is required"));
    }
    if req.data.len() > MAX_PROFILE_DATA {
        return Err(too_large("data exceeds 64 KiB"));
    }
    optional_attachment_id("avatar_id", req.avatar_id.as_deref())?;
    let mut tx = st.db.begin().await?;
    let old = sqlx::query("SELECT avatar_id FROM profiles WHERE account_id = ? FOR UPDATE")
        .bind(&p.account)
        .fetch_optional(&mut *tx)
        .await?
        .and_then(|r| r.opt_string("avatar_id"));
    sqlx::query!(
        "INSERT INTO profiles (account_id, data, avatar_id, updated_at) VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE data = VALUES(data), avatar_id = VALUES(avatar_id), updated_at = VALUES(updated_at)",
        &p.account,
        &req.data,
        &req.avatar_id,
        crate::now_millis()
    )
    .execute(&mut *tx)
    .await?;
    super::attachments::avatar_replaced(&mut tx, &p.account, old.as_deref(), req.avatar_id.as_deref()).await?;
    tx.commit().await?;
    Ok(no_content())
}

pub async fn get_profile(
    State(st): State<AppState>,
    _p: Principal,
    Path(account_id): Path<String>,
) -> ApiResult {
    let id = path_uuid("account_id", &account_id)?;
    let row = sqlx::query!("SELECT data, avatar_id AS `avatar_id: String`, updated_at FROM profiles WHERE account_id = ?", &id)
        .fetch_optional(&st.db)
        .await?;
    let Some(r) = row else {
        return Err(not_found("no profile"));
    };
    let mut profile = json!({
        "data": Some(r.data).map(|b| b64::encode(&b)),
        "avatar_id": r.avatar_id,
        "updated_at": r.updated_at,
    });
    // The badge of an official account (operator.rs), so that apps refreshing a contact's
    // profile see it granted or removed; absent for everyone else. The apps check it against
    // the identity key they hold for the account.
    if let Some(badge) = super::operator::badge_of(&st, &id).await? {
        profile["badge"] = badge;
    }
    Ok(reply(StatusCode::OK, profile))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone lookup budget: requests and hashes per account, separately for each account.
    #[test]
    fn phone_lookups_are_limited_per_account() {
        let rules = Rules::defaults();
        let limiter = Limiter::new();
        let budget = rules.directory_phone_hashes.burst as usize;
        assert!(budget <= 5000, "a day's budget is an address book, not a country");
        // An address book in batches of 1000 within the day's budget.
        let mut left = budget;
        while left > 0 {
            let n = left.min(MAX_PHONE_HASHES);
            assert!(phone_lookup_allowed(&limiter, &rules, "a", n).is_ok());
            left -= n;
        }
        // Then not one more hash today, however small the request.
        let wait = phone_lookup_allowed(&limiter, &rules, "a", 1).unwrap_err();
        assert!(wait > std::time::Duration::from_secs(1));
        // Another account has its own budget.
        assert!(phone_lookup_allowed(&limiter, &rules, "b", MAX_PHONE_HASHES).is_ok());
        // Many tiny requests run out of the request budget first.
        let limiter = Limiter::new();
        for _ in 0..rules.directory_phones.burst {
            assert!(phone_lookup_allowed(&limiter, &rules, "c", 1).is_ok());
        }
        assert!(phone_lookup_allowed(&limiter, &rules, "c", 1).is_err());
        // Hashes looked up one at a time come out of the same day's budget as the batches.
        let limiter = Limiter::new();
        assert!(phone_lookup_allowed(&limiter, &rules, "e", budget.min(MAX_PHONE_HASHES) - 1).is_ok());
        let mut left = budget - (budget.min(MAX_PHONE_HASHES) - 1);
        while left > 0 {
            assert!(phone_hash_allowed(&limiter, &rules, "e").is_ok());
            left -= 1;
        }
        let wait = phone_hash_allowed(&limiter, &rules, "e").unwrap_err();
        assert!(wait > std::time::Duration::from_secs(1));
        assert!(phone_lookup_allowed(&limiter, &rules, "e", 2).is_err(), "nor in a batch");
        assert!(phone_hash_allowed(&limiter, &rules, "f").is_ok(), "another account has its own");
        // Rate limits switched off (the end-to-end tests): nothing is refused.
        let off = Rules::default();
        for _ in 0..100 {
            assert!(phone_lookup_allowed(&limiter, &off, "d", MAX_PHONE_HASHES).is_ok());
        }
    }
}
