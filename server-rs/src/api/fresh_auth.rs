//! Asking for the password again before a security change (docs/API.md section 2, "Asking for
//! the password again").
//!
//! A device's bearer token alone may turn off the approval of logins, turn two-step
//! verification on, unlink the account's other devices and remove its passkeys. Released apps
//! send nothing else with those requests, so the server cannot require more from everyone, and
//! an app saying what it supports proves nothing: whoever stole the token says what they like.
//! So the account decides. With `fresh_auth` on, those requests need the password's auth key;
//! turning it on or off always does. Off (every account until an app turns it on), the proof is
//! optional, and checked when it is there.

use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;

use super::no_content;
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{bad_request, ApiError, ApiResult};
use crate::state::AppState;
use crate::validate::{b64, parse_json, read_body, MAX_JSON_BODY};

/// The proof in the body of a request that has no other.
#[derive(Default, Deserialize)]
pub(super) struct Proof {
    #[serde(default, with = "b64")]
    pub auth_key: Vec<u8>,
}

/// The proof in a body that released apps leave empty.
pub(super) async fn read_proof(body: Body) -> Result<Proof, ApiError> {
    let bytes = read_body(body, MAX_JSON_BODY).await?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Proof::default());
    }
    parse_json(Body::from(bytes), MAX_JSON_BODY).await
}

/// 403 (released apps take a 401 for the end of their session).
fn fresh_auth_required() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "fresh_auth_required", "this account asks for the password before this change")
}

pub(super) async fn is_on(st: &AppState, account: &str) -> Result<bool, sqlx::Error> {
    let row = sqlx::query("SELECT fresh_auth FROM accounts WHERE id = ?").bind(account).fetch_optional(&st.db).await?;
    Ok(row.is_some_and(|r| r.i64("fresh_auth") != 0))
}

/// Checks the proof of a security change: right when there is one (403 otherwise), and there
/// when the account asks for it.
pub(super) async fn check(st: &AppState, account: &str, auth_key: &[u8]) -> Result<(), ApiError> {
    if !auth_key.is_empty() {
        return super::accounts::verify_auth_key(st, &st.db, account, auth_key, false).await;
    }
    if is_on(st, account).await? {
        return Err(fresh_auth_required());
    }
    Ok(())
}

/// The two-step code of a password change: checked when there is one, and needed when the
/// account asks for fresh proof (nothing to check while two-step verification is off).
pub(super) async fn check_code(
    st: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    account: &str,
    code: &str,
) -> Result<(), ApiError> {
    if code.is_empty() {
        let row = sqlx::query("SELECT (fresh_auth <> 0 AND totp_secret IS NOT NULL) AS need FROM accounts WHERE id = ?")
            .bind(account)
            .fetch_one(&mut **tx)
            .await?;
        return if row.i64("need") != 0 { Err(fresh_auth_required()) } else { Ok(()) };
    }
    super::totp::check_totp(st, tx, account, code).await
}

#[derive(Deserialize)]
struct SetRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default, with = "b64")]
    auth_key: Vec<u8>,
    #[serde(default)]
    totp_code: String,
}

/// PUT /v1/account/fresh-auth {"enabled", "auth_key", "totp_code"}
pub async fn set(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    let req: SetRequest = parse_json(body, MAX_JSON_BODY).await?;
    let Some(enabled) = req.enabled else {
        return Err(bad_request("enabled is required"));
    };
    let mut tx = st.db.begin().await?;
    super::accounts::verify_auth_key(&st, &mut *tx, &p.account, &req.auth_key, true).await?;
    super::totp::check_totp(&st, &mut tx, &p.account, &req.totp_code).await?;
    sqlx::query("UPDATE accounts SET fresh_auth = ? WHERE id = ?").bind(enabled).bind(&p.account).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn released_apps_send_no_proof() {
        for body in ["", " \n", "{}"] {
            assert!(read_proof(Body::from(body)).await.unwrap().auth_key.is_empty(), "{body:?}");
        }
        assert_eq!(read_proof(Body::from(r#"{"auth_key":"AQID"}"#)).await.unwrap().auth_key, [1, 2, 3]);
        assert!(read_proof(Body::from("[")).await.is_err());
    }
}
