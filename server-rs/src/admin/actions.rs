//! The record of what administrators did: `admin_actions` (migration 40, docs/ADMIN-API.md).
//!
//! Every admin request that is not a GET gets a row before it runs and one with its status after.
//! It does not run when the first cannot be written. Rows are only ever added. Each carries a MAC
//! over its fields and the MAC of the row before it, under a key derived from the server secret,
//! so that a row changed, removed or inserted in the database shows (`list`). Rows removed at the
//! end show only to someone who noted a later `head`.

use axum::extract::{RawQuery, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::MySqlPool;
use tracing::error;

use super::{int_param, params};
use crate::api::reply;
use crate::db::RowExt;
use crate::error::{internal_from, ApiResult};
use crate::state::AppState;

/// The status of a row written before its request ran.
const BEGUN: u16 = 0;
const MAX_PATH: usize = 255;

struct Action<'a> {
    id: u64,
    at: i64,
    key: &'a str,
    method: &'a str,
    path: &'a str,
    status: u16,
    /// The row of the same request from before it ran.
    request: Option<u64>,
}

impl Action<'_> {
    fn mac(&self, secret: &str, prev: &[u8]) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
        m.update(b"dialog/admin-actions/v1\0");
        m.update(prev);
        m.update(&self.id.to_be_bytes());
        m.update(&self.at.to_be_bytes());
        m.update(&self.status.to_be_bytes());
        // Ids start at 1.
        m.update(&self.request.unwrap_or(0).to_be_bytes());
        for text in [self.key, self.method, self.path] {
            m.update(&(text.len() as u64).to_be_bytes());
            m.update(text.as_bytes());
        }
        m.finalize().into_bytes().to_vec()
    }
}

/// Adds a row at the end of the chain; returns its id.
async fn append(db: &MySqlPool, secret: &str, key: &str, method: &str, path: &str, status: u16, request: Option<u64>) -> Result<u64, sqlx::Error> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match try_append(db, secret, key, method, path, status, request).await {
            // Two requests at once: the other one took the place.
            Err(e) if attempt < 6 && (crate::db::is_retryable(&e) || crate::db::is_duplicate_key(&e)) => {}
            r => return r,
        }
    }
}

async fn try_append(db: &MySqlPool, secret: &str, key: &str, method: &str, path: &str, status: u16, request: Option<u64>) -> Result<u64, sqlx::Error> {
    let mut tx = db.begin().await?;
    let last = sqlx::query("SELECT id, mac FROM admin_actions ORDER BY id DESC LIMIT 1 FOR UPDATE").fetch_optional(&mut *tx).await?;
    let (last_id, prev) = last.map_or((0, vec![0u8; 32]), |r| (r.i64("id") as u64, r.bytes("mac")));
    let a = Action { id: last_id + 1, at: crate::now_millis(), key, method, path, status, request };
    sqlx::query("INSERT INTO admin_actions (id, at, key_id, method, path, status, request_id, mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(a.id)
        .bind(a.at)
        .bind(key)
        .bind(method)
        .bind(path)
        .bind(status)
        .bind(request)
        .bind(a.mac(secret, &prev))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(a.id)
}

/// Runs a verified request, recorded unless it only reads.
pub async fn recorded(st: &AppState, key: &str, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    let method = req.method().as_str().to_string();
    // Never the query string or the body. A path that matched a route is ASCII.
    let path: String = req.uri().path().chars().take(MAX_PATH).collect();
    let secret = &st.cfg.server_secret;
    let id = match append(&st.db, secret, key, &method, &path, BEGUN, None).await {
        Ok(id) => id,
        Err(e) => return internal_from("admin action not recorded, so not done", e).into_response(),
    };
    let resp = next.run(req).await;
    if let Err(e) = append(&st.db, secret, key, &method, &path, resp.status().as_u16(), Some(id)).await {
        // What was done is done; its first row says it was begun.
        error!(error = %e, action = id, "the result of an admin action was not recorded");
    }
    resp
}

/// Whether consecutive rows, oldest first, continue the chain after a row with id `last` and
/// MAC `prev`.
fn chain_ok(secret: &str, mut last: u64, mut prev: Vec<u8>, rows: &[(Action<'_>, Vec<u8>)]) -> bool {
    rows.iter().all(|(a, mac)| {
        let ok = a.id == last + 1 && a.mac(secret, &prev) == *mac;
        last = a.id;
        prev.clone_from(mac);
        ok
    })
}

/// GET /v1/admin/actions?limit=100&before=<id>: newest first.
pub async fn list(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let limit = int_param(&p, "limit", 100, 1, 500)?;
    let before = int_param(&p, "before", i64::MAX, 1, i64::MAX)?;
    // One more than asked for: the row the oldest one of the page continues.
    let mut rows = sqlx::query(
        "SELECT id, at, key_id, method, path, status, request_id, mac FROM admin_actions WHERE id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&st.db)
    .await?;
    let (last, prev) = if rows.len() as i64 > limit {
        let r = rows.pop().expect("more than limit");
        (r.i64("id") as u64, r.bytes("mac"))
    } else {
        (0, vec![0u8; 32])
    };
    let texts: Vec<[String; 3]> = rows.iter().rev().map(|r| [r.string("key_id"), r.string("method"), r.string("path")]).collect();
    let chain: Vec<(Action, Vec<u8>)> = rows
        .iter()
        .rev()
        .zip(&texts)
        .map(|(r, [key, method, path])| {
            let a = Action {
                id: r.i64("id") as u64,
                at: r.i64("at"),
                key,
                method,
                path,
                status: r.i64("status") as u16,
                request: r.opt_i64("request_id").map(|v| v as u64),
            };
            (a, r.bytes("mac"))
        })
        .collect();
    let items: Vec<Value> = chain
        .iter()
        .rev()
        .map(|(a, mac)| {
            json!({
                "id": a.id, "at": a.at, "key": a.key, "method": a.method, "path": a.path,
                "status": (a.status != BEGUN).then_some(a.status), "request_id": a.request, "mac": hex::encode(mac),
            })
        })
        .collect();
    let ok = chain_ok(&st.cfg.server_secret, last, prev, &chain);
    Ok(reply(StatusCode::OK, json!({ "actions": items, "chain_ok": ok, "more": last > 0 })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_or_missing_row_breaks_the_chain() {
        let secret = "s".repeat(32);
        let genesis = vec![0u8; 32];
        let build = |paths: &[&'static str]| {
            let mut prev = genesis.clone();
            let mut rows: Vec<(Action<'static>, Vec<u8>)> = Vec::new();
            for (i, path) in paths.iter().enumerate() {
                let a = Action { id: i as u64 + 1, at: 1000 + i as i64, key: "56475aa75463474c", method: "POST", path, status: 204, request: None };
                prev = a.mac(&secret, &prev);
                rows.push((a, prev.clone()));
            }
            rows
        };
        let paths = ["/v1/admin/a", "/v1/admin/b", "/v1/admin/c"];
        assert!(chain_ok(&secret, 0, genesis.clone(), &build(&paths)));
        assert!(chain_ok(&secret, 0, genesis.clone(), &[]));
        // A page from the middle continues the row before it.
        let rows = build(&paths);
        assert!(chain_ok(&secret, 1, rows[0].1.clone(), &rows[1..]));
        assert!(!chain_ok(&secret, 0, genesis.clone(), &rows[1..]), "the first row is gone");
        let mut rows = build(&paths);
        rows.remove(1);
        assert!(!chain_ok(&secret, 0, genesis.clone(), &rows));
        let mut rows = build(&paths);
        rows[1].0.path = "/v1/admin/x";
        assert!(!chain_ok(&secret, 0, genesis.clone(), &rows));
        let mut rows = build(&paths);
        rows[2].0.status = 500;
        assert!(!chain_ok(&secret, 0, genesis.clone(), &rows));
        // Whoever can write the table, but does not have the secret, cannot make it whole again.
        assert!(!chain_ok(&"t".repeat(32), 0, genesis.clone(), &build(&paths)));
    }
}
