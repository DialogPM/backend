//! Encrypted record vault (API section 10).

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::keys::null_default;
use super::{query_int, reply};
use crate::auth::Principal;
use crate::db::{placeholders, RowExt};
use crate::error::{bad_request, too_large, unauthorized, ApiError, ApiResult};
use crate::state::AppState;
use crate::validate::{
    b64, parse_json, MAX_VAULT_RECORDS, MAX_VAULT_RECORD_DATA, MAX_VAULT_RECORD_ID_LEN,
};

/// JSON body limit of PUT /v1/vault/records: larger than the default so that a request can
/// carry several near-maximum records.
const MAX_VAULT_BODY: usize = 16 << 20;

const DEFAULT_VAULT_LIMIT: i64 = 500;
/// Record data one page of GET /v1/vault/records carries at most (a page always has at least
/// one record). 500 records of 256 KiB would be 128 MiB of data, held several times over
/// while the answer is built; pages of ordinary records (a few KiB each) are far below this
/// and stay at 500 records. The client asks again from the last sequence number while the
/// page says `more`.
const MAX_VAULT_PAGE_BYTES: i64 = 32 << 20;
/// Attempts to store a batch whose sequence numbers were overtaken by another device of the
/// same account (see `put_records`).
const SEQ_ATTEMPTS: usize = 5;
/// Charged to the quota for every record on top of its data, deleted (tombstone) records
/// included: a row costs its id, index entries and a sequence number even with no data, so
/// records cannot be created for free.
pub const VAULT_RECORD_OVERHEAD: i64 = 128;
/// Records (live or deleted) one account may hold.
pub const MAX_VAULT_RECORDS_PER_ACCOUNT: i64 = 100_000;

fn validate_vault_id(id: &str) -> Result<(), ApiError> {
    if id.is_empty()
        || id.len() > MAX_VAULT_RECORD_ID_LEN
        || id.chars().count() > MAX_VAULT_RECORD_ID_LEN
    {
        return Err(bad_request("record id must be 1..128 characters"));
    }
    if id.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return Err(bad_request("record id must not contain control characters"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RecordIn {
    #[serde(default, deserialize_with = "null_default")]
    id: String,
    /// null or absent stores a NULL (deleted) record.
    #[serde(default, with = "b64::opt")]
    data: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct PutVaultRequest {
    #[serde(default, deserialize_with = "null_default")]
    records: Vec<RecordIn>,
}

pub async fn put_records(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(&format!("vault-put:{}", p.account), st.limits.vault_put_account)?;
    let req: PutVaultRequest = parse_json(body, MAX_VAULT_BODY).await?;
    if req.records.is_empty() {
        return Err(bad_request("records must not be empty"));
    }
    if req.records.len() > MAX_VAULT_RECORDS {
        return Err(bad_request("at most 500 records per request"));
    }
    // Later entries with the same id win.
    let mut order: Vec<String> = Vec::new();
    let mut by_id: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    for rec in req.records {
        validate_vault_id(&rec.id)?;
        if rec
            .data
            .as_ref()
            .is_some_and(|d| d.len() > MAX_VAULT_RECORD_DATA)
        {
            return Err(too_large("record data exceeds 256 KiB"));
        }
        if !by_id.contains_key(&rec.id) {
            order.push(rec.id.clone());
        }
        by_id.insert(rec.id, rec.data);
    }
    for _ in 0..SEQ_ATTEMPTS {
        if let Some(seq) = store_records(&st, &p.account, &order, &by_id).await? {
            return Ok(reply(StatusCode::OK, json!({"seq": seq})));
        }
    }
    Err(crate::error::conflict("the vault is being written by another device, try again"))
}

/// Stores one batch; None when its sequence numbers were overtaken (the caller tries again
/// with new ones).
///
/// The sequence numbers come from one counter for the whole server. They are reserved in a
/// statement of their own, before the transaction: reserved inside it, the counter's row would
/// stay locked until the commit, and one account storing 500 large records would make every
/// other account's vault writes wait. What must hold is the order within one account (a device
/// reads "everything after the last number I saw"): once the account's row is locked, the
/// reserved numbers must be above everything the account already stored. If another device of
/// the account stored a later block first, this batch gives its numbers up and reserves new
/// ones.
async fn store_records(
    st: &AppState,
    account: &str,
    order: &[String],
    by_id: &HashMap<String, Option<Vec<u8>>>,
) -> Result<Option<i64>, ApiError> {
    let len_of = |id: &str| {
        VAULT_RECORD_OVERHEAD + id.len() as i64 + by_id[id].as_ref().map_or(0, |d| d.len() as i64)
    };
    let n = order.len() as i64;
    let res = sqlx::query("UPDATE vault_counter SET value = LAST_INSERT_ID(value + ?) WHERE id = 1")
        .bind(n)
        .execute(&st.db)
        .await?;
    let mut seq = res.last_insert_id() as i64 - n;

    let mut tx = st.db.begin().await?;
    let used = match sqlx::query!("SELECT vault_bytes FROM accounts WHERE id = ? FOR UPDATE", account)
        .fetch_optional(&mut *tx)
        .await?
    {
        Some(r) => r.vault_bytes,
        None => return Err(unauthorized("account not found")),
    };
    let newest: i64 = sqlx::query_scalar("SELECT CAST(COALESCE(MAX(seq), 0) AS SIGNED) FROM vault_records WHERE account_id = ?")
        .bind(account)
        .fetch_one(&mut *tx)
        .await?;
    if newest > seq {
        return Ok(None);
    }
    let sql = format!(
        "SELECT record_id, size FROM vault_records WHERE account_id = ? AND record_id IN ({}) FOR UPDATE",
        placeholders(order.len())
    );
    let mut q = sqlx::query(&sql).bind(account);
    for id in order {
        q = q.bind(id);
    }
    let old_size: HashMap<String, i64> = q
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| (r.string("record_id"), r.i64("size")))
        .collect();
    let delta: i64 = order
        .iter()
        .map(|id| len_of(id) - old_size.get(id).copied().unwrap_or(0))
        .sum();
    if delta > 0 && used + delta > st.cfg.vault_quota_bytes {
        return Err(too_large("vault quota exceeded"));
    }
    let new_ids = order.iter().filter(|id| !old_size.contains_key(*id)).count() as i64;
    if new_ids > 0 {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vault_records WHERE account_id = ?")
            .bind(account)
            .fetch_one(&mut *tx)
            .await?;
        if count + new_ids > MAX_VAULT_RECORDS_PER_ACCOUNT {
            return Err(too_large(format!("at most {MAX_VAULT_RECORDS_PER_ACCOUNT} vault records per account")));
        }
    }
    for id in order {
        seq += 1;
        sqlx::query!(
            "INSERT INTO vault_records (account_id, record_id, data, size, seq) VALUES (?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE data = VALUES(data), size = VALUES(size), seq = VALUES(seq)",
            account,
            id,
            &by_id[id],
            len_of(id),
            seq
        )
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query!("UPDATE accounts SET vault_bytes = GREATEST(0, vault_bytes + ?) WHERE id = ?", delta, account)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(seq))
}

#[derive(Serialize)]
struct RecordOut {
    id: String,
    #[serde(with = "b64::opt")]
    data: Option<Vec<u8>>,
    seq: i64,
}

#[derive(Serialize)]
struct Page {
    records: Vec<RecordOut>,
    more: bool,
}

/// How many of a page's records (given by their stored sizes, in order) fit in `budget` bytes:
/// at least one, so that a record larger than the budget is still served.
fn page_len(sizes: &[i64], budget: i64) -> usize {
    let mut total = 0i64;
    for (i, size) in sizes.iter().enumerate() {
        total = total.saturating_add((*size).max(0));
        if total > budget && i > 0 {
            return i;
        }
    }
    sizes.len()
}

pub async fn get_records(
    State(st): State<AppState>,
    p: Principal,
    RawQuery(q): RawQuery,
) -> ApiResult {
    st.rate_limit(&format!("vault-get:{}", p.account), st.limits.vault_get_account)?;
    let since = query_int(q.as_deref(), "since", 0, 0, 1 << 62)?;
    let limit = query_int(
        q.as_deref(),
        "limit",
        DEFAULT_VAULT_LIMIT,
        1,
        MAX_VAULT_RECORDS as i64,
    )?;
    // Both reads in one transaction, so on one snapshot: a record rewritten between them (it
    // moves to a higher sequence number) cannot leave the page empty with `more` still true,
    // which a client paging by the last record's number would ask for again and again.
    let mut tx = st.db.begin().await?;
    // The sizes first (no data is read): the page ends where its data would pass the budget.
    let heads = sqlx::query("SELECT CAST(seq AS SIGNED) AS seq, CAST(size AS SIGNED) AS size FROM vault_records WHERE account_id = ? AND seq > ? ORDER BY vault_records.seq LIMIT ?")
        .bind(&p.account)
        .bind(since)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await?;
    let sizes: Vec<i64> = heads.iter().take(limit as usize).map(|r| r.i64("size")).collect();
    let take = page_len(&sizes, MAX_VAULT_PAGE_BYTES);
    let more = heads.len() > take;
    let Some(last) = take.checked_sub(1).map(|i| heads[i].i64("seq")) else {
        return Ok(reply(StatusCode::OK, Page { records: Vec::new(), more: false }));
    };
    let rows = sqlx::query!("SELECT record_id AS `record_id: String`, data, seq AS `seq: i64` FROM vault_records WHERE account_id = ? AND seq > ? ORDER BY seq LIMIT ?", &p.account, since, take as i64)
        .fetch_all(&mut *tx)
        .await?;
    drop(tx);
    // Records rewritten between the two queries moved to higher sequence numbers: what is no
    // longer inside the page is left for the next one.
    let records: Vec<RecordOut> = rows
        .into_iter()
        .filter(|r| r.seq <= last)
        .map(|r| RecordOut {
            id: r.record_id,
            data: r.data,
            seq: r.seq,
        })
        .collect();
    // Serialized straight from the rows (no intermediate JSON tree: one copy less of the data).
    // Belt and braces for a database set to another isolation level: never "more" without a
    // record to continue from.
    let more = more && !records.is_empty();
    Ok(reply(StatusCode::OK, Page { records, more }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_ids() {
        assert!(validate_vault_id("contact:abc").is_ok());
        assert!(validate_vault_id(&"a".repeat(MAX_VAULT_RECORD_ID_LEN)).is_ok());
        assert!(validate_vault_id("").is_err());
        assert!(validate_vault_id(&"a".repeat(MAX_VAULT_RECORD_ID_LEN + 1)).is_err());
        // The limit is in bytes too (the column is sized for it).
        assert!(validate_vault_id(&"é".repeat(MAX_VAULT_RECORD_ID_LEN)).is_err());
        assert!(validate_vault_id("a\nb").is_err());
        assert!(validate_vault_id("a\u{7f}").is_err());
        assert!(validate_vault_id("\0").is_err());
    }

    #[test]
    fn a_page_ends_where_its_data_passes_the_budget() {
        // Small records: the whole page.
        assert_eq!(page_len(&[10, 20, 30], 100), 3);
        assert_eq!(page_len(&[], 100), 0);
        // The record that passes the budget starts the next page.
        assert_eq!(page_len(&[40, 40, 40], 100), 2);
        assert_eq!(page_len(&[100, 1], 100), 1);
        // A record larger than the budget is still served, alone.
        assert_eq!(page_len(&[500, 1], 100), 1);
        assert_eq!(page_len(&[500], 100), 1);
        // 500 records of the largest size: about 128 per 32 MiB page, not all 500.
        let big = vec![(256 << 10) + 200i64; 500];
        let n = page_len(&big, MAX_VAULT_PAGE_BYTES);
        assert!((100..=128).contains(&n), "{n}");
    }
}
