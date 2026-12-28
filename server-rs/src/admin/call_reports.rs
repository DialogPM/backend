//! GET /v1/admin/calls/reports: the reports of bad calls (api/calls.rs `report_for`), newest
//! first. A report names no account, device, call, peer or address; its time is the hour.

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{int_param, params};
use crate::api::reply;
use crate::db::RowExt;
use crate::error::{bad_request, ApiResult};
use crate::metrics;
use crate::state::AppState;

/// Where a page starts: below (created_at, id) of the last report of the previous page,
/// written `<created_at>.<id>`.
fn parse_cursor(s: &str) -> Option<(i64, u64)> {
    let (at, id) = s.split_once('.')?;
    Some((at.parse().ok()?, id.parse().ok()?))
}

/// The WHERE clause of the filters (fixed fragments only) and its values, in order.
#[derive(Debug, PartialEq)]
enum Bind {
    Int(i64),
    Id(u64),
    Text(&'static str),
}

fn filters(p: &std::collections::HashMap<String, String>, with_cursor: bool) -> Result<(String, Vec<Bind>), crate::error::ApiError> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut binds = Vec::new();
    if let Some(s) = p.get("system").filter(|s| !s.is_empty()) {
        let s = metrics::SYSTEMS.iter().copied().find(|k| k == s).ok_or_else(|| bad_request("unknown system"))?;
        clauses.push("client_system = ?");
        binds.push(Bind::Text(s));
    }
    if let Some(i) = p.get("issue").filter(|s| !s.is_empty()) {
        let i = metrics::CALL_ISSUES.iter().copied().find(|k| k == i).ok_or_else(|| bad_request("unknown issue"))?;
        clauses.push("FIND_IN_SET(?, issues) > 0");
        binds.push(Bind::Text(i));
    }
    if p.get("stars").is_some_and(|s| !s.is_empty()) {
        let stars = int_param(p, "stars", 0, 1, 5)?;
        clauses.push("stars = ?");
        binds.push(Bind::Int(stars));
    }
    if with_cursor {
        if let Some(c) = p.get("before").filter(|s| !s.is_empty()) {
            let (at, id) = parse_cursor(c).ok_or_else(|| bad_request("before must be <created_at>.<id> from the previous page"))?;
            clauses.push("(created_at < ? OR (created_at = ? AND id < ?))");
            binds.extend([Bind::Int(at), Bind::Int(at), Bind::Id(id)]);
        }
    }
    let sql = if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) };
    Ok((sql, binds))
}

fn bind_all<'q>(
    mut q: sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments>,
    binds: &[Bind],
) -> sqlx::query::Query<'q, sqlx::MySql, sqlx::mysql::MySqlArguments> {
    for b in binds {
        q = match b {
            Bind::Int(v) => q.bind(*v),
            Bind::Id(v) => q.bind(*v),
            Bind::Text(v) => q.bind(*v),
        };
    }
    q
}

pub async fn list(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let limit = int_param(&p, "limit", 50, 1, 200)?;
    let (all, all_binds) = filters(&p, false)?;
    let (page, page_binds) = filters(&p, true)?;
    // nosemgrep: dialog-sql-built-with-format -- only fixed fragments are joined in; the values are bound
    let total: i64 = bind_all(sqlx::query(&format!("SELECT COUNT(*) AS v FROM call_reports {all}")), &all_binds)
        .fetch_one(&st.db)
        .await?
        .i64("v");
    // nosemgrep: dialog-sql-built-with-format -- only fixed fragments are joined in; the values are bound
    let sql = format!(
        "SELECT id, created_at, client_system, version, video, stars, issues, stats, country, asn, operator
         FROM call_reports {page} ORDER BY created_at DESC, id DESC LIMIT ?"
    );
    let rows = bind_all(sqlx::query(&sql), &page_binds).bind(limit).fetch_all(&st.db).await?;
    let items: Vec<Value> = rows.iter().map(row_json).collect();
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|r| format!("{}.{}", r["created_at"], r["id"])))
        .flatten();
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items, "next": next})))
}

fn row_json(r: &sqlx::mysql::MySqlRow) -> Value {
    use sqlx::Row;
    let issues: Vec<&str> = {
        let s: String = r.string("issues");
        metrics::CALL_ISSUES.iter().copied().filter(|i| s.split(',').any(|x| x == *i)).collect()
    };
    let stats: Value = serde_json::from_str(&r.string("stats")).unwrap_or(Value::Null);
    let id: u64 = r.try_get("id").unwrap_or(0);
    let asn: Option<u32> = r.try_get("asn").unwrap_or(None);
    let video: bool = r.try_get("video").unwrap_or(false);
    let stars: i8 = r.try_get("stars").unwrap_or(0);
    json!({
        "id": id,
        "created_at": r.i64("created_at"),
        "system": r.string("client_system"),
        "version": r.opt_string("version"),
        "video": video,
        "stars": stars,
        "issues": issues,
        "stats": stats,
        "country": r.opt_string("country"),
        "asn": asn,
        "operator": r.opt_string("operator"),
    })
}

/// Reports kept since `since_ms` (for GET /v1/admin/calls/feedback).
pub async fn count_since(db: &sqlx::MySqlPool, since_ms: i64) -> Result<i64, sqlx::Error> {
    Ok(sqlx::query("SELECT COUNT(*) AS v FROM call_reports WHERE created_at >= ?").bind(since_ms).fetch_one(db).await?.i64("v"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn filters_are_fixed_fragments_with_bound_values() {
        assert_eq!(filters(&p(&[]), true).unwrap(), (String::new(), vec![]));
        let (sql, binds) = filters(&p(&[("system", "android"), ("issue", "slow"), ("stars", "2"), ("before", "1700000000000.42")]), true).unwrap();
        assert_eq!(sql, "WHERE client_system = ? AND FIND_IN_SET(?, issues) > 0 AND stars = ? AND (created_at < ? OR (created_at = ? AND id < ?))");
        assert_eq!(binds, vec![Bind::Text("android"), Bind::Text("slow"), Bind::Int(2), Bind::Int(1_700_000_000_000), Bind::Int(1_700_000_000_000), Bind::Id(42)]);
        // The total leaves the page cursor out.
        assert_eq!(filters(&p(&[("before", "1.2")]), false).unwrap().0, "");
        // Only known values: nothing from the query string reaches the SQL text.
        for bad in [("system", "beos"), ("issue", "x' OR 1=1"), ("stars", "6"), ("before", "yesterday"), ("before", "1.-2")] {
            assert!(filters(&p(&[bad]), true).is_err(), "{bad:?}");
        }
    }
}
