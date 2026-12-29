//! Why people deleted their accounts, in the admin API (docs/ADMIN-API.md): what they answered in
//! the app (api/deletion_reasons.rs). The answers name no account.

use std::collections::HashMap;

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{int_param, params};
use crate::api::deletion_reasons::{KEEP_DAYS, REASONS};
use crate::api::reply;
use crate::db::RowExt;
use crate::error::ApiResult;
use crate::metrics;
use crate::state::AppState;

/// `GET /v1/admin/deletion-reasons?days=30&limit=50&offset=0`: how often each reason was given in
/// the period, how many gave none, and what people wrote, the newest day first.
pub async fn get(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, KEEP_DAYS)?;
    let limit = int_param(&p, "limit", 50, 1, 100)?;
    let offset = int_param(&p, "offset", 0, 0, 1_000_000)?;
    metrics::flush(&st.db).await;
    let first = metrics::day_of(crate::now_millis()) - days + 1;
    let counts: HashMap<String, i64> = sqlx::query("SELECT reason, COUNT(*) AS n FROM deletion_reasons WHERE day >= ? GROUP BY reason")
        .bind(first)
        .fetch_all(&st.db)
        .await?
        .iter()
        .map(|r| (r.string("reason"), r.i64("n")))
        .collect();
    let given: i64 = counts.values().sum();
    let deleted = sqlx::query("SELECT CAST(COALESCE(SUM(value), 0) AS SIGNED) AS v FROM daily_stats WHERE metric = ? AND day >= ?")
        .bind(metrics::ACCOUNTS_DELETED_SELF)
        .bind(first)
        .fetch_one(&st.db)
        .await?
        .i64("v");
    let total = sqlx::query("SELECT COUNT(*) AS v FROM deletion_reasons WHERE day >= ? AND comment IS NOT NULL").bind(first).fetch_one(&st.db).await?.i64("v");
    let items: Vec<Value> = sqlx::query(
        "SELECT day, reason, comment, client_system, age_from_days FROM deletion_reasons
         WHERE day >= ? AND comment IS NOT NULL ORDER BY day DESC, id DESC LIMIT ? OFFSET ?",
    )
    .bind(first)
    .bind(limit)
    .bind(offset)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| {
        json!({
            "date": metrics::date_string(r.i64("day")),
            "reason": r.string("reason"),
            "comment": r.string("comment"),
            "system": r.string("client_system"),
            "age_from_days": r.i64("age_from_days"),
        })
    })
    .collect();
    let reasons: Vec<Value> = REASONS.iter().map(|r| json!({"reason": r, "count": counts.get(*r).copied().unwrap_or(0)})).collect();
    Ok(reply(
        StatusCode::OK,
        json!({
            "days": days,
            "keep_days": KEEP_DAYS,
            "deleted": deleted,
            // The counter lives in memory between flushes: a restart can lose some of it.
            "no_reason": (deleted - given).max(0),
            "reasons": reasons,
            "comments": {"total": total, "items": items},
        }),
    ))
}
