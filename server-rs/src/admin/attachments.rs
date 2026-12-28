//! What the stored attachments take up: a summary, the accounts by space and the list of
//! files (docs/ADMIN-API.md). Read only, and only what the `attachments` table already holds:
//! who uploaded, the kind (message / avatar), the size and the times. The server has no file
//! name, type, recipient or content (attachments are encrypted on the device), and the id
//! under which a file is fetched is not returned.

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{bound, int_param, params, Bind, DAY_MS};
use crate::api::attachments::{ATTACHMENT_UPLOADED, KIND_AVATAR, KIND_MESSAGE};
use crate::api::reply;
use crate::db::RowExt;
use crate::error::{bad_request, ApiResult};
use crate::jobs::STALE_UPLOAD_AGE_MS;
use crate::metrics;
use crate::state::AppState;

const MB: i64 = 1 << 20;
/// Upper bounds (exclusive) of the size ranges of the summary; one more range holds the rest.
const SIZE_BOUNDS: [i64; 4] = [MB, 10 * MB, 50 * MB, 100 * MB];

/// `GET /v1/admin/attachments/summary?days=30`
pub async fn summary(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, 365)?;
    let [b0, b1, b2, b3] = SIZE_BOUNDS;
    // One pass over the table (it only holds the files of the last `attachment_ttl_days` days
    // and the avatars).
    let rows = sqlx::query(
        "SELECT kind, state = ? AS done,
                CASE WHEN size < ? THEN 0 WHEN size < ? THEN 1 WHEN size < ? THEN 2 WHEN size < ? THEN 3 ELSE 4 END AS bucket,
                COUNT(*) AS files, CAST(COALESCE(SUM(size), 0) AS SIGNED) AS bytes
         FROM attachments GROUP BY kind, done, bucket",
    )
    .bind(ATTACHMENT_UPLOADED)
    .bind(b0)
    .bind(b1)
    .bind(b2)
    .bind(b3)
    .fetch_all(&st.db)
    .await?;
    let mut stored = [0i64; 2];
    let mut unfinished = [0i64; 2];
    let mut kinds = [[0i64; 2]; 2];
    let mut sizes = [[0i64; 2]; 5];
    for r in &rows {
        let add = [r.i64("files"), r.i64("bytes")];
        let plus = |t: &mut [i64; 2]| {
            t[0] += add[0];
            t[1] += add[1];
        };
        if r.i64("done") == 0 {
            plus(&mut unfinished);
            continue;
        }
        plus(&mut stored);
        plus(&mut kinds[usize::from(r.string("kind") == KIND_AVATAR)]);
        plus(&mut sizes[r.i64("bucket").clamp(0, 4) as usize]);
    }
    let pair = |t: [i64; 2]| json!({"files": t[0], "bytes": t[1]});
    let accounts = sqlx::query("SELECT COUNT(DISTINCT owner_id) AS v FROM attachments WHERE state = ?")
        .bind(ATTACHMENT_UPLOADED)
        .fetch_one(&st.db)
        .await?
        .i64("v");

    // The files still stored, by the UTC day they were uploaded (the days of /stats).
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    // nosemgrep: dialog-sql-built-with-format -- only the DAY_MS constant is joined in
    let per_day: std::collections::HashMap<i64, [i64; 2]> = sqlx::query(&format!(
        "SELECT FLOOR(uploaded_at / {DAY_MS}) AS day, COUNT(*) AS files, CAST(COALESCE(SUM(size), 0) AS SIGNED) AS bytes
         FROM attachments WHERE state = ? AND uploaded_at >= ? GROUP BY day"
    ))
    .bind(ATTACHMENT_UPLOADED)
    .bind(first * DAY_MS)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| (r.i64("day"), [r.i64("files"), r.i64("bytes")]))
    .collect();
    let series: Vec<Value> = (first..=today)
        .map(|d| {
            let t = per_day.get(&d).copied().unwrap_or_default();
            json!({"date": metrics::date_string(d), "files": t[0], "bytes": t[1]})
        })
        .collect();

    Ok(reply(
        StatusCode::OK,
        json!({
            "ttl_days": st.cfg.attachment_ttl_days,
            "unfinished_hours": STALE_UPLOAD_AGE_MS / 3_600_000,
            "stored": pair(stored),
            "unfinished": pair(unfinished),
            "accounts": accounts,
            "kinds": {KIND_MESSAGE: pair(kinds[0]), KIND_AVATAR: pair(kinds[1])},
            "sizes": sizes.iter().enumerate().map(|(i, t)| json!({
                "from": if i == 0 { 0 } else { SIZE_BOUNDS[i - 1] },
                "to": SIZE_BOUNDS.get(i),
                "files": t[0],
                "bytes": t[1],
            })).collect::<Vec<_>>(),
            "days": series,
        }),
    ))
}

/// `GET /v1/admin/attachments/accounts?limit=20&offset=0`: the accounts by the space their
/// uploaded files take, largest first.
pub async fn accounts(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let limit = int_param(&p, "limit", 20, 1, 100)?;
    let offset = int_param(&p, "offset", 0, 0, i64::MAX)?;
    let rows = sqlx::query(
        "SELECT t.owner_id, t.files, t.bytes, t.largest, t.first_at, t.last_at, a.number, a.username
         FROM (SELECT owner_id, COUNT(*) AS files, CAST(SUM(size) AS SIGNED) AS bytes, MAX(size) AS largest,
                      MIN(uploaded_at) AS first_at, MAX(uploaded_at) AS last_at
               FROM attachments WHERE state = ? GROUP BY owner_id
               ORDER BY bytes DESC, owner_id LIMIT ? OFFSET ?) t
         JOIN accounts a ON a.id = t.owner_id
         ORDER BY t.bytes DESC, t.owner_id",
    )
    .bind(ATTACHMENT_UPLOADED)
    .bind(limit)
    .bind(offset)
    .fetch_all(&st.db)
    .await?;
    let total = sqlx::query("SELECT COUNT(DISTINCT owner_id) AS v FROM attachments WHERE state = ?")
        .bind(ATTACHMENT_UPLOADED)
        .fetch_one(&st.db)
        .await?
        .i64("v");
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "account_id": r.string("owner_id"),
                "number": r.opt_string("number"),
                "username": r.opt_string("username"),
                "files": r.i64("files"),
                "bytes": r.i64("bytes"),
                "largest": r.i64("largest"),
                "first_at": r.opt_i64("first_at"),
                "last_at": r.opt_i64("last_at"),
            })
        })
        .collect();
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items})))
}

/// `GET /v1/admin/attachments?limit=50&offset=0&sort=date|size&order=desc|asc&account=<id>&kind=message|avatar&state=uploaded|unfinished`
pub async fn list(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let limit = int_param(&p, "limit", 50, 1, 100)?;
    let offset = int_param(&p, "offset", 0, 0, i64::MAX)?;
    let get = |k: &str| p.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let column = match get("sort") {
        None | Some("date") => "created_at",
        Some("size") => "size",
        _ => return Err(bad_request("sort must be date or size")),
    };
    let direction = match get("order") {
        None | Some("desc") => "DESC",
        Some("asc") => "ASC",
        _ => return Err(bad_request("order must be desc or asc")),
    };
    let mut conds: Vec<&str> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    if let Some(account) = get("account") {
        if account.len() != 36 || !account.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(bad_request("account must be an account id"));
        }
        conds.push("f.owner_id = ?");
        binds.push(Bind::Text(account.to_ascii_lowercase()));
    }
    match get("kind") {
        None => {}
        Some(k) if k == KIND_MESSAGE || k == KIND_AVATAR => {
            conds.push("f.kind = ?");
            binds.push(Bind::Text(k.to_string()));
        }
        _ => return Err(bad_request("kind must be message or avatar")),
    }
    match get("state") {
        None => {}
        Some("uploaded") => {
            conds.push("f.state = ?");
            binds.push(Bind::Int(ATTACHMENT_UPLOADED));
        }
        Some("unfinished") => {
            conds.push("f.state <> ?");
            binds.push(Bind::Int(ATTACHMENT_UPLOADED));
        }
        _ => return Err(bad_request("state must be uploaded or unfinished")),
    }
    let filter = if conds.is_empty() { String::new() } else { format!(" WHERE {}", conds.join(" AND ")) };
    // nosemgrep: dialog-sql-built-with-format -- only the fixed column, direction and conditions above are joined in
    let list_sql = format!(
        "SELECT f.owner_id, f.kind, f.size, f.state, f.created_at, f.uploaded_at, a.number, a.username
         FROM attachments f JOIN accounts a ON a.id = f.owner_id{filter}
         ORDER BY f.{column} {direction}, f.id LIMIT ? OFFSET ?"
    );
    let rows = bound(&list_sql, &binds).bind(limit).bind(offset).fetch_all(&st.db).await?;
    // nosemgrep: dialog-sql-built-with-format -- only the fixed conditions above are joined in
    let count_sql = format!("SELECT COUNT(*) AS v FROM attachments f{filter}");
    let total = bound(&count_sql, &binds).fetch_one(&st.db).await?.i64("v");
    let ttl = st.cfg.attachment_ttl_days * DAY_MS;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let created = r.i64("created_at");
            let uploaded = r.i64("state") == ATTACHMENT_UPLOADED;
            // When the cleanup job removes it (jobs.rs): an upload that never completed a day
            // after it was started, a message attachment `attachment_ttl_days` after. No
            // date for an avatar: only one its owner replaced goes, a month later.
            let expires_at = if !uploaded {
                Some(created + STALE_UPLOAD_AGE_MS.min(ttl))
            } else if r.string("kind") == KIND_MESSAGE {
                Some(created + ttl)
            } else {
                None
            };
            json!({
                "account_id": r.string("owner_id"),
                "number": r.opt_string("number"),
                "username": r.opt_string("username"),
                "kind": r.string("kind"),
                "size": r.i64("size"),
                "state": if uploaded { "uploaded" } else { "unfinished" },
                "created_at": created,
                "uploaded_at": r.opt_i64("uploaded_at"),
                "expires_at": expires_at,
            })
        })
        .collect();
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items})))
}
