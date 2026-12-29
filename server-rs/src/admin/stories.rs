//! Stories in the admin API (docs/ADMIN-API.md): which accounts may post public ones, how much
//! stories are used and by whom, and the public stories there are now. Of an ordinary story the
//! server knows only that an account posted one, of what kind and when (api/stories.rs).

use std::collections::HashMap;

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tracing::info;

use super::{account_id, int_param, params, DAY_MS};
use crate::api::stories::{max_ttl_seconds, remove_public, STORY_POSTS_KEEP_MS};
use crate::api::{no_content, reply};
use crate::db::RowExt;
use crate::error::{not_found, ApiResult};
use crate::metrics;
use crate::state::AppState;

/// The kinds of a story post; "link": a text story that is only a link.
pub const KINDS: [&str; 3] = ["text", "photo", "link"];
/// How far back there is anything to show.
const KEEP_DAYS: i64 = STORY_POSTS_KEEP_MS / DAY_MS;

async fn set_allowed(st: &AppState, id: &str, on: bool) -> ApiResult {
    let id = account_id(id)?;
    let mut tx = st.db.begin().await?;
    if sqlx::query("SELECT id FROM accounts WHERE id = ? FOR UPDATE").bind(&id).fetch_optional(&mut *tx).await?.is_none() {
        return Err(not_found("unknown account"));
    }
    sqlx::query("UPDATE accounts SET public_stories = ? WHERE id = ?").bind(on).bind(&id).execute(&mut *tx).await?;
    tx.commit().await?;
    // Its app learns what it may do, and the others whether its stories are still shown.
    crate::api::stories::announce(st);
    info!(account = %id, on, "admin changed who posts public stories");
    Ok(no_content())
}

/// `POST /v1/admin/accounts/{id}/public-stories/allow`
pub async fn allow(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    set_allowed(&st, &id, true).await
}

/// `POST /v1/admin/accounts/{id}/public-stories/disallow`: the stories it has are not shown any
/// more either.
pub async fn disallow(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    set_allowed(&st, &id, false).await
}

fn totals(n: &HashMap<(i64, bool, String), i64>, days: impl Fn(i64) -> bool, public: bool) -> Value {
    let of = |kind: &str| n.iter().filter(|((d, p, k), _)| days(*d) && *p == public && k == kind).map(|(_, v)| v).sum::<i64>();
    KINDS.iter().map(|k| (k.to_string(), Value::from(of(k)))).collect::<serde_json::Map<_, _>>().into()
}

/// `GET /v1/admin/stories?days=30`: the story posts per UTC day by kind, and the accounts behind
/// them (each once, per day and over the period).
pub async fn stats(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let days = int_param(&params(&q), "days", 30, 1, KEEP_DAYS)?;
    let today = metrics::day_of(crate::now_millis());
    let first = today - days + 1;
    let posts: HashMap<(i64, bool, String), i64> =
        sqlx::query("SELECT created_at DIV 86400000 AS day, is_public, kind, COUNT(*) AS n FROM story_posts WHERE created_at >= ? GROUP BY day, is_public, kind")
            .bind(first * DAY_MS)
            .fetch_all(&st.db)
            .await?
            .iter()
            .map(|r| ((r.i64("day"), r.i64("is_public") != 0, r.string("kind")), r.i64("n")))
            .collect();
    let authors: HashMap<i64, i64> =
        sqlx::query("SELECT created_at DIV 86400000 AS day, COUNT(DISTINCT account_id) AS n FROM story_posts WHERE created_at >= ? GROUP BY day")
            .bind(first * DAY_MS)
            .fetch_all(&st.db)
            .await?
            .iter()
            .map(|r| (r.i64("day"), r.i64("n")))
            .collect();
    let distinct = sqlx::query("SELECT COUNT(DISTINCT account_id) AS v FROM story_posts WHERE created_at >= ?")
        .bind(first * DAY_MS)
        .fetch_one(&st.db)
        .await?
        .i64("v");
    let series: Vec<Value> = (first..=today)
        .map(|d| {
            json!({
                "date": metrics::date_string(d),
                "private": totals(&posts, |x| x == d, false),
                "public": totals(&posts, |x| x == d, true),
                "authors": authors.get(&d).copied().unwrap_or(0),
            })
        })
        .collect();
    Ok(reply(
        StatusCode::OK,
        json!({
            "days": days,
            "keep_days": KEEP_DAYS,
            "enabled": st.settings.get().stories_enabled,
            "public_max_ttl_seconds": max_ttl_seconds(&st.cfg),
            "total": posts.values().sum::<i64>(),
            "authors": distinct,
            "private": totals(&posts, |_| true, false),
            "public": totals(&posts, |_| true, true),
            "series": series,
        }),
    ))
}

/// `GET /v1/admin/stories/authors?days=30&limit=50&offset=0`: who posted stories in the period,
/// those with most first.
pub async fn authors(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let days = int_param(&p, "days", 30, 1, KEEP_DAYS)?;
    let limit = int_param(&p, "limit", 50, 1, 100)?;
    let offset = int_param(&p, "offset", 0, 0, i64::MAX)?;
    let since = (metrics::day_of(crate::now_millis()) - days + 1) * DAY_MS;
    let items: Vec<Value> = sqlx::query(
        "SELECT t.account_id, t.stories, t.public, t.last_at, a.number, a.username, a.public_stories
         FROM (SELECT account_id, COUNT(*) AS stories, CAST(SUM(is_public) AS SIGNED) AS public, MAX(created_at) AS last_at
               FROM story_posts WHERE created_at >= ? GROUP BY account_id
               ORDER BY stories DESC, last_at DESC, account_id LIMIT ? OFFSET ?) t
         JOIN accounts a ON a.id = t.account_id ORDER BY t.stories DESC, t.last_at DESC, t.account_id",
    )
    .bind(since)
    .bind(limit)
    .bind(offset)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| {
        json!({
            "account_id": r.string("account_id"),
            "number": r.opt_string("number"),
            "username": r.opt_string("username"),
            "public_stories": r.i64("public_stories") != 0,
            "stories": r.i64("stories"),
            "public": r.i64("public"),
            "last_at": r.i64("last_at"),
        })
    })
    .collect();
    let total = sqlx::query("SELECT COUNT(DISTINCT account_id) AS v FROM story_posts WHERE created_at >= ?").bind(since).fetch_one(&st.db).await?.i64("v");
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items})))
}

/// `GET /v1/admin/stories/public`: the public stories there are now, newest first, with what they
/// say (they are for everyone) and how many accounts saw them.
pub async fn public(State(st): State<AppState>) -> ApiResult {
    let items: Vec<Value> = sqlx::query(
        "SELECT s.id, s.account_id, s.body, s.views, s.created_at, s.expires_at, a.number, a.username,
                (a.public_stories = 1 AND a.banned_at IS NULL) AS shown
         FROM public_stories s JOIN accounts a ON a.id = s.account_id WHERE s.expires_at > ? ORDER BY s.created_at DESC, s.id LIMIT 500",
    )
    .bind(crate::now_millis())
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| {
        let body: Value = serde_json::from_str(&r.string("body")).unwrap_or_default();
        json!({
            "id": r.string("id"),
            "account_id": r.string("account_id"),
            "number": r.opt_string("number"),
            "username": r.opt_string("username"),
            "kind": body["kind"],
            "text": body["text"],
            "link": body["link"],
            "views": r.i64("views"),
            "created_at": r.i64("created_at"),
            "expires_at": r.i64("expires_at"),
            // False: the account may not post them any more, so the apps do not show it.
            "shown": r.i64("shown") != 0,
        })
    })
    .collect();
    Ok(reply(StatusCode::OK, json!({"items": items})))
}

/// `POST /v1/admin/stories/{id}/delete`: takes a public story away from everyone.
pub async fn delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = crate::validate::path_uuid("id", &id)?;
    if !remove_public(&st, &id, None).await? {
        return Err(not_found("no such story"));
    }
    info!(story = %id, "admin deleted a public story");
    Ok(no_content())
}
