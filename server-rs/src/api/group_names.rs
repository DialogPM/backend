//! Public groups: a name (@name) that leads to a group's invite link.
//!
//! The admins of a group with an invite link may publish it under a name. The server then
//! stores the link's secret (migration 0030), which is otherwise known only to whoever holds
//! the link: publishing is the admins' choice to hand it to anyone who asks for the name, the
//! server included. Joining works exactly as with the link (api/invites.rs), so bans, approval
//! and the member limit apply unchanged. Turning the link off removes the name; resetting the
//! link leaves the name pointing at the old secret until an admin's app publishes the new one
//! (it does so right away).
//!
//! Names share one space with account usernames, aliases and bot names, so `@name` means one
//! thing. A released group name is free at once (no reservation period).

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::json;
use sqlx::{MySql, Transaction};

use super::groups::{begin_mutation, finish_mutation};
use super::username::normalize_username;
use super::{no_content, reply};
use crate::auth::Principal;
use crate::db::{is_duplicate_key, RowExt};
use crate::error::{bad_request, conflict, not_found, ApiResult};
use crate::state::AppState;
use crate::validate::{b64, parse_json, path_uuid, MAX_JSON_BODY};

const SECRET_LEN: usize = 16;

/// Whether a group holds `name` (accounts, aliases and bots cannot take it). A locking read,
/// so a group taking the name at the same moment is seen, or waits.
pub async fn name_is_group(tx: &mut Transaction<'_, MySql>, name: &str) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("SELECT group_id FROM group_names WHERE name = ? FOR UPDATE").bind(name).fetch_optional(&mut **tx).await?.is_some())
}

/// The public name of a group, if it has one.
pub async fn name_of<'e, E>(db: E, group_id: &str) -> Result<Option<String>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = MySql>,
{
    Ok(sqlx::query("SELECT name FROM group_names WHERE group_id = ?").bind(group_id).fetch_optional(db).await?.map(|r| r.string("name")))
}

#[derive(Deserialize)]
struct PutNameRequest {
    #[serde(default)]
    name: String,
    #[serde(default, with = "b64")]
    secret: Vec<u8>,
}

/// PUT /v1/groups/{group_id}/public {"name", "secret"} (admins): makes the group public under
/// `name`, changes its name, or publishes the secret of a link that was reset.
pub async fn put_name(State(st): State<AppState>, p: Principal, Path(group_id): Path<String>, body: Body) -> ApiResult {
    let gid = path_uuid("group_id", &group_id)?;
    st.rate_limit(&format!("username:acct:{}", p.account), st.limits.directory_number)?;
    let req: PutNameRequest = parse_json(body, MAX_JSON_BODY).await?;
    let (name, ok) = normalize_username(&req.name);
    if !ok {
        return Err(bad_request("the name must be 3-32 characters: letters, digits, _ or ., starting with a letter"));
    }
    if req.secret.len() != SECRET_LEN {
        return Err(bad_request("secret must be 16 bytes"));
    }
    let taken = || conflict("this name is taken").with("reason", "username_taken");
    let mut m = begin_mutation(&st, &gid, &p, true).await?;
    // A public group is its invite link under a name: no link, nothing to publish.
    if sqlx::query("SELECT group_id FROM group_invites WHERE group_id = ?").bind(&gid).fetch_optional(&mut *m.tx).await?.is_none() {
        return Err(conflict("the group has no invite link").with("reason", "no_invite"));
    }
    let current = sqlx::query("SELECT name, secret FROM group_names WHERE group_id = ? FOR UPDATE").bind(&gid).fetch_optional(&mut *m.tx).await?;
    let current_name = current.as_ref().map(|r| r.string("name"));
    if current_name.as_deref() != Some(name.as_str()) {
        // A new name for this group: free of accounts, aliases, bots, reservations and other
        // groups (locking reads, as where those names are taken).
        if crate::admin::usernames::is_blocked(&mut m.tx, &name).await? {
            return Err(conflict("this name is not available").with("reason", "username_taken"));
        }
        if name_is_group(&mut m.tx, &name).await?
            || super::username::alias_owner(&mut m.tx, &name).await?.is_some()
            || super::bots::username_is_bot(&mut m.tx, &name).await?
            || sqlx::query("SELECT id FROM accounts WHERE username = ? FOR UPDATE").bind(&name).fetch_optional(&mut *m.tx).await?.is_some()
            || sqlx::query("SELECT username FROM username_reservations WHERE username = ? AND expires_at >= ? FOR UPDATE")
                .bind(&name)
                .bind(crate::now_millis())
                .fetch_optional(&mut *m.tx)
                .await?
                .is_some()
        {
            return Err(taken());
        }
    }
    let res = if current.is_some() {
        sqlx::query("UPDATE group_names SET name = ?, secret = ? WHERE group_id = ?").bind(&name).bind(&req.secret).bind(&gid).execute(&mut *m.tx).await
    } else {
        sqlx::query("INSERT INTO group_names (name, group_id, secret, created_by, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(&name)
            .bind(&gid)
            .bind(&req.secret)
            .bind(&p.account)
            .bind(crate::now_millis())
            .execute(&mut *m.tx)
            .await
    };
    match res {
        Err(e) if is_duplicate_key(&e) => return Err(taken()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    // Members learn the name (or its change) with the next group state.
    finish_mutation(&st, m, current_name.as_deref() != Some(name.as_str())).await?;
    Ok(reply(StatusCode::OK, json!({"name": name})))
}

/// DELETE /v1/groups/{group_id}/public (admins): the group is private again.
pub async fn delete_name(State(st): State<AppState>, p: Principal, Path(group_id): Path<String>) -> ApiResult {
    let gid = path_uuid("group_id", &group_id)?;
    let mut m = begin_mutation(&st, &gid, &p, true).await?;
    let res = sqlx::query("DELETE FROM group_names WHERE group_id = ?").bind(&gid).execute(&mut *m.tx).await?;
    finish_mutation(&st, m, res.rows_affected() > 0).await?;
    Ok(no_content())
}

/// GET /v1/directory/group/{name}: the public group of that name, for any signed-in account.
pub async fn directory_group(State(st): State<AppState>, p: Principal, Path(name): Path<String>) -> ApiResult {
    st.rate_limit(&format!("dir-number:acct:{}", p.account), st.limits.directory_number)?;
    let (name, ok) = normalize_username(&name);
    if !ok {
        return Err(not_found("unknown group"));
    }
    let row = sqlx::query(
        "SELECT n.group_id, n.secret, (SELECT COUNT(*) FROM group_members m WHERE m.group_id = n.group_id) AS members
         FROM group_names n JOIN group_invites i ON i.group_id = n.group_id WHERE n.name = ?",
    )
    .bind(&name)
    .fetch_optional(&st.db)
    .await?;
    let Some(row) = row else {
        return Err(not_found("unknown group"));
    };
    let secret: Vec<u8> = sqlx::Row::get(&row, "secret");
    Ok(reply(
        StatusCode::OK,
        json!({"name": name, "group_id": row.string("group_id"), "secret": b64::encode(&secret), "member_count": row.i64("members")}),
    ))
}
