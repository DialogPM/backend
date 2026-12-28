//! The list of groups in the admin API (docs/ADMIN-API.md): what the server holds about each
//! classic (v1) group, so that the operator can see which groups exist.
//!
//! That is: who created it and when, who its members are (accounts, by number and username),
//! its rules, whether it has an invite link, its public name if the admins gave it one and the
//! minute it last carried a message. Not its name, description or picture, which are
//! end-to-end encrypted with the group's key, and no message or sender. A call link is such a
//! group too and the server cannot tell it apart.
//!
//! Private (v2) groups are not listed: the server holds their members only as ciphertexts,
//! so there is nothing to show beyond the counts of `GET /v1/admin/groups`.

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use serde_json::{json, Value};

use super::{bound, int_param, params, Bind};
use crate::api::reply;
use crate::db::RowExt;
use crate::error::{bad_request, not_found, ApiResult};
use crate::state::AppState;
use crate::validate::path_uuid;

/// One group of the list. The counts are subqueries on indexed columns (group_id leads the
/// primary key of each table).
const GROUP_ROW_SQL: &str = "SELECT g.id, g.created_at, g.created_by, g.only_admins_send, g.only_admins_edit,
        g.disappearing_seconds, g.hide_members, g.last_message_at,
        a.number AS creator_number, a.username AS creator_username,
        n.name AS public_name,
        i.group_id IS NOT NULL AS invite_link, COALESCE(i.approval, 0) AS invite_approval,
        (SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id) AS members,
        (SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id AND m.role = 'admin') AS admins,
        (SELECT MAX(m.joined_at) FROM group_members m WHERE m.group_id = g.id) AS last_joined_at,
        (SELECT COUNT(*) FROM group_join_requests r WHERE r.group_id = g.id) AS join_requests,
        (SELECT COUNT(*) FROM group_bans b WHERE b.group_id = g.id) AS bans
     FROM chat_groups g
     LEFT JOIN accounts a ON a.id = g.created_by
     LEFT JOIN group_names n ON n.group_id = g.id
     LEFT JOIN group_invites i ON i.group_id = g.id";

fn group_row_json(r: &sqlx::mysql::MySqlRow) -> Value {
    json!({
        "id": r.string("id"),
        "created_at": r.i64("created_at"),
        "created_by": r.string("created_by"),
        // Null once the creator's account is gone.
        "creator_number": r.opt_string("creator_number"),
        "creator_username": r.opt_string("creator_username"),
        "public_name": r.opt_string("public_name"),
        "invite_link": r.boolean("invite_link"),
        "invite_approval": r.boolean("invite_approval"),
        "members": r.i64("members"),
        "admins": r.i64("admins"),
        "last_joined_at": r.opt_i64("last_joined_at"),
        // To the minute; null when no message was sent since the server began recording it.
        "last_message_at": r.opt_i64("last_message_at"),
        "join_requests": r.i64("join_requests"),
        "bans": r.i64("bans"),
        "only_admins_send": r.boolean("only_admins_send"),
        "only_admins_edit": r.boolean("only_admins_edit"),
        "disappearing_seconds": r.i64("disappearing_seconds"),
        "hide_members": r.boolean("hide_members"),
    })
}

/// GET /v1/admin/groups/list?query=…&filter=all|public|link&limit=&offset=: classic groups,
/// newest first, with the total. `query`: part of a public name, the start of a group id, or
/// the account number or username of a member.
pub async fn list(State(st): State<AppState>, RawQuery(q): RawQuery) -> ApiResult {
    let p = params(&q);
    let query = p.get("query").map(|s| s.trim().to_string()).unwrap_or_default();
    if query.len() > 64 {
        return Err(bad_request("query too long"));
    }
    let limit = int_param(&p, "limit", 50, 1, 100)?;
    let offset = int_param(&p, "offset", 0, 0, i64::MAX)?;
    let mut clauses: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    match p.get("filter").map(String::as_str) {
        None | Some("") | Some("all") => {}
        Some("public") => clauses.push("n.name IS NOT NULL".into()),
        Some("link") => clauses.push("i.group_id IS NOT NULL".into()),
        Some(_) => return Err(bad_request("filter must be all, public or link")),
    }
    if !query.is_empty() {
        let mut conds: Vec<&str> = Vec::new();
        let name = query.trim_start_matches('@').to_ascii_lowercase();
        if !name.is_empty() {
            conds.push("n.name LIKE ?");
            binds.push(Bind::Text(format!("%{}%", name.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))));
        }
        if crate::ids::valid_number(&query) {
            conds.push("EXISTS (SELECT 1 FROM group_members m JOIN accounts ma ON ma.id = m.account_id WHERE m.group_id = g.id AND ma.number = ?)");
            binds.push(Bind::Text(query.clone()));
        }
        let (username, username_ok) = crate::api::username::normalize_username(&query);
        if username_ok {
            conds.push("EXISTS (SELECT 1 FROM group_members m JOIN accounts ma ON ma.id = m.account_id WHERE m.group_id = g.id AND ma.username = ?)");
            binds.push(Bind::Text(username));
        }
        if (4..=36).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            conds.push("g.id LIKE ?");
            binds.push(Bind::Text(format!("{name}%")));
        }
        if conds.is_empty() {
            return Err(bad_request("query must be a public name, a group id prefix, an account number or a username"));
        }
        clauses.push(format!("({})", conds.join(" OR ")));
    }
    let filter = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
    // nosemgrep: dialog-sql-built-with-format -- only fixed clauses are joined in; every value is bound
    let list_sql = format!("{GROUP_ROW_SQL}{filter} ORDER BY g.created_at DESC, g.id LIMIT ? OFFSET ?");
    let rows = bound(&list_sql, &binds).bind(limit).bind(offset).fetch_all(&st.db).await?;
    let items: Vec<Value> = rows.iter().map(group_row_json).collect();
    // nosemgrep: dialog-sql-built-with-format -- only fixed clauses are joined in; every value is bound
    let count_sql = format!(
        "SELECT COUNT(*) AS v FROM chat_groups g
         LEFT JOIN group_names n ON n.group_id = g.id LEFT JOIN group_invites i ON i.group_id = g.id{filter}"
    );
    let total = bound(&count_sql, &binds).fetch_one(&st.db).await?.i64("v");
    Ok(reply(StatusCode::OK, json!({"total": total, "items": items})))
}

/// The most members returned with one group (the server's own limit is far below by default).
const MEMBERS_MAX: i64 = 1000;

/// GET /v1/admin/groups/{id}: the group's row as in the list, plus its members, oldest first.
pub async fn detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = path_uuid("id", &id)?;
    // nosemgrep: dialog-sql-built-with-format -- only fixed clauses are joined in; every value is bound
    let sql = format!("{GROUP_ROW_SQL} WHERE g.id = ?");
    let row = sqlx::query(&sql).bind(&id).fetch_optional(&st.db).await?.ok_or_else(|| not_found("no such group"))?;
    let mut group = group_row_json(&row);
    let members: Vec<Value> = sqlx::query(
        "SELECT m.account_id, m.role, m.joined_at, a.number, a.username, a.banned_at
         FROM group_members m JOIN accounts a ON a.id = m.account_id
         WHERE m.group_id = ? ORDER BY m.member_seq LIMIT ?",
    )
    .bind(&id)
    .bind(MEMBERS_MAX)
    .fetch_all(&st.db)
    .await?
    .iter()
    .map(|r| {
        json!({
            "account_id": r.string("account_id"),
            "number": r.string("number"),
            "username": r.opt_string("username"),
            "role": r.string("role"),
            "joined_at": r.i64("joined_at"),
            "banned_at": r.opt_i64("banned_at"),
        })
    })
    .collect();
    group["member_list"] = json!(members);
    Ok(reply(StatusCode::OK, group))
}
