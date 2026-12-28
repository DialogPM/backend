//! Direct file transfers (device to device): the server never sees them. All it has is what
//! the sending app reports here, and only the day's totals of that are kept.

use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use serde::Deserialize;

use super::no_content;
use crate::auth::Principal;
use crate::db::RowExt;
use crate::error::{bad_request, ApiResult};
use crate::ratelimit::Rule;
use crate::state::AppState;
use crate::validate::parse_json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    event: String,
    /// Total size of the transfer's files, bytes: counted as a range, never kept.
    #[serde(default)]
    size: Option<u64>,
}

/// Reports per device: a transfer makes three at most (started, accepted, how it ended).
const REPORT_RULE: Rule = Rule::new(240, Duration::from_secs(3600));

/// POST /v1/transfers/report {"event": "offered" | "accepted" | "done" | "declined" |
/// "cancelled" | "failed", "size": bytes (optional)}
///
/// Sent by the app that offered the files, when the transfer starts and when it ends. Only the
/// day's totals are kept (metrics::transfer_report): not the account, not the conversation, no
/// file name and no exact size. The request is authenticated so that the totals cannot be
/// filled from outside, and the system it counts under is the one of the device that sent it.
pub async fn report(State(st): State<AppState>, p: Principal, body: Body) -> ApiResult {
    st.rate_limit(&format!("ftreport:{}:{}", p.account, p.device), REPORT_RULE)?;
    let req: Report = parse_json(body, 256).await?;
    let Some(event) = crate::metrics::TRANSFER_EVENTS.iter().copied().find(|e| *e == req.event) else {
        return Err(bad_request("unknown event"));
    };
    let device = sqlx::query("SELECT platform, os FROM devices WHERE account_id = ? AND device_id = ?")
        .bind(&p.account)
        .bind(p.device)
        .fetch_optional(&st.db)
        .await?;
    let system = device.map_or("other", |d| crate::metrics::system_of(&d.string("platform"), d.opt_string("os").as_deref()));
    crate::metrics::transfer_report(&p.account, event, system, req.size);
    Ok(no_content())
}
