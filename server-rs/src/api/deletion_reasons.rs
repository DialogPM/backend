//! Why people delete their accounts: the answer the apps ask for and send with
//! `DELETE /v1/account` (docs/API.md). It is kept apart from the account, which is gone by then:
//! the reason, the comment, the day, the system of the app and roughly how old the account was
//! (migration 46). An answer that is missing or not understood never stops a deletion.

use serde_json::Value;
use sqlx::MySqlPool;

use crate::db::RowExt;
use crate::metrics;

/// The answers the apps offer, in the order they are shown.
pub const REASONS: [&str; 9] = [
    "not_using",
    "contacts_not_here",
    "missing_feature",
    "problems",
    "too_complicated",
    "privacy",
    "second_account",
    "notifications",
    "other",
];
/// Longest comment, in characters; what is over is cut.
pub const COMMENT_MAX: usize = 500;
/// How long an answer is kept, in days.
pub const KEEP_DAYS: i64 = 365;
/// The ages of accounts that are told apart: the first day of each range, the last one open.
pub const AGE_RANGES: [i64; 6] = [0, 1, 7, 30, 90, 365];

/// An answer that was understood.
#[derive(Debug, PartialEq)]
pub struct Answer {
    reason: &'static str,
    comment: Option<String>,
}

impl Answer {
    /// From the fields of the request, whatever they hold; None when there is no known reason.
    pub fn parse(reason: &Value, comment: &Value) -> Option<Answer> {
        let reason = REASONS.into_iter().find(|r| reason.as_str() == Some(r))?;
        Some(Answer { reason, comment: comment.as_str().and_then(clean_comment) })
    }
}

/// The comment on one line, without control characters and of at most COMMENT_MAX characters.
fn clean_comment(s: &str) -> Option<String> {
    let words: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let line = words.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = line.chars().take(COMMENT_MAX).collect();
    let cut = cut.trim_end();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// The start of the range of AGE_RANGES an account of this age is in.
fn age_range(age_ms: i64) -> i64 {
    let days = age_ms / metrics::DAY_MS;
    AGE_RANGES.into_iter().rev().find(|from| days >= *from).unwrap_or(0)
}

/// A row of `deletion_reasons`: all that is ever kept of an answer.
pub struct Row {
    answer: Answer,
    system: &'static str,
    age_from_days: i64,
}

/// Reads what the row needs of the account and the device, which the deletion then removes.
pub async fn prepare(db: &MySqlPool, account: &str, device: i64, answer: Answer) -> Result<Row, sqlx::Error> {
    let r = sqlx::query(
        "SELECT a.created_at, d.platform, d.os FROM accounts a
         JOIN devices d ON d.account_id = a.id AND d.device_id = ? WHERE a.id = ?",
    )
    .bind(device)
    .bind(account)
    .fetch_one(db)
    .await?;
    Ok(Row {
        answer,
        system: metrics::system_of(&r.string("platform"), r.opt_string("os").as_deref()),
        age_from_days: age_range(crate::now_millis() - r.i64("created_at")),
    })
}

pub async fn store(db: &MySqlPool, row: &Row) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO deletion_reasons (id, day, reason, comment, client_system, age_from_days) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(rand::random::<u64>())
        .bind(metrics::day_of(crate::now_millis()))
        .bind(row.answer.reason)
        .bind(&row.answer.comment)
        .bind(row.system)
        .bind(row.age_from_days)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::phone_confirm::tests::Server;
    use crate::validate::{b64, hash_auth_key};
    use serde_json::json;

    fn parse(reason: Value, comment: Value) -> Option<(&'static str, Option<String>)> {
        Answer::parse(&reason, &comment).map(|a| (a.reason, a.comment))
    }

    #[test]
    fn only_known_reasons_are_answers() {
        for r in REASONS {
            assert_eq!(parse(json!(r), Value::Null), Some((r, None)));
            assert!(r.len() <= 24, "the column holds it");
        }
        for bad in [Value::Null, json!(""), json!("Other"), json!("other "), json!("x' OR 1=1"), json!(1), json!(["other"]), json!({"a": 1})] {
            assert_eq!(parse(bad.clone(), json!("text")), None, "{bad}");
        }
    }

    #[test]
    fn comments_are_cleaned_and_cut() {
        let comment = |c: Value| parse(json!("other"), c).unwrap().1;
        assert_eq!(comment(json!("  too\u{0}\u{1b}[31m many\r\n\tsteps\u{7f} ")).as_deref(), Some("too [31m many steps"));
        for none in [json!(""), json!(" \n\u{0} "), json!(5), json!({"a": "b"}), Value::Null] {
            assert_eq!(comment(none.clone()), None, "{none}");
        }
        // Characters, not bytes.
        assert_eq!(comment(json!("ș".repeat(COMMENT_MAX + 1))).unwrap(), "ș".repeat(COMMENT_MAX));
        assert_eq!(comment(json!(format!("{} b", "a".repeat(COMMENT_MAX - 1)))).unwrap().len(), COMMENT_MAX - 1);
    }

    #[test]
    fn ages_are_ranges() {
        let of = |days: i64| age_range(days * metrics::DAY_MS + 5);
        assert_eq!([-3, 0, 1, 6, 7, 29, 30, 89, 90, 364, 365, 4000].map(of), [0, 0, 1, 1, 7, 7, 30, 30, 90, 90, 365, 365]);
    }

    // --- with a database, like the tests of phone_confirm.rs

    const AUTH_KEY: [u8; 32] = [9; 32];

    /// An account of 40 days on an Android phone; its id and token.
    async fn account(s: &Server) -> (String, String) {
        let (id, token) = s.account().await;
        sqlx::query("UPDATE accounts SET auth_key_hash = ?, created_at = ?, username = ?, phone = '+15551234567' WHERE id = ?")
            .bind(hash_auth_key(&AUTH_KEY))
            .bind(crate::now_millis() - 40 * metrics::DAY_MS)
            .bind(format!("u{}", &id[..8]))
            .bind(&id)
            .execute(&s.st.db)
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET platform = 'android' WHERE account_id = ?").bind(&id).execute(&s.st.db).await.unwrap();
        (id, token)
    }

    async fn delete(s: &Server, token: &str, mut body: Value) -> u16 {
        if body.get("auth_key").is_none() {
            body["auth_key"] = json!(b64::encode(&AUTH_KEY));
        }
        let body = body.to_string();
        let headers = [("authorization", format!("Bearer {token}")), ("content-length", body.len().to_string())];
        s.call("DELETE", "/v1/account", &headers, body).await.0
    }

    async fn count(s: &Server, table: &str) -> i64 {
        sqlx::query(&format!("SELECT COUNT(*) AS v FROM {table}")).fetch_one(&s.st.db).await.unwrap().i64("v")
    }

    #[tokio::test]
    #[ignore = "needs CHATAPP_TEST_MYSQL"]
    async fn an_answer_is_kept_without_the_account() {
        let s = Server::start(false).await;
        let (id, token) = account(&s).await;
        let number = sqlx::query("SELECT number FROM accounts WHERE id = ?").bind(&id).fetch_one(&s.st.db).await.unwrap().string("number");
        // A wrong password deletes nothing and records nothing.
        assert_eq!(delete(&s, &token, json!({"auth_key": b64::encode(&[1; 32]), "reason": "privacy"})).await, 403);
        assert_eq!((count(&s, "accounts").await, count(&s, "deletion_reasons").await), (1, 0));

        assert_eq!(delete(&s, &token, json!({"reason": "missing_feature", "reason_comment": " polls\nplease "})).await, 204);
        assert_eq!((count(&s, "accounts").await, count(&s, "deletion_reasons").await), (0, 1));
        // The table has these columns and no other: one more has to be thought about here.
        let columns: Vec<String> = sqlx::query(
            "SELECT CAST(column_name AS CHAR) AS c FROM information_schema.columns
             WHERE table_schema = DATABASE() AND table_name = 'deletion_reasons' ORDER BY ordinal_position",
        )
        .fetch_all(&s.st.db)
        .await
        .unwrap()
        .iter()
        .map(|r| r.string("c"))
        .collect();
        assert_eq!(columns, ["id", "day", "reason", "comment", "client_system", "age_from_days"]);
        let row = sqlx::query("SELECT CONCAT_WS('|', day, reason, comment, client_system, age_from_days) AS v, CAST(id AS CHAR) AS id FROM deletion_reasons")
            .fetch_one(&s.st.db)
            .await
            .unwrap();
        let v = row.string("v");
        assert_eq!(v, format!("{}|missing_feature|polls please|android|30", metrics::day_of(crate::now_millis())));
        for secret in [id.as_str(), &number, &id[..8], "15551234567"] {
            assert!(!v.contains(secret) && !row.string("id").contains(secret), "{secret}");
        }
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs CHATAPP_TEST_MYSQL"]
    async fn no_answer_and_a_bad_one_still_delete() {
        let s = Server::start(false).await;
        let bodies = [
            json!({}),
            json!({"reason": "made_up", "reason_comment": "x"}),
            json!({"reason": 7, "reason_comment": ["x"]}),
            json!({"reason_comment": "without a reason"}),
        ];
        for body in bodies {
            let (_, token) = account(&s).await;
            assert_eq!(delete(&s, &token, body.clone()).await, 204, "{body}");
            assert_eq!((count(&s, "accounts").await, count(&s, "deletion_reasons").await), (0, 0), "{body}");
        }
        // The operator's deletion records nothing.
        let (id, _) = account(&s).await;
        assert!(crate::api::accounts::delete_account_data(&s.st, &id, crate::api::accounts::Deletion::Admin).await.unwrap());
        assert_eq!(count(&s, "deletion_reasons").await, 0);
        // Nor does an answer that cannot be stored keep the account.
        let (_, token) = account(&s).await;
        sqlx::query("DROP TABLE deletion_reasons").execute(&s.st.db).await.unwrap();
        assert_eq!(delete(&s, &token, json!({"reason": "other"})).await, 204);
        assert_eq!(count(&s, "accounts").await, 0);
        s.end().await;
    }

    #[tokio::test]
    #[ignore = "needs CHATAPP_TEST_MYSQL"]
    async fn answers_go_after_a_year() {
        let s = Server::start(false).await;
        let today = metrics::day_of(crate::now_millis());
        for (id, age) in [(1, 0), (2, KEEP_DAYS - 1), (3, KEEP_DAYS), (4, 900)] {
            sqlx::query("INSERT INTO deletion_reasons (id, day, reason, client_system, age_from_days) VALUES (?, ?, 'other', 'ios', 0)")
                .bind(id)
                .bind(today - age)
                .execute(&s.st.db)
                .await
                .unwrap();
        }
        crate::jobs::run_once(&s.st).await;
        let left: Vec<i64> = sqlx::query("SELECT CAST(id AS SIGNED) AS id FROM deletion_reasons ORDER BY id").fetch_all(&s.st.db).await.unwrap().iter().map(|r| r.i64("id")).collect();
        assert_eq!(left, [1, 2]);
        s.end().await;
    }
}
