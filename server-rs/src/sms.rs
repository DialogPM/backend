//! Phone verification codes through a pluggable SMS provider.

use crate::storage::async_trait_shim::BoxFuture;

pub trait SmsSender: Send + Sync {
    fn send<'a>(&'a self, phone: &'a str, text: &'a str) -> BoxFuture<'a, Result<(), String>>;
}

/// Writes messages to the server log (development, servers without an SMS gateway).
pub struct LogSender;

impl SmsSender for LogSender {
    fn send<'a>(&'a self, phone: &'a str, text: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            tracing::info!(phone, text, "sms (log provider)");
            Ok(())
        })
    }
}

/// Twilio Messages REST API.
pub struct TwilioSender {
    pub account_sid: String,
    pub auth_token: String,
    pub from: String,
    pub client: reqwest::Client,
    pub base_url: String,
}

impl TwilioSender {
    pub fn new(account_sid: String, auth_token: String, from: String) -> TwilioSender {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("http client");
        TwilioSender {
            account_sid,
            auth_token,
            from,
            client,
            base_url: "https://api.twilio.com".into(),
        }
    }
}

impl SmsSender for TwilioSender {
    fn send<'a>(&'a self, phone: &'a str, text: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let sid: String =
                url::form_urlencoded::byte_serialize(self.account_sid.as_bytes()).collect();
            let endpoint = format!("{}/2010-04-01/Accounts/{sid}/Messages.json", self.base_url);
            let resp = self
                .client
                .post(endpoint)
                .basic_auth(&self.account_sid, Some(&self.auth_token))
                .form(&[("To", phone), ("From", self.from.as_str()), ("Body", text)])
                .send()
                .await
                .map_err(|e| format!("twilio request: {}", e.without_url()))?;
            if !resp.status().is_success() {
                // Not the provider's own text, which may repeat the phone number: this is logged.
                return Err(format!("twilio: status {}", resp.status().as_u16()));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn an_error_does_not_repeat_the_phone_number() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.read(&mut [0u8; 4096]).await;
            let body = r#"{"message":"The number +40722000000 is not valid"}"#;
            let _ = s.write_all(format!("HTTP/1.1 400 Bad Request\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
        });
        let mut t = TwilioSender::new("AC1".into(), "token".into(), "+15550000000".into());
        t.base_url = format!("http://{addr}");
        assert_eq!(t.send("+40722000000", "code").await.unwrap_err(), "twilio: status 400");
    }
}
