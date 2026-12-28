//! Email dispatch via Resend, SMTP (`lettre`), stdout, or an in-memory test sink,
//! with fail-fast HTTPS validation.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lettre::message::Mailbox;
use lettre::transport::smtp::AsyncSmtpTransport;
use lettre::{AsyncTransport, Message, Tokio1Executor};
use serde_json::json;
use thiserror::Error;

/// Errors returned while configuring, validating, or sending mail.
#[derive(Debug, Error)]
pub enum MailError {
    /// Sender address (`from`) was empty.
    #[error("mail sender address (`from`) must not be empty")]
    MissingFrom,
    /// Attempted to run with stdout mail over HTTPS without explicit opt-in.
    #[error(
        "HTTPS requires a configured mail transport (Resend or SMTP) unless stdout mail is explicitly allowed"
    )]
    StdoutNotAllowedOverHttps,
    /// Invalid email address or RFC 5322 mailbox header.
    #[error("invalid mailbox address: {0}")]
    InvalidAddress(String),
    /// Invalid SMTP connection URL.
    #[error("invalid SMTP URL: {0}")]
    InvalidSmtpUrl(String),
    /// Underlying HTTP or SMTP delivery failure.
    #[error("mail delivery failed: {0}")]
    Transport(String),
}

/// Captured message stored by [`Mailer::Memory`] for integration tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMail {
    /// Recipient address.
    pub to: String,
    /// Email subject.
    pub subject: String,
    /// Plain-text email body.
    pub text: String,
}

/// Explicit configuration for constructing a [`Mailer`].
#[derive(Clone)]
pub struct MailConfig {
    /// Required sender mailbox (for example `"App <no-reply@example.com>"`).
    pub from: String,
    /// Optional Resend API key (takes precedence over `smtp_url` when non-empty).
    pub resend_api_key: Option<String>,
    /// Optional SMTP URL (for example `"smtps://user:pass@smtp.example.com"`).
    pub smtp_url: Option<String>,
}

impl fmt::Debug for MailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailConfig")
            .field("from", &self.from)
            .field(
                "resend_api_key",
                &self.resend_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("smtp_url", &self.smtp_url.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl MailConfig {
    /// Create a mail configuration with an explicit sender address and no transport credentials yet.
    #[must_use]
    pub fn new(from: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            resend_api_key: None,
            smtp_url: None,
        }
    }

    /// Configure a Resend API key.
    #[must_use]
    pub fn with_resend_api_key(mut self, api_key: Option<String>) -> Self {
        self.resend_api_key = api_key;
        self
    }

    /// Configure an SMTP URL.
    #[must_use]
    pub fn with_smtp_url(mut self, smtp_url: Option<String>) -> Self {
        self.smtp_url = smtp_url;
        self
    }
}

/// Install `rustls`'s `aws-lc-rs` default crypto provider idempotently.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Email transport supporting Resend, SMTP, development stdout, and in-memory capture.
#[derive(Clone)]
pub enum Mailer {
    /// Dispatch via the Resend HTTP API.
    Resend {
        /// Shared HTTP client.
        client: reqwest::Client,
        /// Bearer API key.
        api_key: String,
        /// Sender address.
        from: String,
    },
    /// Dispatch via SMTP using `lettre` over `tokio1-rustls`.
    Smtp {
        /// Async SMTP transport.
        transport: AsyncSmtpTransport<Tokio1Executor>,
        /// Parsed RFC 5322 sender mailbox.
        from: Mailbox,
    },
    /// Print messages to stdout (development / explicit opt-in only).
    Stdout,
    /// Capture messages in memory for deterministic automated tests.
    Memory(Arc<Mutex<Vec<SentMail>>>),
}

impl Mailer {
    /// Construct a mailer from explicit [`MailConfig`].
    ///
    /// Precedence: non-empty `resend_api_key` -> non-empty `smtp_url` -> [`Mailer::Stdout`].
    pub fn from_config(config: MailConfig) -> Result<Self, MailError> {
        let from = config.from.trim().to_owned();
        if from.is_empty() {
            return Err(MailError::MissingFrom);
        }
        if let Some(api_key) = config.resend_api_key.filter(|k| !k.trim().is_empty()) {
            install_crypto_provider();
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|e| MailError::Transport(e.to_string()))?;
            return Ok(Self::Resend {
                client,
                api_key,
                from,
            });
        }
        if let Some(url) = config.smtp_url.filter(|u| !u.trim().is_empty()) {
            install_crypto_provider();
            let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(&url)
                .map_err(|e| MailError::InvalidSmtpUrl(e.to_string()))?
                .build();
            let mailbox: Mailbox = from.parse().map_err(|e: lettre::address::AddressError| {
                MailError::InvalidAddress(e.to_string())
            })?;
            return Ok(Self::Smtp {
                transport,
                from: mailbox,
            });
        }
        Ok(Self::Stdout)
    }

    /// Create an in-memory test mailer and a handle to inspect sent messages.
    #[must_use]
    pub fn memory() -> (Self, Arc<Mutex<Vec<SentMail>>>) {
        let store = Arc::new(Mutex::new(Vec::new()));
        (Self::Memory(Arc::clone(&store)), store)
    }

    /// Fail fast at startup if `https` is enabled, `allow_stdout` is `false`,
    /// and this mailer would print to stdout instead of delivering email.
    pub fn validate(self, https: bool, allow_stdout: bool) -> Result<Self, MailError> {
        if https && !allow_stdout && matches!(self, Self::Stdout) {
            return Err(MailError::StdoutNotAllowedOverHttps);
        }
        Ok(self)
    }

    /// Send a plain-text email.
    #[inline(never)]
    pub fn send<'a>(
        &'a self,
        to: &'a str,
        subject: &'a str,
        text: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), MailError>> + Send + 'a>> {
        Box::pin(self.send_inner(to, subject, text))
    }

    async fn send_inner(&self, to: &str, subject: &str, text: &str) -> Result<(), MailError> {
        match self {
            Self::Resend {
                client,
                api_key,
                from,
            } => {
                let response = client
                    .post("https://api.resend.com/emails")
                    .bearer_auth(api_key)
                    .json(&json!({
                        "from": from,
                        "to": [to],
                        "subject": subject,
                        "text": text,
                    }))
                    .send()
                    .await
                    .map_err(|e| MailError::Transport(e.to_string()))?;
                if !response.status().is_success() {
                    return Err(MailError::Transport(format!(
                        "resend answered {}",
                        response.status()
                    )));
                }
                Ok(())
            }
            Self::Smtp { transport, from } => {
                let recipient: Mailbox =
                    to.parse().map_err(|e: lettre::address::AddressError| {
                        MailError::InvalidAddress(e.to_string())
                    })?;
                let message = Message::builder()
                    .from(from.clone())
                    .to(recipient)
                    .subject(subject)
                    .body(text.to_owned())
                    .map_err(|e| MailError::Transport(e.to_string()))?;
                transport
                    .send(message)
                    .await
                    .map_err(|e| MailError::Transport(e.to_string()))?;
                Ok(())
            }
            Self::Stdout => {
                tracing::info!(%to, %subject, "stdout mail dispatch");
                println!("mail to {to}: {subject}\n{text}");
                Ok(())
            }
            Self::Memory(store) => {
                store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(SentMail {
                        to: to.to_owned(),
                        subject: subject.to_owned(),
                        text: text.to_owned(),
                    });
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_from_and_stdout_over_https() {
        assert!(matches!(
            Mailer::from_config(MailConfig::new("   ")),
            Err(MailError::MissingFrom)
        ));

        let stdout = Mailer::from_config(MailConfig::new("App <no-reply@example.test>")).unwrap();
        assert!(matches!(stdout, Mailer::Stdout));
        assert!(matches!(
            stdout.clone().validate(true, false),
            Err(MailError::StdoutNotAllowedOverHttps)
        ));
        assert!(stdout.clone().validate(true, true).is_ok());
        assert!(stdout.validate(false, false).is_ok());
    }

    #[test]
    fn selects_resend_or_smtp_when_configured() {
        let resend = Mailer::from_config(
            MailConfig::new("App <no-reply@example.test>")
                .with_resend_api_key(Some("re_test_123".into())),
        )
        .unwrap();
        assert!(matches!(resend, Mailer::Resend { .. }));
        assert!(resend.validate(true, false).is_ok());

        let smtp = Mailer::from_config(
            MailConfig::new("App <no-reply@example.test>")
                .with_smtp_url(Some("smtp://localhost:1025".into())),
        )
        .unwrap();
        assert!(matches!(smtp, Mailer::Smtp { .. }));
        assert!(smtp.validate(true, false).is_ok());
    }

    #[tokio::test]
    async fn memory_mailer_captures_dispatched_messages() {
        let (mailer, inbox) = Mailer::memory();
        mailer
            .send("user@example.test", "Sign in", "https://example.test/link")
            .await
            .unwrap();
        let captured = inbox.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].to, "user@example.test");
        assert_eq!(captured[0].subject, "Sign in");
        assert_eq!(captured[0].text, "https://example.test/link");
    }

    #[test]
    fn mail_config_debug_redacts_secrets() {
        let cfg = MailConfig::new("App <no-reply@example.test>")
            .with_resend_api_key(Some("re_secret_key".into()))
            .with_smtp_url(Some("smtps://user:pass@smtp.example.test".into()));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("re_secret_key"));
        assert!(!debug.contains("user:pass"));
        assert!(debug.contains("[REDACTED]"));
    }
}
