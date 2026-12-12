//! Password-reset e-mail delivery.
//!
//! The mailer owns no SMTP configuration: every send resolves the current
//! profile from the database through [`EmailConfigService`]. This module only
//! renders the template and talks to the relay.

use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::header::ContentType,
    transport::smtp::authentication::Credentials,
};
use secrecy::ExposeSecret;
use tera::Tera;

use crate::services::email_config_service::{EmailConfigService, build_reset_link};

/// Password-reset delivery used by [`crate::services::user_service::UserService`].
///
/// Kept as a trait object so the service does not need another generic
/// parameter and tests can provide an in-memory implementation.
#[async_trait]
pub trait PasswordResetMailer: Send + Sync {
    /// Resolve the current profile and build the reset link for `token`.
    async fn reset_link(
        &self,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> Result<String>;

    /// Resolve the current profile and deliver the reset e-mail.
    async fn send_password_reset(
        &self,
        to_email: &str,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> Result<()>;
}

/// SMTP mailer backed by the database e-mail configuration.
pub struct EmailService {
    config: Arc<EmailConfigService>,
    tera: Arc<Tera>,
}

impl EmailService {
    /// Create a mailer from the configuration service and template engine.
    pub fn new(config: Arc<EmailConfigService>, tera: Arc<Tera>) -> Self {
        Self { config, tera }
    }
}

#[async_trait]
impl PasswordResetMailer for EmailService {
    async fn reset_link(
        &self,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> Result<String> {
        self.config
            .reset_link(token, organization_id, namespace)
            .await
            .map_err(anyhow::Error::new)
    }

    async fn send_password_reset(
        &self,
        to_email: &str,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> Result<()> {
        // Resolve first: a disabled, invalid or unreadable profile must abort
        // before any SMTP connection is attempted.
        let profile = self
            .config
            .resolve(organization_id, namespace)
            .await
            .map_err(anyhow::Error::new)?;

        let reset_url =
            build_reset_link(&profile.reset_base_url, token).map_err(anyhow::Error::new)?;

        let mut context = tera::Context::new();
        context.insert("reset_url", &reset_url);

        let html_body = self
            .tera
            .render("mail/password_reset.html", &context)
            .context("Failed to render email template")?;

        let email = Message::builder()
            .from(
                format!("{} <{}>", profile.from_name, profile.from_email)
                    .parse()
                    .context("Invalid sender address")?,
            )
            .to(to_email.parse().context("Invalid recipient address")?)
            .subject("Password Reset - Keyrunes")
            .header(ContentType::TEXT_HTML)
            .body(html_body)?;

        let credentials = Credentials::new(
            profile.username.clone(),
            profile.password.expose_secret().to_string(),
        );

        // `starttls_relay` upgrades with STARTTLS and validates the certificate.
        let mailer: AsyncSmtpTransport<Tokio1Executor> =
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&profile.host)?
                .credentials(credentials)
                .port(profile.port)
                .build();

        mailer.send(email).await.context("Failed to send email")?;

        // Never log the recipient or the reset link: both are personal data.
        tracing::info!("Password reset email sent");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn mailer_trait_is_object_safe_and_thread_safe() {
        assert_send_sync::<Arc<dyn PasswordResetMailer>>();
    }
}
