//! Resolution and administration of per-organization e-mail profiles.
//!
//! Every resolution reads the database: there is no environment fallback and
//! no Gmail default. A tenant either has its own enabled profile or may share
//! the `public` transport only when the public profile explicitly allows it.
//! A local profile that exists but is disabled, invalid or undecryptable blocks
//! the operation instead of silently falling back to the public profile.

use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::constants::DEFAULT_NAMESPACE;
use crate::repository::{
    EmailConfig, EmailConfigRepository, NewEmailConfig, Organization, OrganizationRepository,
    SettingsRepository,
};
use crate::services::email_cipher::{EmailCipher, EmailCipherError, EncryptedSecret};

/// Sanitized errors returned to operators and to the password-reset flow.
///
/// The variants never contain SMTP credentials, plaintext, ciphertext or the
/// underlying database message; those stay in server-side logs.
#[derive(Debug, thiserror::Error)]
pub enum EmailConfigError {
    /// No usable profile exists.
    #[error("email is not configured for this organization")]
    NotConfigured,
    /// The organization's own profile is disabled.
    #[error("email is disabled for this organization")]
    Disabled,
    /// The stored profile is incomplete or invalid.
    #[error("email configuration is invalid")]
    InvalidProfile,
    /// Reading the profile from the database failed.
    #[error("email configuration could not be read")]
    Storage(#[source] anyhow::Error),
    /// No reset URL is configured for the organization.
    #[error("password reset URL is not configured")]
    MissingResetUrl,
    /// The configured reset URL is not a safe absolute URL.
    #[error("password reset URL is invalid")]
    InvalidResetUrl,
    /// The organization id and namespace do not belong together.
    #[error("organization link is invalid")]
    InvalidOrganizationLink,
    /// The external encryption key is not available.
    #[error("email encryption key is not configured")]
    CipherNotConfigured,
    /// Sealing or opening the SMTP password failed.
    #[error("email secret could not be processed")]
    Cipher,
    /// Only the public organization may let tenants share its profile.
    #[error("allow_tenant_use is only valid for the public organization")]
    AllowTenantUseNotAllowed,
    /// No profile row exists for the organization.
    #[error("email configuration does not exist")]
    NotFound,
    /// A field failed validation; the message is static and safe to display.
    #[error("invalid email configuration: {0}")]
    Validation(&'static str),
}

impl From<anyhow::Error> for EmailConfigError {
    fn from(error: anyhow::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<EmailCipherError> for EmailConfigError {
    fn from(error: EmailCipherError) -> Self {
        match error {
            EmailCipherError::NotConfigured => Self::CipherNotConfigured,
            _ => Self::Cipher,
        }
    }
}

/// A fully resolved, decrypted sending profile.
pub struct ResolvedEmailProfile {
    /// SMTP relay host.
    pub host: String,
    /// SMTP submission port.
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// SMTP password (never logged).
    pub password: SecretString,
    /// Sender address.
    pub from_email: String,
    /// Sender display name.
    pub from_name: String,
    /// Validated base URL used to build password-reset links.
    pub reset_base_url: String,
    /// Whether transport and sender came from the public organization.
    pub shared_from_public: bool,
}

impl std::fmt::Debug for ResolvedEmailProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedEmailProfile")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("from_email", &self.from_email)
            .field("from_name", &self.from_name)
            .field("reset_base_url", &self.reset_base_url)
            .field("shared_from_public", &self.shared_from_public)
            .finish()
    }
}

/// Administrative view of a profile: the secret is only reported as present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedEmailConfig {
    /// Owning organization.
    pub organization_id: i64,
    /// Whether the profile is active.
    pub enabled: bool,
    /// SMTP relay host.
    pub host: String,
    /// SMTP submission port.
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// Sender address.
    pub from_email: String,
    /// Sender display name.
    pub from_name: String,
    /// Whether tenants may share this profile (public only).
    pub allow_tenant_use: bool,
    /// Optional explicit reset URL override.
    pub reset_base_url: Option<String>,
    /// Version of the key that sealed the password.
    pub key_version: i32,
    /// Always `true`; the password itself is never returned.
    pub has_password: bool,
}

impl From<&EmailConfig> for MaskedEmailConfig {
    fn from(config: &EmailConfig) -> Self {
        Self {
            organization_id: config.organization_id,
            enabled: config.enabled,
            host: config.host.clone(),
            port: u16::try_from(config.port).unwrap_or(0),
            username: config.username.clone(),
            from_email: config.from_email.clone(),
            from_name: config.from_name.clone(),
            allow_tenant_use: config.allow_tenant_use,
            reset_base_url: config.reset_base_url.clone(),
            key_version: config.key_version,
            has_password: !config.password_ciphertext.is_empty(),
        }
    }
}

/// Input accepted when creating or editing a profile.
pub struct EmailProfileInput {
    /// Whether the profile is active.
    pub enabled: bool,
    /// SMTP relay host.
    pub host: String,
    /// SMTP submission port (1..=65535).
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// New password; `None` preserves the stored secret.
    pub password: Option<SecretString>,
    /// Sender address.
    pub from_email: String,
    /// Sender display name.
    pub from_name: String,
    /// Public-only sharing flag.
    pub allow_tenant_use: bool,
    /// Optional explicit reset URL override.
    pub reset_base_url: Option<String>,
}

/// Resolves and administers e-mail profiles.
pub struct EmailConfigService {
    email_repo: Arc<dyn EmailConfigRepository>,
    org_repo: Arc<dyn OrganizationRepository>,
    settings_repo: Arc<dyn SettingsRepository>,
    cipher: Arc<EmailCipher>,
}

impl EmailConfigService {
    /// Create the service with the repositories and the external keyring.
    pub fn new(
        email_repo: Arc<dyn EmailConfigRepository>,
        org_repo: Arc<dyn OrganizationRepository>,
        settings_repo: Arc<dyn SettingsRepository>,
        cipher: Arc<EmailCipher>,
    ) -> Self {
        Self {
            email_repo,
            org_repo,
            settings_repo,
            cipher,
        }
    }

    /// Resolve the sending profile for an organization.
    ///
    /// The origin organization is looked up by id and must own `namespace`.
    /// A local row always wins; if it is disabled or undecryptable the call
    /// fails. Only a tenant with no local row at all may use the public profile,
    /// and only when that profile is enabled and `allow_tenant_use` is set.
    pub async fn resolve(
        &self,
        organization_id: i64,
        namespace: &str,
    ) -> Result<ResolvedEmailProfile, EmailConfigError> {
        let origin = self
            .org_repo
            .find_by_id(organization_id)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;
        if origin.namespace != namespace {
            return Err(EmailConfigError::InvalidOrganizationLink);
        }

        let local = self
            .email_repo
            .find_by_organization(origin.organization_id, &origin.namespace)
            .await
            .map_err(EmailConfigError::Storage)?;

        let reset_override = local_override(local.as_ref());
        let (chosen, shared_from_public) = match local {
            Some(config) => {
                if !config.enabled {
                    return Err(EmailConfigError::Disabled);
                }
                (config, false)
            }
            None if origin.namespace == DEFAULT_NAMESPACE => {
                return Err(EmailConfigError::NotConfigured);
            }
            None => {
                let public_org = self
                    .org_repo
                    .find_by_namespace(DEFAULT_NAMESPACE)
                    .await
                    .map_err(EmailConfigError::Storage)?
                    .ok_or(EmailConfigError::NotConfigured)?;
                match self
                    .email_repo
                    .find_by_organization(public_org.organization_id, DEFAULT_NAMESPACE)
                    .await
                    .map_err(EmailConfigError::Storage)?
                {
                    Some(config) if config.enabled && config.allow_tenant_use => (config, true),
                    _ => return Err(EmailConfigError::NotConfigured),
                }
            }
        };

        let port = u16::try_from(chosen.port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or(EmailConfigError::InvalidProfile)?;
        validate_host(&chosen.host)?;
        validate_email_address(&chosen.from_email)?;
        if chosen.username.trim().is_empty() || chosen.from_name.trim().is_empty() {
            return Err(EmailConfigError::InvalidProfile);
        }

        let secret = EncryptedSecret {
            ciphertext: chosen.password_ciphertext.clone(),
            nonce: chosen.password_nonce.clone(),
            key_version: chosen.key_version,
        };
        let password = self
            .cipher
            .decrypt(&secret, chosen.organization_id)
            .map_err(EmailConfigError::from)?;

        let reset_base_url = self.resolve_reset_base_url(&origin, reset_override).await?;

        Ok(ResolvedEmailProfile {
            host: chosen.host,
            port,
            username: chosen.username,
            password,
            from_email: chosen.from_email,
            from_name: chosen.from_name,
            reset_base_url,
            shared_from_public,
        })
    }

    async fn resolve_reset_base_url(
        &self,
        origin: &Organization,
        local_override: Option<String>,
    ) -> Result<String, EmailConfigError> {
        if let Some(value) = local_override {
            return validate_base_url(&value);
        }
        if let Some(value) = origin.base_url.as_deref() {
            return validate_base_url(value);
        }
        let setting = self
            .settings_repo
            .get_setting_by_key_and_org("BASE_URL", Some(origin.organization_id), &origin.namespace)
            .await
            .map_err(EmailConfigError::Storage)?;
        match setting {
            Some(setting) => validate_base_url(&setting.value),
            None => Err(EmailConfigError::MissingResetUrl),
        }
    }

    /// Build the password-reset link for `token`, using the origin's URL.
    pub async fn reset_link(
        &self,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> Result<String, EmailConfigError> {
        let profile = self.resolve(organization_id, namespace).await?;
        build_reset_link(&profile.reset_base_url, token)
    }

    /// Create or replace the profile of `namespace`.
    pub async fn set_profile(
        &self,
        namespace: &str,
        input: EmailProfileInput,
    ) -> Result<MaskedEmailConfig, EmailConfigError> {
        let org = self
            .org_repo
            .find_by_namespace(namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;

        if input.allow_tenant_use && org.namespace != DEFAULT_NAMESPACE {
            return Err(EmailConfigError::AllowTenantUseNotAllowed);
        }
        validate_host(&input.host)?;
        if input.port == 0 {
            return Err(EmailConfigError::Validation(
                "port must be between 1 and 65535",
            ));
        }
        validate_email_address(&input.from_email)?;
        if input.username.trim().is_empty() || input.from_name.trim().is_empty() {
            return Err(EmailConfigError::Validation(
                "username and from_name are required",
            ));
        }
        if let Some(url) = input.reset_base_url.as_deref() {
            validate_base_url(url)?;
        }

        let existing = self
            .email_repo
            .find_by_organization(org.organization_id, &org.namespace)
            .await
            .map_err(EmailConfigError::Storage)?;

        let secret = match input.password {
            Some(password) => self
                .cipher
                .encrypt(password.expose_secret().as_bytes(), org.organization_id)
                .map_err(EmailConfigError::from)?,
            None => match existing.as_ref() {
                Some(existing) => EncryptedSecret {
                    ciphertext: existing.password_ciphertext.clone(),
                    nonce: existing.password_nonce.clone(),
                    key_version: existing.key_version,
                },
                None => {
                    return Err(EmailConfigError::Validation(
                        "a password is required for a new profile",
                    ));
                }
            },
        };

        let config = self
            .email_repo
            .upsert(
                NewEmailConfig {
                    organization_id: org.organization_id,
                    enabled: input.enabled,
                    host: input.host,
                    port: i32::from(input.port),
                    username: input.username,
                    password_ciphertext: secret.ciphertext,
                    password_nonce: secret.nonce,
                    key_version: secret.key_version,
                    from_email: input.from_email,
                    from_name: input.from_name,
                    allow_tenant_use: input.allow_tenant_use,
                    reset_base_url: input.reset_base_url,
                },
                &org.namespace,
            )
            .await
            .map_err(EmailConfigError::Storage)?;
        Ok(MaskedEmailConfig::from(&config))
    }

    /// Read the masked profile of `namespace`.
    pub async fn show(
        &self,
        namespace: &str,
    ) -> Result<Option<MaskedEmailConfig>, EmailConfigError> {
        let org = self
            .org_repo
            .find_by_namespace(namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;
        let config = self
            .email_repo
            .find_by_organization(org.organization_id, &org.namespace)
            .await
            .map_err(EmailConfigError::Storage)?;
        Ok(config.as_ref().map(MaskedEmailConfig::from))
    }

    /// Disable the profile of `namespace`.
    pub async fn disable(&self, namespace: &str) -> Result<(), EmailConfigError> {
        let org = self
            .org_repo
            .find_by_namespace(namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;
        let updated = self
            .email_repo
            .set_enabled(org.organization_id, false, &org.namespace)
            .await
            .map_err(EmailConfigError::Storage)?;
        if !updated {
            return Err(EmailConfigError::NotFound);
        }
        Ok(())
    }

    /// Replace the SMTP password of `namespace`.
    pub async fn rotate_secret(
        &self,
        namespace: &str,
        password: SecretString,
    ) -> Result<(), EmailConfigError> {
        let org = self
            .org_repo
            .find_by_namespace(namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;
        let secret = self
            .cipher
            .encrypt(password.expose_secret().as_bytes(), org.organization_id)
            .map_err(EmailConfigError::from)?;
        let updated = self
            .email_repo
            .update_secret(
                org.organization_id,
                &secret.ciphertext,
                &secret.nonce,
                secret.key_version,
                &org.namespace,
            )
            .await
            .map_err(EmailConfigError::Storage)?;
        if !updated {
            return Err(EmailConfigError::NotFound);
        }
        Ok(())
    }

    /// Re-seal the stored password with the active encryption key.
    pub async fn rotate_encryption_key(&self, namespace: &str) -> Result<(), EmailConfigError> {
        let org = self
            .org_repo
            .find_by_namespace(namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::InvalidOrganizationLink)?;
        let config = self
            .email_repo
            .find_by_organization(org.organization_id, &org.namespace)
            .await
            .map_err(EmailConfigError::Storage)?
            .ok_or(EmailConfigError::NotFound)?;
        let old = EncryptedSecret {
            ciphertext: config.password_ciphertext,
            nonce: config.password_nonce,
            key_version: config.key_version,
        };
        let rotated = self
            .cipher
            .rotate(&old, org.organization_id)
            .map_err(EmailConfigError::from)?;
        let updated = self
            .email_repo
            .update_secret(
                org.organization_id,
                &rotated.ciphertext,
                &rotated.nonce,
                rotated.key_version,
                &org.namespace,
            )
            .await
            .map_err(EmailConfigError::Storage)?;
        if !updated {
            return Err(EmailConfigError::NotFound);
        }
        Ok(())
    }
}

fn local_override(config: Option<&EmailConfig>) -> Option<String> {
    config.and_then(|config| config.reset_base_url.clone())
}

fn validate_host(host: &str) -> Result<(), EmailConfigError> {
    let host = host.trim();
    if host.is_empty()
        || host.len() > 253
        || host.contains("://")
        || host.contains('/')
        || host.chars().any(char::is_whitespace)
    {
        return Err(EmailConfigError::Validation("invalid SMTP host"));
    }
    if let Ok(allowed) = std::env::var("KEYRUNES_SMTP_ALLOWED_HOSTS") {
        let allowed = allowed
            .split(',')
            .map(|entry| entry.trim().to_ascii_lowercase())
            .filter(|entry| !entry.is_empty());
        let host_lower = host.to_ascii_lowercase();
        if !allowed.into_iter().any(|entry| entry == host_lower) {
            return Err(EmailConfigError::Validation(
                "SMTP host is not allowed by this deployment",
            ));
        }
    }
    Ok(())
}

fn validate_email_address(address: &str) -> Result<(), EmailConfigError> {
    use std::str::FromStr;
    lettre::Address::from_str(address.trim())
        .map(|_| ())
        .map_err(|_| EmailConfigError::Validation("invalid sender address"))
}

/// Validate an absolute base URL.
///
/// HTTPS is mandatory outside loopback development, where plain HTTP is
/// accepted for a server listening on localhost. Credentials, query strings and
/// fragments are rejected because the URL is only a base for the reset route.
pub fn validate_base_url(value: &str) -> Result<String, EmailConfigError> {
    let url = Url::parse(value.trim()).map_err(|_| EmailConfigError::InvalidResetUrl)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EmailConfigError::InvalidResetUrl);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(EmailConfigError::InvalidResetUrl);
    }
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(&url) => {}
        _ => return Err(EmailConfigError::InvalidResetUrl),
    }
    if url.host_str().is_none() {
        return Err(EmailConfigError::InvalidResetUrl);
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Build `/reset-password?forgot_password=TOKEN` from a validated base URL.
pub fn build_reset_link(base_url: &str, token: &str) -> Result<String, EmailConfigError> {
    let base = validate_base_url(base_url)?;
    let mut url = Url::parse(&base).map_err(|_| EmailConfigError::InvalidResetUrl)?;
    let path = format!("{}/reset-password", url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    url.query_pairs_mut().append_pair("forgot_password", token);
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use chrono::Utc;
    use secrecy::ExposeSecret;
    use uuid::Uuid;

    use super::*;
    use crate::repository::{CreateSettings, NewOrganization, Settings};

    const KEY: [u8; 32] = [7u8; 32];

    fn cipher() -> Arc<EmailCipher> {
        Arc::new(EmailCipher::from_keys(BTreeMap::from([(1, KEY)])).expect("valid test keyring"))
    }

    fn org(id: i64, namespace: &str, base_url: Option<&str>) -> Organization {
        let now = Utc::now();
        Organization {
            organization_id: id,
            external_id: Uuid::new_v4(),
            name: format!("org-{id}"),
            description: None,
            secret_key: Uuid::new_v4(),
            namespace: namespace.to_string(),
            base_url: base_url.map(str::to_string),
            created_at: now,
            updated_at: now,
        }
    }

    fn email_config(
        organization_id: i64,
        enabled: bool,
        allow_tenant_use: bool,
        host: &str,
        from_email: &str,
    ) -> EmailConfig {
        let secret = cipher()
            .encrypt(b"super-secret", organization_id)
            .expect("encrypt");
        let now = Utc::now();
        EmailConfig {
            email_config_id: organization_id,
            organization_id,
            enabled,
            host: host.to_string(),
            port: 587,
            username: format!("smtp-{organization_id}"),
            password_ciphertext: secret.ciphertext,
            password_nonce: secret.nonce,
            key_version: secret.key_version,
            from_email: from_email.to_string(),
            from_name: "Keyrunes".to_string(),
            allow_tenant_use,
            reset_base_url: None,
            created_at: now,
            updated_at: now,
        }
    }

    struct MockOrgRepo {
        orgs: Vec<Organization>,
    }

    #[async_trait]
    impl OrganizationRepository for MockOrgRepo {
        async fn find_by_name(&self, name: &str) -> anyhow::Result<Option<Organization>> {
            Ok(self.orgs.iter().find(|o| o.name == name).cloned())
        }
        async fn find_by_id(&self, organization_id: i64) -> anyhow::Result<Option<Organization>> {
            Ok(self
                .orgs
                .iter()
                .find(|o| o.organization_id == organization_id)
                .cloned())
        }
        async fn find_by_namespace(&self, namespace: &str) -> anyhow::Result<Option<Organization>> {
            Ok(self.orgs.iter().find(|o| o.namespace == namespace).cloned())
        }
        async fn insert_organization(
            &self,
            _new_org: NewOrganization,
        ) -> anyhow::Result<Organization> {
            unimplemented!()
        }
        async fn list_organizations(&self) -> anyhow::Result<Vec<Organization>> {
            Ok(self.orgs.clone())
        }
        async fn find_by_secret_key(
            &self,
            _secret_key: Uuid,
        ) -> anyhow::Result<Option<Organization>> {
            unimplemented!()
        }
        async fn rotate_secret_key(&self, _organization_id: i64) -> anyhow::Result<Uuid> {
            unimplemented!()
        }
        async fn delete_organization(&self, _organization_id: i64) -> anyhow::Result<()> {
            unimplemented!()
        }
    }

    struct MockSettingsRepo {
        entries: Vec<(Option<i64>, String, String)>,
    }

    #[async_trait]
    impl SettingsRepository for MockSettingsRepo {
        async fn create_settings(
            &self,
            _settings: CreateSettings,
            _namespace: &str,
        ) -> anyhow::Result<Option<CreateSettings>> {
            unimplemented!()
        }
        async fn get_settings_by_key(
            &self,
            key: &str,
            _namespace: &str,
        ) -> anyhow::Result<Option<Settings>> {
            Ok(self.stored(None, key))
        }
        async fn get_setting_by_key_and_org(
            &self,
            key: &str,
            organization_id: Option<i64>,
            _namespace: &str,
        ) -> anyhow::Result<Option<Settings>> {
            Ok(self.stored(organization_id, key))
        }
        async fn get_all_settings(&self, _namespace: &str) -> anyhow::Result<Vec<Settings>> {
            unimplemented!()
        }
        async fn update_settings_by_key(
            &self,
            _key: &str,
            _value: &str,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn delete_settings_by_key(&self, _key: &str, _namespace: &str) -> anyhow::Result<()> {
            unimplemented!()
        }
    }

    impl MockSettingsRepo {
        fn stored(&self, organization_id: Option<i64>, key: &str) -> Option<Settings> {
            self.entries
                .iter()
                .find(|(org, entry_key, _)| {
                    *entry_key == key && (*org == organization_id || org.is_none())
                })
                .map(|(org, key, value)| {
                    let now = Utc::now();
                    Settings {
                        settings_id: 1,
                        organization_id: *org,
                        key: key.clone(),
                        value: value.clone(),
                        description: None,
                        created_at: now,
                        updated_at: now,
                    }
                })
        }
    }

    struct MockEmailRepo {
        configs: Mutex<HashMap<i64, EmailConfig>>,
        fail_for: Option<i64>,
    }

    impl MockEmailRepo {
        fn new(configs: Vec<EmailConfig>) -> Self {
            Self {
                configs: Mutex::new(
                    configs
                        .into_iter()
                        .map(|c| (c.organization_id, c))
                        .collect(),
                ),
                fail_for: None,
            }
        }

        fn failing(organization_id: i64) -> Self {
            Self {
                configs: Mutex::new(HashMap::new()),
                fail_for: Some(organization_id),
            }
        }
    }

    #[async_trait]
    impl EmailConfigRepository for MockEmailRepo {
        async fn find_by_organization(
            &self,
            organization_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Option<EmailConfig>> {
            if self.fail_for == Some(organization_id) {
                return Err(anyhow::anyhow!("database read failed"));
            }
            Ok(self
                .configs
                .lock()
                .expect("lock")
                .get(&organization_id)
                .cloned())
        }
        async fn upsert(
            &self,
            config: NewEmailConfig,
            _namespace: &str,
        ) -> anyhow::Result<EmailConfig> {
            let now = Utc::now();
            let stored = EmailConfig {
                email_config_id: config.organization_id,
                organization_id: config.organization_id,
                enabled: config.enabled,
                host: config.host,
                port: config.port,
                username: config.username,
                password_ciphertext: config.password_ciphertext,
                password_nonce: config.password_nonce,
                key_version: config.key_version,
                from_email: config.from_email,
                from_name: config.from_name,
                allow_tenant_use: config.allow_tenant_use,
                reset_base_url: config.reset_base_url,
                created_at: now,
                updated_at: now,
            };
            self.configs
                .lock()
                .expect("lock")
                .insert(stored.organization_id, stored.clone());
            Ok(stored)
        }
        async fn set_enabled(
            &self,
            organization_id: i64,
            enabled: bool,
            _namespace: &str,
        ) -> anyhow::Result<bool> {
            let mut configs = self.configs.lock().expect("lock");
            match configs.get_mut(&organization_id) {
                Some(config) => {
                    config.enabled = enabled;
                    Ok(true)
                }
                None => Ok(false),
            }
        }
        async fn update_secret(
            &self,
            organization_id: i64,
            password_ciphertext: &[u8],
            password_nonce: &[u8],
            key_version: i32,
            _namespace: &str,
        ) -> anyhow::Result<bool> {
            let mut configs = self.configs.lock().expect("lock");
            match configs.get_mut(&organization_id) {
                Some(config) => {
                    config.password_ciphertext = password_ciphertext.to_vec();
                    config.password_nonce = password_nonce.to_vec();
                    config.key_version = key_version;
                    Ok(true)
                }
                None => Ok(false),
            }
        }
        async fn delete(&self, organization_id: i64, _namespace: &str) -> anyhow::Result<bool> {
            Ok(self
                .configs
                .lock()
                .expect("lock")
                .remove(&organization_id)
                .is_some())
        }
    }

    fn service(
        orgs: Vec<Organization>,
        configs: Vec<EmailConfig>,
        settings: Vec<(Option<i64>, String, String)>,
    ) -> EmailConfigService {
        service_with_email_repo(orgs, Arc::new(MockEmailRepo::new(configs)), settings)
    }

    fn service_with_email_repo(
        orgs: Vec<Organization>,
        email_repo: Arc<MockEmailRepo>,
        settings: Vec<(Option<i64>, String, String)>,
    ) -> EmailConfigService {
        EmailConfigService::new(
            email_repo,
            Arc::new(MockOrgRepo { orgs }),
            Arc::new(MockSettingsRepo { entries: settings }),
            cipher(),
        )
    }

    fn public_and_tenant() -> Vec<Organization> {
        vec![
            org(1, "public", Some("https://public.example.com")),
            org(2, "tenant_a", Some("https://tenant-a.example.com")),
        ]
    }

    #[tokio::test]
    async fn public_resolves_only_its_own_profile() {
        let configs = vec![
            email_config(1, true, false, "smtp.public.test", "public@example.com"),
            email_config(2, true, false, "smtp.tenant.test", "tenant@example.com"),
        ];
        let svc = service(public_and_tenant(), configs, vec![]);

        let profile = svc.resolve(1, "public").await.expect("public resolves");
        assert_eq!(profile.host, "smtp.public.test");
        assert!(!profile.shared_from_public);
    }

    #[tokio::test]
    async fn tenant_with_own_profile_ignores_public_sharing() {
        let configs = vec![
            email_config(1, true, true, "smtp.public.test", "public@example.com"),
            email_config(2, true, false, "smtp.tenant.test", "tenant@example.com"),
        ];
        let svc = service(public_and_tenant(), configs, vec![]);

        let profile = svc.resolve(2, "tenant_a").await.expect("tenant resolves");
        assert_eq!(profile.host, "smtp.tenant.test");
        assert!(!profile.shared_from_public);
        assert_eq!(profile.password.expose_secret(), "super-secret");
    }

    #[tokio::test]
    async fn tenant_without_profile_shares_public_only_when_allowed() {
        let configs = vec![email_config(
            1,
            true,
            true,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(public_and_tenant(), configs, vec![]);

        let profile = svc.resolve(2, "tenant_a").await.expect("tenant shares");
        assert_eq!(profile.host, "smtp.public.test");
        assert!(profile.shared_from_public);
        // The link still belongs to the origin organization.
        assert_eq!(profile.reset_base_url, "https://tenant-a.example.com");
    }

    #[tokio::test]
    async fn tenant_without_profile_blocks_when_public_does_not_share() {
        let configs = vec![email_config(
            1,
            true,
            false,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(public_and_tenant(), configs, vec![]);

        let error = svc.resolve(2, "tenant_a").await.unwrap_err();
        assert!(matches!(error, EmailConfigError::NotConfigured));
    }

    #[tokio::test]
    async fn tenant_without_profile_blocks_when_public_is_disabled() {
        let configs = vec![email_config(
            1,
            false,
            true,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(public_and_tenant(), configs, vec![]);

        let error = svc.resolve(2, "tenant_a").await.unwrap_err();
        assert!(matches!(error, EmailConfigError::NotConfigured));
    }

    #[tokio::test]
    async fn disabled_local_profile_blocks_instead_of_falling_back() {
        let configs = vec![
            email_config(1, true, true, "smtp.public.test", "public@example.com"),
            email_config(2, false, false, "smtp.tenant.test", "tenant@example.com"),
        ];
        let svc = service(public_and_tenant(), configs, vec![]);

        let error = svc.resolve(2, "tenant_a").await.unwrap_err();
        assert!(matches!(error, EmailConfigError::Disabled));
    }

    #[tokio::test]
    async fn unreadable_local_profile_blocks_instead_of_falling_back() {
        let svc = service_with_email_repo(
            public_and_tenant(),
            Arc::new(MockEmailRepo::failing(2)),
            vec![],
        );

        let error = svc.resolve(2, "tenant_a").await.unwrap_err();
        assert!(matches!(error, EmailConfigError::Storage(_)));
    }

    #[tokio::test]
    async fn tampered_local_secret_blocks_instead_of_falling_back() {
        let mut config = email_config(2, true, false, "smtp.tenant.test", "tenant@example.com");
        config.password_ciphertext[0] ^= 0xff;
        let configs = vec![
            email_config(1, true, true, "smtp.public.test", "public@example.com"),
            config,
        ];
        let svc = service(public_and_tenant(), configs, vec![]);

        let error = svc.resolve(2, "tenant_a").await.unwrap_err();
        assert!(matches!(error, EmailConfigError::Cipher));
    }

    #[tokio::test]
    async fn unknown_tenant_and_namespace_mismatch_are_blocked() {
        let svc = service(public_and_tenant(), vec![], vec![]);

        assert!(matches!(
            svc.resolve(99, "public").await.unwrap_err(),
            EmailConfigError::InvalidOrganizationLink
        ));
        assert!(matches!(
            svc.resolve(2, "public").await.unwrap_err(),
            EmailConfigError::InvalidOrganizationLink
        ));
    }

    #[tokio::test]
    async fn missing_or_invalid_reset_url_blocks() {
        let configs = vec![email_config(
            1,
            true,
            false,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(vec![org(1, "public", None)], configs, vec![]);
        assert!(matches!(
            svc.resolve(1, "public").await.unwrap_err(),
            EmailConfigError::MissingResetUrl
        ));

        let configs = vec![email_config(
            1,
            true,
            false,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(
            vec![org(1, "public", Some("http://not-loopback.example.com"))],
            configs,
            vec![],
        );
        assert!(matches!(
            svc.resolve(1, "public").await.unwrap_err(),
            EmailConfigError::InvalidResetUrl
        ));
    }

    #[tokio::test]
    async fn reset_url_falls_back_to_org_scoped_settings() {
        let configs = vec![email_config(
            1,
            true,
            false,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(
            vec![org(1, "public", None)],
            configs,
            vec![(
                Some(1),
                "BASE_URL".to_string(),
                "https://from-settings.example.com".to_string(),
            )],
        );

        let profile = svc.resolve(1, "public").await.expect("resolves");
        assert_eq!(profile.reset_base_url, "https://from-settings.example.com");
    }

    #[tokio::test]
    async fn invalid_port_is_rejected() {
        let mut config = email_config(1, true, false, "smtp.public.test", "public@example.com");
        config.port = 0;
        let svc = service(
            vec![org(1, "public", Some("https://public.example.com"))],
            vec![config],
            vec![],
        );

        assert!(matches!(
            svc.resolve(1, "public").await.unwrap_err(),
            EmailConfigError::InvalidProfile
        ));
    }

    #[tokio::test]
    async fn two_tenants_resolve_distinct_links_at_the_same_time() {
        let configs = vec![email_config(
            1,
            true,
            true,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = Arc::new(service(
            vec![
                org(1, "public", Some("https://public.example.com")),
                org(2, "tenant_a", Some("https://tenant-a.example.com")),
                org(3, "tenant_b", Some("https://tenant-b.example.com")),
            ],
            configs,
            vec![],
        ));

        let a = svc.clone();
        let b = svc.clone();
        let (link_a, link_b) = tokio::join!(
            async move { a.reset_link("token-a", 2, "tenant_a").await },
            async move { b.reset_link("token-b", 3, "tenant_b").await }
        );
        let link_a = link_a.expect("tenant a link");
        let link_b = link_b.expect("tenant b link");

        assert!(link_a.starts_with("https://tenant-a.example.com/reset-password?"));
        assert!(link_b.starts_with("https://tenant-b.example.com/reset-password?"));
        assert!(link_a.contains("forgot_password=token-a"));
        assert!(link_b.contains("forgot_password=token-b"));
    }

    #[tokio::test]
    async fn sharing_does_not_expose_public_profile_in_tenant_admin_view() {
        let configs = vec![email_config(
            1,
            true,
            true,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(public_and_tenant(), configs, vec![]);

        assert!(svc.show("tenant_a").await.expect("show").is_none());
        let public = svc.show("public").await.expect("show").expect("profile");
        assert!(public.has_password);
        assert_eq!(public.username, "smtp-1");
    }

    #[tokio::test]
    async fn set_profile_rejects_sharing_flag_outside_public() {
        let svc = service(public_and_tenant(), vec![], vec![]);
        let error = svc
            .set_profile(
                "tenant_a",
                EmailProfileInput {
                    enabled: true,
                    host: "smtp.tenant.test".to_string(),
                    port: 587,
                    username: "user".to_string(),
                    password: Some(secrecy::SecretString::from("secret".to_string())),
                    from_email: "tenant@example.com".to_string(),
                    from_name: "Tenant".to_string(),
                    allow_tenant_use: true,
                    reset_base_url: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error, EmailConfigError::AllowTenantUseNotAllowed));
    }

    #[tokio::test]
    async fn set_profile_preserves_secret_when_omitted() {
        let configs = vec![email_config(
            1,
            true,
            false,
            "smtp.public.test",
            "public@example.com",
        )];
        let svc = service(
            vec![org(1, "public", Some("https://public.example.com"))],
            configs,
            vec![],
        );
        let before = svc.show("public").await.expect("show").expect("profile");

        let after = svc
            .set_profile(
                "public",
                EmailProfileInput {
                    enabled: true,
                    host: "smtp.new.test".to_string(),
                    port: 465,
                    username: "new-user".to_string(),
                    password: None,
                    from_email: "new@example.com".to_string(),
                    from_name: "New".to_string(),
                    allow_tenant_use: false,
                    reset_base_url: None,
                },
            )
            .await
            .expect("update");

        assert_eq!(after.host, "smtp.new.test");
        assert_eq!(after.key_version, before.key_version);
        assert!(after.has_password);
    }

    #[tokio::test]
    async fn set_profile_requires_secret_for_new_profile() {
        let svc = service(
            vec![org(1, "public", Some("https://public.example.com"))],
            vec![],
            vec![],
        );
        let error = svc
            .set_profile(
                "public",
                EmailProfileInput {
                    enabled: true,
                    host: "smtp.public.test".to_string(),
                    port: 587,
                    username: "user".to_string(),
                    password: None,
                    from_email: "public@example.com".to_string(),
                    from_name: "Public".to_string(),
                    allow_tenant_use: false,
                    reset_base_url: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error, EmailConfigError::Validation(_)));
    }

    #[tokio::test]
    async fn rotate_secret_and_key_roundtrip() {
        let svc = service(
            vec![org(1, "public", Some("https://public.example.com"))],
            vec![email_config(
                1,
                true,
                false,
                "smtp.public.test",
                "public@example.com",
            )],
            vec![],
        );

        svc.rotate_secret(
            "public",
            secrecy::SecretString::from("new-secret".to_string()),
        )
        .await
        .expect("rotate secret");
        let profile = svc.resolve(1, "public").await.expect("resolve");
        assert_eq!(profile.password.expose_secret(), "new-secret");

        svc.rotate_encryption_key("public")
            .await
            .expect("rotate key");
        let profile = svc.resolve(1, "public").await.expect("resolve");
        assert_eq!(profile.password.expose_secret(), "new-secret");
    }

    #[test]
    fn reset_link_encodes_the_token() {
        let link = build_reset_link("https://example.com", "a b&c=d").expect("link");
        assert_eq!(
            link,
            "https://example.com/reset-password?forgot_password=a+b%26c%3Dd"
        );
    }
}
