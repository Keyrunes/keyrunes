//! End-to-end password reset flow against PostgreSQL with a simulated mail
//! transport.
//!
//! These tests require a PostgreSQL database (`TEST_DATABASE_URL` or
//! `DATABASE_URL`) and run serially because they share the database.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keyrunes::repository::sqlx_impl::{
    PgEmailConfigRepository, PgGroupRepository, PgOrganizationRepository,
    PgPasswordResetRepository, PgSettingsRepository, PgUserRepository,
};
use keyrunes::repository::{
    EmailConfigRepository, NewEmailConfig, NewOrganization, Organization, OrganizationRepository,
};
use keyrunes::services::email_cipher::EmailCipher;
use keyrunes::services::email_config_service::EmailConfigService;
use keyrunes::services::email_service::PasswordResetMailer;
use keyrunes::services::jwt_service::JwtService;
use keyrunes::services::user_service::{
    ForgotPasswordRequest, ResetPasswordRequest, SettingsService, UserService,
};
use secrecy::SecretString;
use serial_test::serial;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool};
use url::Url;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

type FlowService = UserService<
    PgUserRepository,
    PgGroupRepository,
    PgPasswordResetRepository,
    PgSettingsRepository,
    PgOrganizationRepository,
>;

struct CapturingMailer {
    config: Arc<EmailConfigService>,
    links: Mutex<Vec<String>>,
}

impl CapturingMailer {
    fn links(&self) -> Vec<String> {
        self.links.lock().unwrap().clone()
    }
}

#[async_trait]
impl PasswordResetMailer for CapturingMailer {
    async fn reset_link(
        &self,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> anyhow::Result<String> {
        self.config
            .reset_link(token, organization_id, namespace)
            .await
            .map_err(anyhow::Error::from)
    }

    async fn send_password_reset(
        &self,
        _to_email: &str,
        token: &str,
        organization_id: i64,
        namespace: &str,
    ) -> anyhow::Result<()> {
        let link = self
            .config
            .reset_link(token, organization_id, namespace)
            .await?;
        self.links.lock().unwrap().push(link);
        Ok(())
    }
}

struct Setup {
    pool: PgPool,
    service: FlowService,
    mailer: Arc<CapturingMailer>,
    config: Arc<EmailConfigService>,
    cipher: Arc<EmailCipher>,
    org_repo: PgOrganizationRepository,
    public_org: Organization,
}

async fn setup() -> Setup {
    dotenvy::dotenv().ok();

    let database_url = if let Ok(url) = std::env::var("TEST_DATABASE_URL") {
        url
    } else if let Ok(url_str) = std::env::var("DATABASE_URL") {
        if let Ok(mut url) = Url::parse(&url_str) {
            url.set_path("keyrunes");
            url.to_string()
        } else {
            "postgres://postgres:password@localhost:5432/keyrunes".to_string()
        }
    } else {
        "postgres://postgres:password@localhost:5432/keyrunes".to_string()
    };

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("Failed to connect to test database");
    MIGRATOR.run(&pool).await.expect("Failed to run migrations");
    sqlx::query("TRUNCATE TABLE public.email_config RESTART IDENTITY")
        .execute(&pool)
        .await
        .expect("Failed to clean email_config");
    // Other integration suites may have truncated the organizations table;
    // restore the public organization the migrations seed.
    sqlx::query(
        "INSERT INTO public.organizations (external_id, name, namespace) \
         SELECT gen_random_uuid(), 'Default Organization', 'public' \
         WHERE NOT EXISTS (SELECT 1 FROM public.organizations WHERE namespace = 'public')",
    )
    .execute(&pool)
    .await
    .expect("Failed to restore the public organization");

    let cipher = Arc::new(EmailCipher::from_keys(BTreeMap::from([(1, [9u8; 32])])).unwrap());
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let public_org = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");

    let email_repo = PgEmailConfigRepository::new(pool.clone());
    let config = Arc::new(EmailConfigService::new(
        Arc::new(email_repo),
        Arc::new(PgOrganizationRepository::new(pool.clone())),
        Arc::new(PgSettingsRepository::new(pool.clone())),
        cipher.clone(),
    ));
    let mailer = Arc::new(CapturingMailer {
        config: config.clone(),
        links: Mutex::new(Vec::new()),
    });

    let settings = Arc::new(SettingsService::new(Arc::new(PgSettingsRepository::new(
        pool.clone(),
    ))));
    let service = UserService::new(
        Arc::new(PgUserRepository::new(pool.clone())),
        Arc::new(PgGroupRepository::new(pool.clone())),
        Arc::new(PgOrganizationRepository::new(pool.clone())),
        Arc::new(PgPasswordResetRepository::new(pool.clone())),
        Arc::new(JwtService::new("0123456789ABCDEF0123456789ABCDEF")),
        settings,
        Some(mailer.clone() as Arc<dyn PasswordResetMailer>),
    );

    Setup {
        pool,
        service,
        mailer,
        config,
        cipher,
        org_repo,
        public_org,
    }
}

async fn recreate_tenant(org_repo: &PgOrganizationRepository, namespace: &str) -> Organization {
    if let Some(existing) = org_repo.find_by_namespace(namespace).await.unwrap() {
        org_repo
            .delete_organization(existing.organization_id)
            .await
            .unwrap();
    }
    org_repo
        .insert_organization(NewOrganization {
            name: format!("{namespace}-name"),
            description: None,
            namespace: namespace.to_string(),
            base_url: Some(format!("https://{namespace}.example.com")),
        })
        .await
        .unwrap()
}

async fn insert_user(pool: &PgPool, namespace: &str, org_id: i64, email: &str) -> i64 {
    let sql = format!(
        "INSERT INTO \"{namespace}\".users \
         (organization_id, email, username, password_hash, first_login) \
         VALUES ($1, $2, $3, 'hash', false) RETURNING user_id"
    );
    sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql))
        .bind(org_id)
        .bind(email)
        .bind(format!("user-{email}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn configure_profile(
    email_repo: &PgEmailConfigRepository,
    cipher: &EmailCipher,
    org: &Organization,
    host: &str,
) {
    let secret = cipher.encrypt(b"smtp-secret", org.organization_id).unwrap();
    email_repo
        .upsert(
            NewEmailConfig {
                organization_id: org.organization_id,
                enabled: true,
                host: host.to_string(),
                port: 587,
                username: "smtp-user".to_string(),
                password_ciphertext: secret.ciphertext,
                password_nonce: secret.nonce,
                key_version: secret.key_version,
                from_email: "sender@example.com".to_string(),
                from_name: "Keyrunes".to_string(),
                allow_tenant_use: org.namespace == "public",
                reset_base_url: Some(format!("https://{}.example.com", org.namespace)),
            },
            &org.namespace,
        )
        .await
        .unwrap();
}

#[tokio::test]
#[serial]
async fn reset_flow_is_single_use_and_survives_secret_rotation_without_restart() {
    let setup = setup().await;
    let tenant = recreate_tenant(&setup.org_repo, "reset_flow_tenant_a").await;
    let email_repo = PgEmailConfigRepository::new(setup.pool.clone());
    configure_profile(&email_repo, &setup.cipher, &tenant, "smtp.tenant-a.test").await;
    insert_user(
        &setup.pool,
        &tenant.namespace,
        tenant.organization_id,
        "flow@example.com",
    )
    .await;

    let token = setup
        .service
        .forgot_password(
            ForgotPasswordRequest {
                email: "flow@example.com".to_string(),
            },
            &tenant.namespace,
        )
        .await
        .unwrap();

    let link = setup.mailer.links().pop().expect("reset link");
    assert!(link.starts_with("https://reset_flow_tenant_a.example.com/reset-password?"));
    assert!(link.contains(&format!("forgot_password={token}")));

    let request = ResetPasswordRequest {
        token: token.clone(),
        new_password: "NewPassword123!".to_string(),
    };
    setup
        .service
        .reset_password(request.clone(), &tenant.namespace)
        .await
        .unwrap();
    // The same token cannot be replayed.
    assert!(
        setup
            .service
            .reset_password(request, &tenant.namespace)
            .await
            .is_err()
    );

    // Rotating the stored SMTP secret takes effect without restarting.
    setup
        .config
        .rotate_secret(&tenant.namespace, SecretString::from("rotated-secret"))
        .await
        .unwrap();
    assert!(
        setup
            .service
            .forgot_password(
                ForgotPasswordRequest {
                    email: "flow@example.com".to_string(),
                },
                &tenant.namespace,
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
#[serial]
async fn two_tenants_with_the_same_email_get_isolated_links_and_tokens() {
    let setup = setup().await;
    let tenant_a = recreate_tenant(&setup.org_repo, "reset_flow_tenant_b").await;
    let tenant_b = recreate_tenant(&setup.org_repo, "reset_flow_tenant_c").await;
    let email_repo = PgEmailConfigRepository::new(setup.pool.clone());
    configure_profile(&email_repo, &setup.cipher, &tenant_a, "smtp.tenant-b.test").await;
    configure_profile(&email_repo, &setup.cipher, &tenant_b, "smtp.tenant-c.test").await;
    configure_profile(
        &email_repo,
        &setup.cipher,
        &setup.public_org,
        "smtp.public.test",
    )
    .await;
    insert_user(
        &setup.pool,
        &tenant_a.namespace,
        tenant_a.organization_id,
        "same@example.com",
    )
    .await;
    insert_user(
        &setup.pool,
        &tenant_b.namespace,
        tenant_b.organization_id,
        "same@example.com",
    )
    .await;

    let (result_a, result_b) = tokio::join!(
        setup.service.forgot_password(
            ForgotPasswordRequest {
                email: "same@example.com".to_string(),
            },
            &tenant_a.namespace,
        ),
        setup.service.forgot_password(
            ForgotPasswordRequest {
                email: "same@example.com".to_string(),
            },
            &tenant_b.namespace,
        ),
    );
    let token_a = result_a.unwrap();
    let token_b = result_b.unwrap();
    assert_ne!(token_a, token_b);

    let links = setup.mailer.links();
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .any(|link| link.starts_with("https://reset_flow_tenant_b.example.com/"))
    );
    assert!(
        links
            .iter()
            .any(|link| link.starts_with("https://reset_flow_tenant_c.example.com/"))
    );

    // A token minted in tenant B cannot reset a password in tenant A.
    assert!(
        setup
            .service
            .reset_password(
                ResetPasswordRequest {
                    token: token_b,
                    new_password: "NewPassword123!".to_string(),
                },
                &tenant_a.namespace,
            )
            .await
            .is_err()
    );
    assert!(
        setup
            .service
            .reset_password(
                ResetPasswordRequest {
                    token: token_a,
                    new_password: "NewPassword123!".to_string(),
                },
                &tenant_a.namespace,
            )
            .await
            .is_ok()
    );
}
