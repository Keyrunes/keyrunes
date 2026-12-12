//! Integration tests for the per-schema `email_config` repository.
//!
//! These tests require a PostgreSQL database (`TEST_DATABASE_URL` or
//! `DATABASE_URL`) and run serially because they share the database.

use keyrunes::repository::sqlx_impl::{PgEmailConfigRepository, PgOrganizationRepository};
use keyrunes::repository::{
    EmailConfigRepository, NewEmailConfig, NewOrganization, OrganizationRepository,
};
use serial_test::serial;
use sqlx::PgPool;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use url::Url;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

async fn setup_test_db() -> PgPool {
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
    pool
}

async fn create_tenant(
    org_repo: &PgOrganizationRepository,
    namespace: &str,
) -> keyrunes::repository::Organization {
    org_repo
        .insert_organization(NewOrganization {
            name: format!("{namespace}-name"),
            description: None,
            namespace: namespace.to_string(),
            base_url: Some(format!("https://{namespace}.example.com")),
        })
        .await
        .expect("create tenant")
}

fn new_config(organization_id: i64, host: &str, port: i32) -> NewEmailConfig {
    NewEmailConfig {
        organization_id,
        enabled: true,
        host: host.to_string(),
        port,
        username: "smtp-user".to_string(),
        password_ciphertext: vec![1, 2, 3, 4],
        password_nonce: vec![5; 24],
        key_version: 1,
        from_email: "sender@example.com".to_string(),
        from_name: "Keyrunes".to_string(),
        allow_tenant_use: false,
        reset_base_url: None,
    }
}

#[tokio::test]
#[serial]
async fn tenant_lookup_never_falls_through_to_public() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let email_repo = PgEmailConfigRepository::new(pool.clone());

    let public = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");
    let tenant = create_tenant(&org_repo, "email_repo_tenant_a").await;

    email_repo
        .upsert(
            new_config(public.organization_id, "smtp.public.test", 587),
            "public",
        )
        .await
        .unwrap();
    email_repo
        .upsert(
            new_config(tenant.organization_id, "smtp.tenant.test", 587),
            &tenant.namespace,
        )
        .await
        .unwrap();

    let public_config = email_repo
        .find_by_organization(public.organization_id, "public")
        .await
        .unwrap()
        .expect("public profile");
    let tenant_config = email_repo
        .find_by_organization(tenant.organization_id, &tenant.namespace)
        .await
        .unwrap()
        .expect("tenant profile");
    assert_eq!(public_config.host, "smtp.public.test");
    assert_eq!(tenant_config.host, "smtp.tenant.test");

    // Removing the tenant row must not reveal the public row through search_path.
    assert!(
        email_repo
            .delete(tenant.organization_id, &tenant.namespace)
            .await
            .unwrap()
    );
    assert!(
        email_repo
            .find_by_organization(tenant.organization_id, &tenant.namespace)
            .await
            .unwrap()
            .is_none()
    );

    org_repo
        .delete_organization(tenant.organization_id)
        .await
        .unwrap();
}

#[tokio::test]
#[serial]
async fn port_must_be_within_the_valid_range() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let email_repo = PgEmailConfigRepository::new(pool.clone());
    let public = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");

    for port in [1, 65535] {
        email_repo
            .upsert(
                new_config(public.organization_id, "smtp.public.test", port),
                "public",
            )
            .await
            .unwrap();
    }
    for port in [0, -1, 65536] {
        assert!(
            email_repo
                .upsert(
                    new_config(public.organization_id, "smtp.public.test", port),
                    "public"
                )
                .await
                .is_err(),
            "port {port} must be rejected by the database"
        );
    }
}

#[tokio::test]
#[serial]
async fn upsert_keeps_a_single_row_per_organization() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let email_repo = PgEmailConfigRepository::new(pool.clone());
    let public = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");

    email_repo
        .upsert(
            new_config(public.organization_id, "smtp.first.test", 587),
            "public",
        )
        .await
        .unwrap();
    email_repo
        .upsert(
            new_config(public.organization_id, "smtp.second.test", 465),
            "public",
        )
        .await
        .unwrap();

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM public.email_config WHERE organization_id = $1")
            .bind(public.organization_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1);

    let stored = email_repo
        .find_by_organization(public.organization_id, "public")
        .await
        .unwrap()
        .expect("profile");
    assert_eq!(stored.host, "smtp.second.test");
    assert_eq!(stored.port, 465);
}

#[tokio::test]
#[serial]
async fn enable_update_secret_and_delete() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let email_repo = PgEmailConfigRepository::new(pool.clone());
    let public = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");

    email_repo
        .upsert(
            new_config(public.organization_id, "smtp.public.test", 587),
            "public",
        )
        .await
        .unwrap();

    assert!(
        email_repo
            .set_enabled(public.organization_id, false, "public")
            .await
            .unwrap()
    );
    assert!(
        !email_repo
            .find_by_organization(public.organization_id, "public")
            .await
            .unwrap()
            .expect("profile")
            .enabled
    );

    assert!(
        email_repo
            .update_secret(public.organization_id, &[9, 9], &[8; 24], 2, "public")
            .await
            .unwrap()
    );
    let stored = email_repo
        .find_by_organization(public.organization_id, "public")
        .await
        .unwrap()
        .expect("profile");
    assert_eq!(stored.password_ciphertext, vec![9, 9]);
    assert_eq!(stored.key_version, 2);

    assert!(
        email_repo
            .delete(public.organization_id, "public")
            .await
            .unwrap()
    );
    assert!(
        !email_repo
            .delete(public.organization_id, "public")
            .await
            .unwrap()
    );
}

#[tokio::test]
#[serial]
async fn a_new_tenant_gets_the_table_from_the_provisioning_script() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let tenant = create_tenant(&org_repo, "email_repo_tenant_b").await;

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.tables
            WHERE table_schema = $1 AND table_name = 'email_config'
        )",
    )
    .bind(&tenant.namespace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(exists, "the tenant schema must already have email_config");

    org_repo
        .delete_organization(tenant.organization_id)
        .await
        .unwrap();
}

#[tokio::test]
#[serial]
async fn provisioning_an_existing_schema_is_idempotent() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let first = create_tenant(&org_repo, "email_repo_tenant_c").await;
    org_repo
        .delete_organization(first.organization_id)
        .await
        .unwrap();

    // The schema outlives the organization row, so a second tenant with the
    // same namespace re-runs the provisioning script against existing tables.
    let second = create_tenant(&org_repo, "email_repo_tenant_c").await;
    let stored = org_repo
        .find_by_id(second.organization_id)
        .await
        .unwrap()
        .expect("second organization must be committed");
    assert_eq!(stored.namespace, "email_repo_tenant_c");

    org_repo
        .delete_organization(second.organization_id)
        .await
        .unwrap();
}

#[tokio::test]
#[serial]
async fn namespace_must_match_the_organization() {
    let pool = setup_test_db().await;
    let org_repo = PgOrganizationRepository::new(pool.clone());
    let email_repo = PgEmailConfigRepository::new(pool.clone());
    let public = org_repo
        .find_by_namespace("public")
        .await
        .unwrap()
        .expect("public organization");

    assert!(
        email_repo
            .upsert(
                new_config(public.organization_id, "smtp.public.test", 587),
                "some_other_namespace"
            )
            .await
            .is_err()
    );
}
