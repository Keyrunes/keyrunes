use clap::{Parser, Subcommand};
use keyrunes::OrganizationRepository;
use keyrunes::UserRepository;
use keyrunes::constants::{DEFAULT_NAMESPACE, SUPERADMIN_GROUP};
use keyrunes::jwt_service::JwtService;
use keyrunes::repository::sqlx_impl::PgUserRepository;
use keyrunes::services::email_cipher::EmailCipher;
use keyrunes::services::email_config_service::{EmailConfigService, EmailProfileInput};
use keyrunes::services::email_service::{EmailService, PasswordResetMailer};
use keyrunes::services::group_service::{CreateGroupRequest, GroupService};
use keyrunes::services::organization_service::{CreateOrganizationRequest, OrganizationService};
use keyrunes::services::user_service::{ForgotPasswordRequest, RegisterRequest, UserService};
use keyrunes::sqlx_impl::{
    PgEmailConfigRepository, PgGroupRepository, PgOrganizationRepository,
    PgPasswordResetRepository, PgSettingsRepository,
};
use keyrunes::user_service::{AdminChangePasswordRequest, SettingsService};
use secrecy::SecretString;
use sqlx::PgPool;
use std::sync::Arc;
use tera::Tera;
use tracing_subscriber::filter::LevelFilter;

#[derive(Parser)]
#[clap(name = "Keyrunes CLI")]
#[clap(version)]
#[clap(about = "Use keyrunes via cli as sysadmin, or developer")]
struct Cli {
    #[clap(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Register User with username, password and email
    Register {
        #[clap(long)]
        organization_id: Option<i64>,
        #[clap(long)]
        email: String,
        #[clap(long)]
        username: String,
        #[clap(long)]
        password: String,
        #[clap(long)]
        first_login: bool,
        #[clap(long, default_value = "public")]
        namespace: String,
        #[clap(long)]
        group: Option<String>,
    },
    /// Create first superadmin user
    CreateSuperadmin {
        #[clap(long)]
        email: String,
        #[clap(long)]
        username: String,
        #[clap(long)]
        password: String,
    },
    /// Login as a user with username, password
    Login {
        #[clap(long)]
        identity: String,
        #[clap(long)]
        password: String,
    },
    /// recover user by generating token
    RecoverUser {
        #[clap(long)]
        username: String,
        #[clap(long)]
        generate_token: bool,
    },
    /// set user password
    SetUserPassword {
        #[clap(long)]
        email: String,

        #[clap(long)]
        set_password: bool,

        #[clap(long)]
        password: String,
    },
    /// Create a new group
    CreateGroup {
        #[clap(long, default_value = "public")]
        namespace: String,
        #[clap(long)]
        name: String,
        #[clap(long)]
        description: Option<String>,
    },
    /// Create a new organization
    CreateOrganization {
        #[clap(long)]
        name: String,
        #[clap(long)]
        description: Option<String>,
    },
    /// List all organizations
    ListOrganizations,
    /// List all groups in a namespace
    ListGroups {
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// List all users in a namespace with their groups
    ListUsers {
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// Assign user to group
    AssignUserToGroup {
        #[clap(long)]
        username: String,
        #[clap(long)]
        group_name: String,
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// Remove user from group
    RemoveUserFromGroup {
        #[clap(long)]
        username: String,
        #[clap(long)]
        group_name: String,
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// Rotate organization secret key
    RotateOrgKey {
        #[clap(long)]
        namespace: String,
    },
    /// Manage the per-organization e-mail configuration stored in the database
    EmailConfig {
        #[clap(subcommand)]
        action: EmailConfigAction,
    },
    /// Run database migrations
    Migrate,
}

#[derive(Subcommand)]
enum EmailConfigAction {
    /// Create or update the profile. The SMTP password is read from stdin,
    /// never from an argument; when omitted on edit the stored secret is kept.
    Set {
        #[clap(long, default_value = "public")]
        namespace: String,
        #[clap(long)]
        host: String,
        #[clap(long)]
        port: u16,
        #[clap(long)]
        username: String,
        #[clap(long)]
        from_email: String,
        #[clap(long)]
        from_name: String,
        /// Read the SMTP password from stdin (a line of text).
        #[clap(long)]
        password_stdin: bool,
        /// Only valid for the public organization.
        #[clap(long)]
        allow_tenant_use: bool,
        /// Base URL used to build the reset link for this organization.
        #[clap(long)]
        reset_base_url: Option<String>,
        /// Store the profile disabled instead of enabled.
        #[clap(long)]
        disabled: bool,
    },
    /// Show the stored profile with the secret masked.
    Show {
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// Disable the profile of an organization.
    Disable {
        #[clap(long, default_value = "public")]
        namespace: String,
    },
    /// Replace the SMTP password, re-encrypting it with the active key.
    RotateSecret {
        #[clap(long, default_value = "public")]
        namespace: String,
        #[clap(long)]
        password_stdin: bool,
    },
    /// Re-encrypt the stored secret with the active encryption key version.
    RotateKey {
        #[clap(long, default_value = "public")]
        namespace: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_max_level(LevelFilter::INFO)
        .init();

    let cli = Cli::parse();

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:password@localhost:5432/keyrunes".into());

    let pool = PgPool::connect(&database_url).await?;

    let user_repo = Arc::new(PgUserRepository::new(pool.clone()));
    let group_repo = Arc::new(PgGroupRepository::new(pool.clone()));
    let org_repo = Arc::new(PgOrganizationRepository::new(pool.clone()));
    let password_reset_repo = Arc::new(PgPasswordResetRepository::new(pool.clone()));

    let jwt_secret = std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "your-super-secret-jwt-key-change-in-production".into());

    let _tera = Arc::new({
        let mut tera = Tera::new();
        tera.load_from_glob("templates/**/*")
            .expect("Failed to load templates");
        tera
    });

    let jwt_service = Arc::new(JwtService::new(&jwt_secret));
    let settings_repo = Arc::new(PgSettingsRepository::new(pool.clone()));
    let settings_service = Arc::new(SettingsService::new(settings_repo.clone()));

    let email_config_repo = Arc::new(PgEmailConfigRepository::new(pool.clone()));
    let email_config_service: Option<Arc<EmailConfigService>> = match EmailCipher::from_env() {
        Ok(Some(cipher)) => Some(Arc::new(EmailConfigService::new(
            email_config_repo.clone(),
            org_repo.clone(),
            settings_repo.clone(),
            Arc::new(cipher),
        ))),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!("Email configuration unavailable: {}", e);
            None
        }
    };
    let mailer: Option<Arc<dyn PasswordResetMailer>> =
        email_config_service.as_ref().map(|config_service| {
            Arc::new(EmailService::new(
                config_service.clone(),
                Arc::new((*_tera).clone()),
            )) as Arc<dyn PasswordResetMailer>
        });

    let service = Arc::new(UserService::new(
        user_repo,
        Arc::clone(&group_repo),
        org_repo.clone(),
        password_reset_repo.clone(),
        jwt_service.clone(),
        settings_service,
        mailer.clone(),
    ));

    match cli.command {
        Commands::Register {
            organization_id,
            email,
            username,
            password,
            first_login,
            namespace,
            group,
        } => {
            let req = RegisterRequest {
                organization_id,
                email,
                username,
                password,
                first_login: Some(first_login),
                group,
            };
            match service.register(req, &namespace).await {
                Ok(u) => println!(
                    "Created user {} (external_id={}) in namespace '{}'",
                    u.user.user_id, u.user.external_id, namespace
                ),
                Err(e) => eprintln!("Error registering user: {}", e),
            }
        }
        Commands::CreateSuperadmin {
            email,
            username,
            password,
        } => {
            let req = RegisterRequest {
                organization_id: Some(1),
                email: email.clone(),
                username: username.clone(),
                password,
                first_login: Some(false),
                group: None,
            };

            match service.register(req, DEFAULT_NAMESPACE).await {
                Ok(u) => {
                    tracing::info!("Created user {} (id={})", u.user.username, u.user.user_id);

                    tracing::info!("   User ID: {}", u.user.user_id);
                    tracing::info!("   Group: superadmin");

                    let group_service = GroupService::new(group_repo.clone());
                    match group_service
                        .get_group_by_name(SUPERADMIN_GROUP, 1, DEFAULT_NAMESPACE)
                        .await
                    {
                        Ok(Some(group)) => {
                            match group_service
                                .assign_user_to_group(
                                    u.user.user_id,
                                    group.group_id,
                                    None,
                                    DEFAULT_NAMESPACE,
                                )
                                .await
                            {
                                Ok(_) => {
                                    tracing::info!("✅ Superadmin user created successfully!");
                                    tracing::info!("   Email: {}", email);
                                    tracing::info!("   Username: {}", username);
                                    tracing::info!("   User ID: {}", u.user.user_id);
                                    tracing::info!("   Group: superadmin");
                                }
                                Err(e) => {
                                    eprintln!("Error assigning user to superadmin group: {}", e)
                                }
                            }
                        }
                        Ok(None) => {
                            eprintln!("Error: superadmin group not found. Run migrations first.")
                        }
                        Err(e) => eprintln!("Error finding superadmin group: {}", e),
                    }
                }
                Err(e) => eprintln!("Error creating user: {}", e),
            }
        }
        Commands::Login { identity, password } => {
            match service.login(identity, password, DEFAULT_NAMESPACE).await {
                Ok(u) => println!("Login successful! Welcome {}", u.user.username),
                Err(e) => eprintln!("Login failed: {}", e),
            }
        }
        Commands::RecoverUser {
            username,
            generate_token: _,
        } => {
            let res = service
                .find_user_by_username(&username, DEFAULT_NAMESPACE)
                .await;

            if res.is_none() {
                return Err(anyhow::anyhow!("User {} not found", username));
            }

            let user = res.unwrap();

            // Reuse the exact server flow: resolve the origin's profile and
            // reset URL from the database, deliver the e-mail and never print
            // the token or the link.
            match service
                .forgot_password(
                    ForgotPasswordRequest { email: user.email },
                    DEFAULT_NAMESPACE,
                )
                .await
            {
                Ok(_) => tracing::info!("Password reset e-mail sent"),
                Err(e) => eprintln!("Password reset failed: {}", e),
            }
        }
        Commands::SetUserPassword {
            email,
            set_password: _set_password,
            password,
        } => {
            let user = service.find_user_by_email(&email, DEFAULT_NAMESPACE).await;

            if user.is_none() {
                return Err(anyhow::anyhow!("User with email {} not found", email));
            }

            let user = user.unwrap();
            let change_password_request = AdminChangePasswordRequest {
                user_id: user.user_id,
                new_password: password.to_string(),
            };

            service
                .update_password(change_password_request, DEFAULT_NAMESPACE)
                .await?;

            tracing::info!("Updated password successfully for {}", user.username);
        }
        Commands::CreateGroup {
            namespace,
            name,
            description,
        } => {
            let org_service = OrganizationService::new(org_repo.clone(), group_repo.clone());
            match org_service.list_organizations().await {
                Ok(orgs) => {
                    if let Some(org) = orgs.iter().find(|o| o.namespace == namespace) {
                        let group_service = GroupService::new(group_repo.clone());
                        let req = CreateGroupRequest {
                            organization_id: org.organization_id,
                            name: name.clone(),
                            description,
                        };

                        match group_service.create_group(req, &namespace).await {
                            Ok(group) => {
                                tracing::info!(
                                    "✅ Group created successfully in namespace '{}'!",
                                    namespace
                                );
                                tracing::info!("   Name: {}", group.name);
                                tracing::info!("   Group ID: {}", group.group_id);
                                tracing::info!("   External ID: {}", group.external_id);
                            }
                            Err(e) => eprintln!("Error creating group: {}", e),
                        }
                    } else {
                        eprintln!(
                            "Error: No organization found with namespace '{}'",
                            namespace
                        );
                    }
                }
                Err(e) => eprintln!("Error finding organization: {}", e),
            }
        }
        Commands::ListGroups { namespace } => {
            let org_service = OrganizationService::new(org_repo.clone(), group_repo.clone());
            match org_service.list_organizations().await {
                Ok(orgs) => {
                    if let Some(org) = orgs.iter().find(|o| o.namespace == namespace) {
                        let group_service = GroupService::new(group_repo.clone());
                        match group_service
                            .list_groups(org.organization_id, &namespace)
                            .await
                        {
                            Ok(groups) => {
                                tracing::info!("📋 Groups in namespace '{}':", namespace);
                                for group in groups {
                                    tracing::info!(
                                        "  • {} (ID: {}) - {}",
                                        group.name,
                                        group.group_id,
                                        group
                                            .description
                                            .unwrap_or_else(|| "No description".to_string())
                                    );
                                }
                            }
                            Err(e) => eprintln!("Error listing groups: {}", e),
                        }
                    } else {
                        eprintln!(
                            "Error: No organization found with namespace '{}'",
                            namespace
                        );
                    }
                }
                Err(e) => eprintln!("Error finding organization: {}", e),
            }
        }
        Commands::ListUsers { namespace } => match org_repo.list_organizations().await {
            Ok(orgs) => {
                if let Some(org) = orgs.iter().find(|o| o.namespace == namespace) {
                    tracing::info!(
                        "👥 Users in namespace '{}' (Organization: {}):",
                        namespace,
                        org.name
                    );
                    tracing::info!(
                        "Note: Full user listing requires database query. Use admin panel or direct SQL query."
                    );
                    tracing::info!(
                        "Suggested query: SELECT u.username, u.email, array_agg(g.name) as groups FROM users u LEFT JOIN user_groups ug ON u.user_id = ug.user_id LEFT JOIN groups g ON ug.group_id = g.group_id WHERE u.organization_id = {} GROUP BY u.user_id, u.username, u.email;",
                        org.organization_id
                    );
                } else {
                    eprintln!(
                        "Error: No organization found with namespace '{}'",
                        namespace
                    );
                }
            }
            Err(e) => eprintln!("Error finding organization: {}", e),
        },
        Commands::AssignUserToGroup {
            username,
            group_name,
            namespace,
        } => {
            match service
                .user_repo
                .find_by_username(&username, &namespace)
                .await
            {
                Ok(Some(user)) => {
                    let organization_id = user.organization_id;
                    let group_service = GroupService::new(group_repo.clone());

                    match group_service
                        .get_group_by_name(&group_name, organization_id, &namespace)
                        .await
                    {
                        Ok(Some(group)) => {
                            match group_service
                                .assign_user_to_group(
                                    user.user_id,
                                    group.group_id,
                                    None,
                                    &namespace,
                                )
                                .await
                            {
                                Ok(_) => {
                                    tracing::info!(
                                        "User '{}' assigned to group '{}' in namespace '{}' successfully!",
                                        username,
                                        group_name,
                                        namespace
                                    );
                                }
                                Err(e) => eprintln!("Error assigning user to group: {}", e),
                            }
                        }
                        Ok(None) => eprintln!(
                            "Error: Group '{}' not found in namespace '{}'",
                            group_name, namespace
                        ),
                        Err(e) => eprintln!("Error finding group: {}", e),
                    }
                }
                Ok(None) => eprintln!(
                    "Error: User '{}' not found in namespace '{}'",
                    username, namespace
                ),
                Err(e) => eprintln!("Error finding user: {}", e),
            }
        }
        Commands::RemoveUserFromGroup {
            username,
            group_name,
            namespace,
        } => {
            match service
                .user_repo
                .find_by_username(&username, &namespace)
                .await
            {
                Ok(Some(user)) => {
                    let organization_id = user.organization_id;
                    let group_service = GroupService::new(group_repo.clone());

                    match group_service
                        .get_group_by_name(&group_name, organization_id, &namespace)
                        .await
                    {
                        Ok(Some(group)) => {
                            match group_service
                                .remove_user_from_group(user.user_id, group.group_id, &namespace)
                                .await
                            {
                                Ok(_) => {
                                    tracing::info!(
                                        "User '{}' removed from group '{}' in namespace '{}' successfully!",
                                        username,
                                        group_name,
                                        namespace
                                    );
                                }
                                Err(e) => eprintln!("Error removing user from group: {}", e),
                            }
                        }
                        Ok(None) => eprintln!(
                            "Error: Group '{}' not found in namespace '{}'",
                            group_name, namespace
                        ),
                        Err(e) => eprintln!("Error finding group: {}", e),
                    }
                }
                Ok(None) => eprintln!(
                    "Error: User '{}' not found in namespace '{}'",
                    username, namespace
                ),
                Err(e) => eprintln!("Error finding user: {}", e),
            }
        }
        Commands::CreateOrganization { name, description } => {
            let org_service = OrganizationService::new(org_repo.clone(), group_repo.clone());
            let req = CreateOrganizationRequest {
                name: name.clone(),
                description: description.clone(),
                namespace: name.to_lowercase().replace(' ', "_"),
                base_url: None,
            };

            match org_service.create_organization(req).await {
                Ok(org) => {
                    tracing::info!("✅ Organization created successfully!");
                    tracing::info!("   Name: {}", org.name);
                    tracing::info!("   ID: {}", org.organization_id);
                    tracing::info!("   External ID: {}", org.external_id);
                    tracing::info!("   Secret Key: {}", org.secret_key);
                }
                Err(e) => eprintln!("Error creating organization: {}", e),
            }
        }
        Commands::ListOrganizations => {
            let org_service = OrganizationService::new(org_repo.clone(), group_repo.clone());
            match org_service.list_organizations().await {
                Ok(orgs) => {
                    tracing::info!("📋 Organizations:");
                    for org in orgs {
                        tracing::info!(
                            "  • {} (ID: {}, Namespace: {}) - {}",
                            org.name,
                            org.organization_id,
                            org.namespace,
                            org.description
                                .unwrap_or_else(|| "No description".to_string())
                        );
                    }
                }
                Err(e) => eprintln!("Error listing organizations: {}", e),
            }
        }
        Commands::RotateOrgKey { namespace } => {
            let org_service = OrganizationService::new(org_repo.clone(), group_repo.clone());
            match org_service.list_organizations().await {
                Ok(orgs) => {
                    if let Some(org) = orgs.iter().find(|o| o.namespace == namespace) {
                        match org_service.rotate_org_key(org.organization_id).await {
                            Ok(new_key) => {
                                tracing::info!("✅ Organization key rotated successfully!");
                                tracing::info!(
                                    "   Organization: {} (Namespace: {})",
                                    org.name,
                                    namespace
                                );
                                tracing::info!("   New Secret Key: {}", new_key);
                            }
                            Err(e) => eprintln!("Error rotating organization key: {}", e),
                        }
                    } else {
                        eprintln!(
                            "Error: No organization found with namespace '{}'",
                            namespace
                        );
                    }
                }
                Err(e) => eprintln!("Error finding organization: {}", e),
            }
        }
        Commands::EmailConfig { action } => {
            let config_service = require_email_config_service(email_config_service.as_ref())?;
            run_email_config(action, &config_service).await?;
        }
        Commands::Migrate => {
            tracing::info!("🏃 Running migrations...");
            match sqlx::migrate!("./migrations").run(&pool).await {
                Ok(_) => tracing::info!("✅ Migrations completed successfully!"),
                Err(e) => {
                    eprintln!("❌ Migration failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
    }

    Ok(())
}

/// Email administration requires both database access and the encryption key
/// file, so the CLI process itself is the authorized operator boundary.
fn require_email_config_service(
    service: Option<&Arc<EmailConfigService>>,
) -> anyhow::Result<Arc<EmailConfigService>> {
    service.cloned().ok_or_else(|| {
        anyhow::anyhow!(
            "email configuration is unavailable: set KEYRUNES_EMAIL_KEY_FILE to a protected key file"
        )
    })
}

/// Read the SMTP password from stdin. It is never accepted as a CLI argument,
/// so it cannot leak through the process list or shell history.
fn read_secret_from_stdin() -> anyhow::Result<SecretString> {
    use std::io::{BufRead, Write};

    eprint!("SMTP password (read from stdin): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let secret = line.trim_end_matches(['\r', '\n']).to_string();
    if secret.is_empty() {
        return Err(anyhow::anyhow!("the SMTP password must not be empty"));
    }
    Ok(SecretString::from(secret))
}

async fn run_email_config(
    action: EmailConfigAction,
    service: &EmailConfigService,
) -> anyhow::Result<()> {
    match action {
        EmailConfigAction::Set {
            namespace,
            host,
            port,
            username,
            from_email,
            from_name,
            password_stdin,
            allow_tenant_use,
            reset_base_url,
            disabled,
        } => {
            let password = if password_stdin {
                Some(read_secret_from_stdin()?)
            } else {
                None
            };
            let masked = service
                .set_profile(
                    &namespace,
                    EmailProfileInput {
                        enabled: !disabled,
                        host,
                        port,
                        username,
                        password,
                        from_email,
                        from_name,
                        allow_tenant_use,
                        reset_base_url,
                    },
                )
                .await?;
            println!(
                "Saved e-mail profile for organization {} (enabled={}, secret={})",
                masked.organization_id,
                masked.enabled,
                if masked.has_password {
                    "stored"
                } else {
                    "unchanged"
                }
            );
        }
        EmailConfigAction::Show { namespace } => match service.show(&namespace).await? {
            Some(masked) => {
                println!("organization_id: {}", masked.organization_id);
                println!("enabled: {}", masked.enabled);
                println!("host: {}", masked.host);
                println!("port: {}", masked.port);
                println!("username: {}", masked.username);
                println!(
                    "password: {}",
                    if masked.has_password {
                        "********"
                    } else {
                        "not set"
                    }
                );
                println!("from_email: {}", masked.from_email);
                println!("from_name: {}", masked.from_name);
                println!("allow_tenant_use: {}", masked.allow_tenant_use);
                println!(
                    "reset_base_url: {}",
                    masked
                        .reset_base_url
                        .as_deref()
                        .unwrap_or("<from organization/settings>")
                );
                println!("key_version: {}", masked.key_version);
            }
            None => println!("No e-mail profile stored for namespace '{}'", namespace),
        },
        EmailConfigAction::Disable { namespace } => {
            service.disable(&namespace).await?;
            println!("E-mail profile disabled for namespace '{}'", namespace);
        }
        EmailConfigAction::RotateSecret {
            namespace,
            password_stdin,
        } => {
            if !password_stdin {
                return Err(anyhow::anyhow!(
                    "pass --password-stdin to provide the new SMTP password"
                ));
            }
            let password = read_secret_from_stdin()?;
            service.rotate_secret(&namespace, password).await?;
            println!("SMTP password replaced for namespace '{}'", namespace);
        }
        EmailConfigAction::RotateKey { namespace } => {
            service.rotate_encryption_key(&namespace).await?;
            println!(
                "Stored secret re-encrypted with the active key for namespace '{}'",
                namespace
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyrunes::repository::{
        CreateSettings, Group, NewOrganization, NewPasswordResetToken, Organization,
        OrganizationRepository, PasswordResetRepository, PasswordResetToken, Settings,
        SettingsRepository, User, UserRepository,
    };
    use keyrunes::services::user_service::{SettingsService, UserService};
    use serial_test::serial;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    type Store<T> = Arc<Mutex<Vec<T>>>;
    type UserStore = Store<User>;

    async fn setup_cli_test_db() -> (PgPool, String) {
        dotenvy::dotenv().ok();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            std::env::var("DATABASE_URL")
                .unwrap_or("postgres://postgres:password@localhost:5432/keyrunes".to_string())
        });
        let pool = PgPool::connect(&db_url)
            .await
            .expect("Failed to connect to DB");

        sqlx::migrate!()
            .run(&pool)
            .await
            .expect("Failed to migrate");

        sqlx::query("TRUNCATE TABLE organizations, users, groups, user_groups, settings, password_reset_tokens CASCADE")
            .execute(&pool)
            .await
            .expect("Failed to truncate tables");

        sqlx::query("INSERT INTO organizations (organization_id, name, external_id, secret_key, description, namespace, base_url, created_at, updated_at) VALUES (1, 'Default Org', $1, $2, 'Default', 'public', NULL, NOW(), NOW()) ON CONFLICT (organization_id) DO NOTHING")
             .bind(Uuid::new_v4())
             .bind(Uuid::new_v4())
             .execute(&pool).await.expect("Failed to seed org");

        sqlx::query("INSERT INTO groups (group_id, organization_id, name, description, external_id, created_at, updated_at) VALUES (1, 1, 'superadmin', 'Super Admin', $1, NOW(), NOW()) ON CONFLICT (group_id) DO NOTHING")
             .bind(Uuid::new_v4())
             .execute(&pool).await.expect("Failed to seed group");

        sqlx::query("INSERT INTO users (user_id, organization_id, email, username, password_hash, first_login, external_id, created_at, updated_at) VALUES (1, 1, 'admin@example.com', 'admin', '$argon2id$v=19$m=19456,t=2,p=1$dummy$dummyhash', false, $1, NOW(), NOW()) ON CONFLICT (user_id) DO NOTHING")
             .bind(Uuid::new_v4())
             .execute(&pool).await.expect("Failed to seed user");

        sqlx::query("INSERT INTO user_groups (user_id, group_id, assigned_at) VALUES (1, 1, NOW()) ON CONFLICT (user_id, group_id) DO NOTHING")
             .execute(&pool).await.expect("Failed to assign group");

        (pool, db_url)
    }

    const USERNAME: &str = "admin";
    const EMAIL: &str = "admin@example.com";
    const PASSWORD: &str = "Admin123";

    struct MockUserRepo {
        users: UserStore,
    }

    impl MockUserRepo {
        fn new() -> Self {
            let users = Arc::new(Mutex::new(Vec::new()));
            users.lock().unwrap().push(User {
                user_id: 1,
                external_id: Uuid::new_v4(),
                organization_id: 1,
                email: EMAIL.to_string(),
                username: USERNAME.to_string(),
                password_hash: "$argon2id$v=19$m=19456,t=2,p=1$test$test".to_string(),
                first_login: false,
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            });
            Self { users }
        }
    }

    #[async_trait::async_trait]
    impl UserRepository for MockUserRepo {
        async fn insert_user(
            &self,
            _user: keyrunes::NewUser,
            _namespace: &str,
        ) -> anyhow::Result<User> {
            unimplemented!()
        }
        async fn find_by_email(
            &self,
            email: &str,
            _namespace: &str,
        ) -> anyhow::Result<Option<User>> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.email == email)
                .cloned())
        }
        async fn find_by_username(
            &self,
            username: &str,
            _namespace: &str,
        ) -> anyhow::Result<Option<User>> {
            Ok(self
                .users
                .lock()
                .unwrap()
                .iter()
                .find(|u| u.username == username)
                .cloned())
        }
        async fn find_by_id(&self, _id: i64, _namespace: &str) -> anyhow::Result<Option<User>> {
            unimplemented!()
        }
        async fn update_user_password(
            &self,
            user_id: i64,
            password_hash: &str,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            let mut users = self.users.lock().unwrap();
            if let Some(user) = users.iter_mut().find(|u| u.user_id == user_id) {
                user.password_hash = password_hash.to_string();
            }
            Ok(())
        }
        async fn update_user_profile(
            &self,
            user_id: i64,
            email: &str,
            username: &str,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            let mut users = self.users.lock().unwrap();
            if let Some(user) = users.iter_mut().find(|u| u.user_id == user_id) {
                user.email = email.to_string();
                user.username = username.to_string();
            }
            Ok(())
        }
        async fn set_first_login(
            &self,
            _user_id: i64,
            _first_login: bool,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get_user_groups(
            &self,
            _user_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Vec<Group>> {
            Ok(vec![])
        }
        async fn get_user_policies(
            &self,
            _user_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Vec<keyrunes::repository::Policy>> {
            Ok(vec![])
        }
        async fn get_user_all_policies(
            &self,
            _user_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Vec<keyrunes::repository::Policy>> {
            Ok(vec![])
        }

        async fn count_users(&self, _namespace: &str) -> anyhow::Result<i64> {
            Ok(0)
        }

        async fn delete_user(&self, _user_id: i64, _namespace: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct MockGroupRepo;

    #[async_trait::async_trait]
    impl keyrunes::repository::GroupRepository for MockGroupRepo {
        async fn insert_group(
            &self,
            _group: keyrunes::NewGroup,
            _namespace: &str,
        ) -> anyhow::Result<Group> {
            unimplemented!()
        }
        async fn find_by_name(
            &self,
            _name: &str,
            _organization_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Option<Group>> {
            Ok(None)
        }
        async fn find_by_id(&self, _id: i64, _namespace: &str) -> anyhow::Result<Option<Group>> {
            unimplemented!()
        }
        async fn list_groups(
            &self,
            _organization_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Vec<Group>> {
            Ok(vec![])
        }
        async fn assign_user_to_group(
            &self,
            _user_id: i64,
            _group_id: i64,
            _assigned_by: Option<i64>,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn remove_user_from_group(
            &self,
            _user_id: i64,
            _group_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            unimplemented!()
        }
        async fn get_group_policies(
            &self,
            _group_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<Vec<keyrunes::repository::Policy>> {
            Ok(vec![])
        }
    }

    struct MockPasswordResetRepo;

    #[async_trait::async_trait]
    impl PasswordResetRepository for MockPasswordResetRepo {
        async fn create_reset_token(
            &self,
            token: NewPasswordResetToken,
            _namespace: &str,
        ) -> anyhow::Result<PasswordResetToken> {
            Ok(PasswordResetToken {
                token_id: 1,
                user_id: token.user_id,
                token: token.token,
                expires_at: token.expires_at,
                used_at: None,
                created_at: chrono::Utc::now(),
            })
        }
        async fn reset_password_atomic(
            &self,
            _password_hash: &str,
            _token: &str,
            _namespace: &str,
        ) -> anyhow::Result<Option<i64>> {
            Ok(None)
        }
        async fn invalidate_user_tokens(
            &self,
            _user_id: i64,
            _namespace: &str,
        ) -> anyhow::Result<u64> {
            Ok(0)
        }
        async fn cleanup_expired_tokens(&self, _namespace: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn cleanup_expired_tokens_all(&self) -> anyhow::Result<u64> {
            Ok(0)
        }
        async fn delete_reset_token(&self, _token: &str, _namespace: &str) -> anyhow::Result<u64> {
            Ok(0)
        }
    }

    struct MockSettingsRepo;

    #[async_trait::async_trait]
    impl SettingsRepository for MockSettingsRepo {
        async fn create_settings(
            &self,
            _settings: CreateSettings,
            _namespace: &str,
        ) -> anyhow::Result<Option<CreateSettings>> {
            Ok(None)
        }
        async fn get_settings_by_key(
            &self,
            key: &str,
            _namespace: &str,
        ) -> anyhow::Result<Option<Settings>> {
            if key == "BASE_URL" {
                Ok(Some(Settings {
                    settings_id: 1,
                    organization_id: Some(1),
                    key: "BASE_URL".to_string(),
                    value: "http://localhost:3000".to_string(),
                    description: Some("Base URL".to_string()),
                    created_at: chrono::Utc::now(),
                    updated_at: chrono::Utc::now(),
                }))
            } else {
                Ok(None)
            }
        }
        async fn get_setting_by_key_and_org(
            &self,
            key: &str,
            _organization_id: Option<i64>,
            _namespace: &str,
        ) -> anyhow::Result<Option<Settings>> {
            self.get_settings_by_key(key, DEFAULT_NAMESPACE).await
        }
        async fn get_all_settings(&self, _namespace: &str) -> anyhow::Result<Vec<Settings>> {
            Ok(vec![Settings {
                settings_id: 1,
                organization_id: Some(1),
                key: "BASE_URL".to_string(),
                value: "http://localhost:3000".to_string(),
                description: Some("Base URL".to_string()),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            }])
        }
        async fn update_settings_by_key(
            &self,
            _key: &str,
            _value: &str,
            _namespace: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        async fn delete_settings_by_key(&self, _key: &str, _namespace: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct MockOrganizationRepo;

    #[async_trait::async_trait]
    impl OrganizationRepository for MockOrganizationRepo {
        async fn find_by_name(&self, _name: &str) -> anyhow::Result<Option<Organization>> {
            Ok(Some(Organization {
                organization_id: 1,
                external_id: Uuid::new_v4(),
                name: "Default".to_string(),
                secret_key: Uuid::new_v4(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
                description: None,
                base_url: None,
                namespace: DEFAULT_NAMESPACE.to_string(),
            }))
        }
        async fn find_by_id(&self, _organization_id: i64) -> anyhow::Result<Option<Organization>> {
            Ok(None)
        }
        async fn find_by_namespace(&self, namespace: &str) -> anyhow::Result<Option<Organization>> {
            Ok(Some(Organization {
                organization_id: 1,
                external_id: Uuid::new_v4(),
                name: "Default".to_string(),
                secret_key: Uuid::new_v4(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
                description: None,
                base_url: None,
                namespace: namespace.to_string(),
            }))
        }
        async fn insert_organization(
            &self,
            _new_org: NewOrganization,
        ) -> anyhow::Result<Organization> {
            unimplemented!()
        }
        async fn list_organizations(&self) -> anyhow::Result<Vec<Organization>> {
            Ok(Vec::new())
        }
        async fn find_by_secret_key(
            &self,
            _secret_key: Uuid,
        ) -> anyhow::Result<Option<Organization>> {
            Ok(None)
        }
        async fn rotate_secret_key(&self, _organization_id: i64) -> anyhow::Result<Uuid> {
            Ok(Uuid::new_v4())
        }
        async fn delete_organization(&self, _organization_id: i64) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_update_password_with_valid_email() {
        let user_repo = Arc::new(MockUserRepo::new());
        let group_repo = Arc::new(MockGroupRepo);
        let password_reset_repo = Arc::new(MockPasswordResetRepo);
        let jwt_service = Arc::new(keyrunes::services::jwt_service::JwtService::new(
            "test_secret",
        ));
        let settings_repo = Arc::new(MockSettingsRepo);
        let settings_service = Arc::new(SettingsService::new(settings_repo));
        let _org_repo = Arc::new(MockOrganizationRepo);

        let service = UserService::new(
            user_repo.clone(),
            group_repo,
            Arc::new(MockOrganizationRepo),
            password_reset_repo,
            jwt_service,
            settings_service,
            None,
        );

        let user = service.find_user_by_email(EMAIL, DEFAULT_NAMESPACE).await;

        assert!(user.is_some());

        let user = user.unwrap();
        let request = AdminChangePasswordRequest {
            user_id: user.user_id,
            new_password: "NewPassword123".to_string(),
        };

        let result = service.update_password(request, DEFAULT_NAMESPACE).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_update_password_with_invalid_email() {
        let user_repo = Arc::new(MockUserRepo::new());
        let group_repo = Arc::new(MockGroupRepo);
        let password_reset_repo = Arc::new(MockPasswordResetRepo);
        let jwt_service = Arc::new(keyrunes::services::jwt_service::JwtService::new(
            "test_secret",
        ));
        let settings_repo = Arc::new(MockSettingsRepo);
        let settings_service = Arc::new(SettingsService::new(settings_repo));
        let _org_repo = Arc::new(MockOrganizationRepo);

        let service = UserService::new(
            user_repo,
            group_repo,
            Arc::new(MockOrganizationRepo),
            password_reset_repo,
            jwt_service,
            settings_service,
            None,
        );

        let user = service
            .find_user_by_email("nonexistent@example.com", DEFAULT_NAMESPACE)
            .await;

        assert!(user.is_none());
    }

    #[tokio::test]
    async fn test_recover_user_with_valid_username() {
        let user_repo = Arc::new(MockUserRepo::new());
        let group_repo = Arc::new(MockGroupRepo);
        let password_reset_repo = Arc::new(MockPasswordResetRepo);
        let jwt_service = Arc::new(keyrunes::services::jwt_service::JwtService::new(
            "0123456789ABCDEF0123456789ABCDEF",
        ));
        let settings_repo = Arc::new(MockSettingsRepo);
        let settings_service = Arc::new(SettingsService::new(settings_repo));
        let _org_repo = Arc::new(MockOrganizationRepo);

        let service = UserService::new(
            user_repo,
            group_repo,
            Arc::new(MockOrganizationRepo),
            password_reset_repo,
            jwt_service.clone(),
            settings_service.clone(),
            None,
        );

        let user = service
            .find_user_by_username(USERNAME, DEFAULT_NAMESPACE)
            .await;

        assert!(user.is_some());

        let user = user.unwrap();
        assert_eq!(user.username, USERNAME);

        let groups = service
            .get_user_group_names(user.user_id, DEFAULT_NAMESPACE)
            .await
            .unwrap();
        let token = jwt_service
            .generate_token(
                user.user_id,
                &user.username,
                &user.email,
                groups,
                DEFAULT_NAMESPACE,
                user.organization_id,
            )
            .unwrap();

        assert!(!token.is_empty());

        let new_token = NewPasswordResetToken {
            user_id: user.user_id,
            token: token.clone(),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(3600),
        };

        let result = service
            .password_reset_repo
            .create_reset_token(new_token, DEFAULT_NAMESPACE)
            .await;

        assert!(result.is_ok());

        let settings = settings_service
            .get_all_settings(DEFAULT_NAMESPACE)
            .await
            .unwrap();

        assert!(!settings.is_empty());
        assert_eq!(settings[0].key, "BASE_URL");
    }

    #[tokio::test]
    async fn test_recover_user_with_invalid_username() {
        let user_repo = Arc::new(MockUserRepo::new());
        let group_repo = Arc::new(MockGroupRepo);
        let password_reset_repo = Arc::new(MockPasswordResetRepo);
        let jwt_service = Arc::new(keyrunes::services::jwt_service::JwtService::new(
            "test_secret",
        ));
        let settings_repo = Arc::new(MockSettingsRepo);
        let settings_service = Arc::new(SettingsService::new(settings_repo));
        let _org_repo = Arc::new(MockOrganizationRepo);

        let service = UserService::new(
            user_repo,
            group_repo,
            Arc::new(MockOrganizationRepo),
            password_reset_repo,
            jwt_service,
            settings_service,
            None,
        );

        let user = service
            .find_user_by_username("nonexistent", DEFAULT_NAMESPACE)
            .await;

        assert!(user.is_none());
    }

    #[tokio::test]
    #[serial]
    async fn test_admin_changes_user_password_successfully() {
        setup_cli_test_db().await;
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            std::env::var("DATABASE_URL")
                .unwrap_or("postgres://postgres:password@localhost:5432/keyrunes".to_string())
        });

        let output = Command::new("./target/debug/cli")
            .env("DATABASE_URL", &db_url)
            .args([
                "set-user-password",
                "--email",
                EMAIL,
                "--set-password",
                "--password",
                PASSWORD,
            ])
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8(output.stdout).unwrap();

        assert!(output.status.success());
        assert!(stdout.contains("Updated password successfully"));
    }

    #[tokio::test]
    #[serial]
    async fn test_admin_changes_user_password_unsuccessfully() {
        setup_cli_test_db().await;
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            std::env::var("DATABASE_URL")
                .unwrap_or("postgres://postgres:password@localhost:5432/keyrunes".to_string())
        });

        let err = &EMAIL[9..];
        let output = Command::new("./target/debug/cli")
            .env("DATABASE_URL", &db_url)
            .args([
                "set-user-password",
                "--email",
                err,
                "--set-password",
                "--password",
                PASSWORD,
            ])
            .output()
            .expect("Failed to execute command");

        let stderr = String::from_utf8(output.stderr).unwrap();

        assert!(!output.status.success());
        assert!(stderr.contains(format!("Error: User with email {} not found", err).as_str()));
    }

    #[tokio::test]
    #[serial]
    async fn test_recover_user_never_prints_reset_link() {
        setup_cli_test_db().await;
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            std::env::var("DATABASE_URL")
                .unwrap_or("postgres://postgres:password@localhost:5432/keyrunes".to_string())
        });

        let output = Command::new("./target/debug/cli")
            .env("DATABASE_URL", &db_url)
            .args(["recover-user", "--username", USERNAME, "--generate-token"])
            .output()
            .expect("Failed to execute command");

        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();

        assert!(output.status.success());
        // The token and the reset link must never reach stdout/stderr.
        assert!(!stdout.contains("http://localhost:3000"));
        assert!(!stdout.contains("token="));
        assert!(!stderr.contains("token="));
        assert!(!stdout.contains("reset-password?"));
        assert!(!stderr.contains("reset-password?"));
    }

    #[tokio::test]
    #[serial]
    async fn test_recover_user_with_url_unsuccessfully() {
        setup_cli_test_db().await;
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            std::env::var("DATABASE_URL")
                .unwrap_or("postgres://postgres:password@localhost:5432/keyrunes".to_string())
        });

        let err = &USERNAME[3..];
        let output = Command::new("./target/debug/cli")
            .env("DATABASE_URL", &db_url)
            .args(["recover-user", "--username", err, "--generate-token"])
            .output()
            .expect("Failed to execute command");

        let stderr = String::from_utf8(output.stderr).unwrap();

        assert!(!output.status.success());
        assert!(stderr.contains(format!("User {} not found", err).as_str()));
    }

    #[test]
    fn email_config_port_must_fit_in_u16() {
        let base = [
            "cli",
            "email-config",
            "set",
            "--host",
            "smtp.example.com",
            "--username",
            "smtp-user",
            "--from-email",
            "sender@example.com",
            "--from-name",
            "Keyrunes",
            "--port",
        ];
        let mut valid = base.to_vec();
        valid.push("65535");
        assert!(Cli::try_parse_from(valid).is_ok());

        let mut too_large = base.to_vec();
        too_large.push("65536");
        assert!(Cli::try_parse_from(too_large).is_err());
    }

    #[test]
    fn email_config_commands_require_the_encryption_key() {
        let error = match require_email_config_service(None) {
            Ok(_) => panic!("expected an error without the encryption key"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("KEYRUNES_EMAIL_KEY_FILE"));
    }

    #[tokio::test]
    #[serial]
    async fn email_config_reads_only_the_database_not_the_environment() {
        use keyrunes::repository::EmailConfigRepository;
        use std::os::unix::fs::PermissionsExt;

        let (pool, db_url) = setup_cli_test_db().await;
        let cipher = EmailCipher::from_keys(std::collections::BTreeMap::from([(1, [3u8; 32])]))
            .expect("cipher");
        let secret = cipher.encrypt(b"db-secret", 1).expect("encrypt");
        PgEmailConfigRepository::new(pool.clone())
            .upsert(
                keyrunes::repository::NewEmailConfig {
                    organization_id: 1,
                    enabled: true,
                    host: "smtp.db.test".to_string(),
                    port: 2525,
                    username: "db-user".to_string(),
                    password_ciphertext: secret.ciphertext,
                    password_nonce: secret.nonce,
                    key_version: secret.key_version,
                    from_email: "db@example.com".to_string(),
                    from_name: "DB Sender".to_string(),
                    allow_tenant_use: false,
                    reset_base_url: Some("https://db.example.com".to_string()),
                },
                "public",
            )
            .await
            .expect("store profile");

        let dir = std::env::temp_dir().join(format!("keyrunes-email-key-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("key dir");
        let key_path = dir.join("email.key");
        std::fs::write(&key_path, format!("1:{}\n", "03".repeat(32))).expect("key file");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("key permissions");

        let output = Command::new("./target/debug/cli")
            .env("DATABASE_URL", &db_url)
            .env("KEYRUNES_EMAIL_KEY_FILE", &key_path)
            .env("SMTP_HOST", "conflicting.invalid")
            .env("SMTP_PORT", "1")
            .env("SMTP_USERNAME", "conflicting")
            .env("SMTP_PASSWORD", "conflicting")
            .env("FROM_EMAIL", "conflicting@example.com")
            .env("FROM_NAME", "Conflicting")
            .env("FRONTEND_URL", "http://conflicting.invalid")
            .args(["email-config", "show", "--namespace", "public"])
            .output()
            .expect("run cli");
        std::fs::remove_dir_all(&dir).ok();

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "stderr: {stderr}");
        assert!(stdout.contains("host: smtp.db.test"), "stdout: {stdout}");
        assert!(stdout.contains("port: 2525"), "stdout: {stdout}");
        assert!(
            stdout.contains("from_email: db@example.com"),
            "stdout: {stdout}"
        );
        assert!(!stdout.contains("conflicting"), "stdout: {stdout}");
    }
}
