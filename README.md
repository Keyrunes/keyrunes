# 🛡️ KeyRunes — Modern Access Control Engine in Rust
[![CI](https://github.com/jonatasoli/keyrunes/actions/workflows/ci.yml/badge.svg)](https://github.com/jonatasoli/keyrunes/actions/workflows/ci.yml)

**KeyRunes** is a high-performance, extensible authorization system designed to compete with and surpass traditional solutions like Keycloak. It brings together advanced access control models such as **RBAC**, **ABAC**, **ReBAC**, and **PBAC**, while offering a great developer experience and enterprise-grade scalability.

Built for Rust. Inspired by RPG systems. Designed for security-critical platforms.

> ⚙️ Built for Rust. Inspired by RPG systems. Designed for security-critical platforms.

---

## Key Features

### Advanced Authorization Models

- **RBAC** (Role-Based Access Control): Global (realm) and per-client roles, including role composition.
- **ABAC** (Attribute-Based Access Control): Policies based on dynamic user/environment attributes (e.g. time, department, device).
- **ReBAC** (Relationship-Based Access Control): Authorization through graph-based relationships (e.g. ownership, collaboration).
- **PBAC** (Policy-Based Access Control): Combine RBAC + ABAC in unified policies.

### Scalability & Performance

- Lightweight **Policy Decision Point (PDP)** with <10ms latency at enterprise scale.
- Optional in-process or external microservice deployment.
- Distributed cache support to reduce calls to external sources (e.g. Keycloak/LDAP).

### Developer Experience

- **Policy-as-Code** using YAML or Rego, versionable via Git.
- CI/CD-ready: Run automated tests for policies.
- Simulate access decisions before deployment with a rich UI.
- SDKs (planned) for Rust, Java, Go, and Python for seamless integration.

### Audit & Compliance

- Complete decision logs with metadata (timestamp, policy, attributes).
- Automated rollback for failed policies in production.
- Compliance reports for standards like HIPAA and PCI.

### Integration & Extensibility

- Federate identities from Keycloak, Okta and others via OIDC.
- Map custom IdP attributes into policies.
- Webhook support for access denial events.
- Plugin system for sourcing attributes from internal systems (CRM, HR).

### Multi-Tenant Support

- Isolated policies and data per tenant.
- Delegated administration (e.g. department leads managing roles).

### Real-World Use Cases

- Hospitals (HIPAA): Role + location + shift access to medical records.
- Banks: Enforce MFA outside corporate network.
- E-commerce: Temporary supplier access.
- IoT: Device-based publish/subscribe permissions.

---

## 📦 Roadmap (Milestones)

| Phase | Focus |
|-------|-------|
| MVP   | RBAC, Policy-as-Code, SDKs, Keycloak integration |
| V1    | ABAC, ReBAC, Simulators, Attribute Graphs |
| V2    | Multi-tenancy, Audit, Compliance tooling |
| V3    | Edge-case handling, IoT, Delegated access UI |

---

## Quickstart (WIP)

Follow these steps to quickly start KeyRunes locally:

```bash
# 1. Copy environment variables
cp .env-example .env

# 2. Start the database using Docker
docker-compose up -d

# 3. Run the web application
cargo run --bin keyrunes

# 4. Or run the CLI application
cargo run --bin cli

# 5. Run tests 
cargo test

# 6. Stop the database container when done
docker-compose down
```
---

## E-mail configuration (password reset)

The server no longer reads SMTP settings from environment variables. Each
organization has one e-mail profile stored in the database, and the SMTP
password is encrypted with an operator-managed keyring.

1. Create a keyring file (32 random bytes per version, hex encoded) and keep it
   outside the database and outside the SMTP settings, for example in a secret
   manager or a read-only mounted file:

   ```bash
   mkdir -p secrets && chmod 700 secrets
   printf '1:%s\n' "$(openssl rand -hex 32)" > secrets/keyrunes_email_key
   chmod 600 secrets/keyrunes_email_key
   export KEYRUNES_EMAIL_KEY_FILE="$PWD/secrets/keyrunes_email_key"
   ```

2. Configure the profile for an organization (the SMTP password is read from
   stdin, never from an argument):

   ```bash
   printf '%s\n' "$EMAIL_PASSWORD" | cargo run --bin cli -- email-config set \
     --namespace public --host smtp.example.com --port 587 \
     --username noreply@example.com --from-email noreply@example.com \
     --from-name KeyRunes --password-stdin \
     --reset-base-url https://app.example.com
   ```

   Use `--allow-tenant-use` only on the `public` organization to let tenants
   without their own profile share the public transport. Tenants never see the
   public credentials.

3. Inspect, disable or rotate:

   ```bash
   cargo run --bin cli -- email-config show --namespace public
   cargo run --bin cli -- email-config disable --namespace public
   printf '%s\n' "$NEW_EMAIL_PASSWORD" | cargo run --bin cli -- email-config rotate-secret --namespace public --password-stdin
   cargo run --bin cli -- email-config rotate-key --namespace public
   ```

   `rotate-key` re-encrypts the stored secret with the highest key version in
   the keyring, without restarting the server.

The password reset link always uses the origin organization's configured
base URL (`email_config.reset_base_url`, then `organizations.base_url`, then the
organization-scoped `BASE_URL` setting). It never uses the request `Host`
header or an implicit `localhost`. Without a profile the server still starts
and login works normally; only password-reset delivery is unavailable.

### Deployment order and rollback

1. Run the migrations first (they add `email_config` to the `public` schema and
   to every existing tenant schema; new tenants get it from
   `migrations/tenant/001_init_tenant.sql`).
2. Mount the keyring file and provision each organization's profile with
   `email-config set`, then verify the reset base URL and send a test reset.
3. Only then deploy the new server build and remove the old SMTP/`FROM_*`/
   `FRONTEND_URL` variables. Nothing imports them automatically.
4. Rollback: keep the `email_config` tables, redeploy the previous server
   version and restore its previous SMTP configuration from the secret manager.
   No data migration is needed in either direction.

---

## Project Structure (Planned)

/src

/core # Policy engine

/models # Roles, attributes, relationships

/parser # Policy-as-code parser (YAML/Rego)

/sdk # API bindings

/tests

/docs

---

## Contributing

Contributions are welcome! If you’re interested in:
- Access control systems
- Graph-based security
- High-performance Rust services

…then feel free to open issues, suggest ideas, or contribute code once we’re live 🚀

See in [CONTRIBUTING](CONTRIBUTING.md)

---

## License

[MIT](LICENSE)
[CODE OF CONDUCT](CODE_OF_CONDUCT.md)

---

## 🧙‍♂️ About the Name

Just like magical runes control access to forbidden realms in fantasy worlds, **KeyRunes** grants or denies access to sensitive resources: through logic, context, and relationships.

> 🔒 **Security meets storytelling.**
