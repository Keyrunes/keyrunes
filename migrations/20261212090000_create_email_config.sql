-- Per-organization e-mail sending configuration.
--
-- Every organization owns exactly one row in the `email_config` table of its
-- own schema. The `public` organization's row is the only one allowed to set
-- `allow_tenant_use`, which lets tenants without a local profile share the
-- public transport and sender.
--
-- The SMTP password is never stored in clear text: `password_ciphertext` is an
-- AEAD ciphertext (XChaCha20-Poly1305) bound to the organization id and the
-- `key_version`, with the key kept outside the database.

CREATE TABLE IF NOT EXISTS public.email_config (
    email_config_id BIGSERIAL PRIMARY KEY,
    organization_id BIGINT NOT NULL UNIQUE
        REFERENCES public.organizations(organization_id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    host TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username TEXT NOT NULL,
    password_ciphertext BYTEA NOT NULL,
    password_nonce BYTEA NOT NULL,
    key_version INTEGER NOT NULL CHECK (key_version > 0),
    from_email TEXT NOT NULL,
    from_name TEXT NOT NULL,
    allow_tenant_use BOOLEAN NOT NULL DEFAULT FALSE,
    reset_base_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Existing tenant schemas get the same table. New tenants receive it from
-- migrations/tenant/001_init_tenant.sql when their schema is provisioned.
DO $$
DECLARE
    schema_name TEXT;
BEGIN
    FOR schema_name IN
        SELECT namespace FROM public.organizations WHERE namespace <> 'public'
    LOOP
        -- namespace is validated by the application, but the migration is the
        -- last line of defence before interpolating an identifier.
        IF schema_name ~ '^[A-Za-z0-9_]+$' THEN
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I.email_config (
                    email_config_id BIGSERIAL PRIMARY KEY,
                    organization_id BIGINT NOT NULL UNIQUE
                        REFERENCES public.organizations(organization_id) ON DELETE CASCADE,
                    enabled BOOLEAN NOT NULL DEFAULT FALSE,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                    username TEXT NOT NULL,
                    password_ciphertext BYTEA NOT NULL,
                    password_nonce BYTEA NOT NULL,
                    key_version INTEGER NOT NULL CHECK (key_version > 0),
                    from_email TEXT NOT NULL,
                    from_name TEXT NOT NULL,
                    allow_tenant_use BOOLEAN NOT NULL DEFAULT FALSE,
                    reset_base_url TEXT,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )',
                schema_name
            );
        END IF;
    END LOOP;
END $$;
