-- SPDX-FileCopyrightText: The OpenArtifact Authors
--
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE public.auth_users ADD COLUMN password_version bigint NOT NULL DEFAULT 0;

-- Keep the version current even for direct SQL changes and resetpw.
-- Disabling and re-enabling an account must not restore its old tokens.
CREATE FUNCTION public.bump_auth_password_version() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash
        OR NEW.disabled IS DISTINCT FROM OLD.disabled
        OR NEW.must_change_password IS DISTINCT FROM OLD.must_change_password
        OR NEW.password_expires_at IS DISTINCT FROM OLD.password_expires_at
        OR NEW.kind IS DISTINCT FROM OLD.kind THEN
        NEW.password_version := OLD.password_version + 1;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER auth_password_version BEFORE UPDATE OF password_hash, disabled, must_change_password, password_expires_at, kind
ON public.auth_users FOR EACH ROW EXECUTE FUNCTION public.bump_auth_password_version();
