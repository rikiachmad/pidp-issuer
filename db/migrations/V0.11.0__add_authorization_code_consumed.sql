--
-- Copyright 2024-2026 Bundesdruckerei GmbH
-- For the license see the accompanying file LICENSE.MD.
--

ALTER TABLE auth_session
    ADD COLUMN IF NOT EXISTS authorization_code_consumed BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE auth_session
    ADD CONSTRAINT auth_session_authorization_code_uk UNIQUE (authorization_code);

-- Ensure authorization_code_consumed can only transition from FALSE to TRUE, never back.
CREATE OR REPLACE FUNCTION fn_auth_session_ensure_auth_code_consumed_irreversible()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.authorization_code_consumed AND NOT NEW.authorization_code_consumed THEN
        RAISE EXCEPTION 'authorization_code_consumed cannot be reset from true to false';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER auth_session_auth_code_consumed_irreversible
    BEFORE UPDATE ON auth_session
    FOR EACH ROW
    EXECUTE FUNCTION fn_auth_session_ensure_auth_code_consumed_irreversible();
