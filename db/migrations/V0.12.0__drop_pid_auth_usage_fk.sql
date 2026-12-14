--
-- Copyright 2024-2026 Bundesdruckerei GmbH
-- For the license see the accompanying file LICENSE.MD.
--

-- The foreign key from fact_pid_credentials_issued to fact_auth_usage on
-- access_token_jti is removed: there is no guarantee that fact_auth_usage is
-- populated before fact_pid_credentials_issued
ALTER TABLE fact_pid_credentials_issued
    DROP CONSTRAINT IF EXISTS fact_pid_credentials_issued_access_token_jti_fk;
