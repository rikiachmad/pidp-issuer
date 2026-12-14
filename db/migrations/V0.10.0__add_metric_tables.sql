--
-- Copyright 2024-2026 Bundesdruckerei GmbH
-- For the license see the accompanying file LICENSE.MD.
--

-- ============================================================
-- Dimensions
-- ============================================================
-- ========== Date ==========

create table if not exists dim_date (
        date  DATE       NOT NULL    PRIMARY KEY
);

GRANT SELECT ON TABLE dim_date TO ${APP_USER};

create or replace procedure fill_dim_date() as $$
declare
    startdate constant date := '2026-10-01';
    enddate   constant date := '2056-09-30';
    rundate date := startdate;
begin
    while rundate < enddate loop
        insert into dim_date (date)
            values(rundate);
        rundate := rundate + 1;
end loop;
end;
$$ language plpgsql;

call fill_dim_date();
drop procedure fill_dim_date();

-- ========== Credential configuration ==========
CREATE TABLE dim_credential_configuration (
        id                                  INTEGER     NOT NULL    PRIMARY KEY     GENERATED ALWAYS AS IDENTITY,
        credential_configuration_id_name    VARCHAR     NOT NULL    UNIQUE
);
GRANT SELECT, INSERT ON TABLE dim_credential_configuration TO ${APP_USER};

-- ========== Wallet solution ==========
CREATE TABLE dim_wallet_solution (
        client_id               UUID        NOT NULL    PRIMARY KEY,
        wallet_solution_name    VARCHAR     NOT NULL
);
GRANT SELECT, INSERT ON TABLE dim_wallet_solution TO ${APP_USER};

-- ========== auth type ==========
CREATE TABLE dim_auth_type
(
    id             INTEGER NOT NULL PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    auth_type_name VARCHAR NOT NULL UNIQUE
);
GRANT SELECT ON TABLE dim_auth_type TO ${APP_USER};

INSERT INTO dim_auth_type (auth_type_name) VALUES('eID') ON CONFLICT (auth_type_name) DO NOTHING;
INSERT INTO dim_auth_type (auth_type_name) VALUES('Refresh') ON CONFLICT (auth_type_name) DO NOTHING;

-- ============================================================
-- Facts
-- ============================================================

-- ========== auth usage ==========
CREATE TABLE fact_auth_usage
(
    id                          BIGINT PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    created_at                  TIMESTAMP WITH TIME ZONE NOT NULL,
    access_token_jti            UUID                     NOT NULL UNIQUE,
    dim_auth_type_id            INTEGER                  NOT NULL,
    dim_date_id                 DATE                     NOT NULL,
    CONSTRAINT dim_auth_type_fk FOREIGN KEY (dim_auth_type_id) REFERENCES dim_auth_type (id),
    CONSTRAINT dim_date_fk FOREIGN KEY (dim_date_id) REFERENCES dim_date (date)
);
CREATE INDEX IF NOT EXISTS fact_auth_usage_access_token_jti_idx ON fact_auth_usage (access_token_jti);
GRANT SELECT, INSERT ON TABLE fact_auth_usage TO ${APP_USER};

-- ========== pid issued ==========
CREATE TABLE fact_pid_credentials_issued
(
    id                              BIGINT PRIMARY KEY GENERATED ALWAYS AS IDENTITY,
    issued_credentials_count        INTEGER                  NOT NULL,
    issued_at                       TIMESTAMP WITH TIME ZONE NOT NULL,
    access_token_jti                UUID                     NOT NULL,
    dim_wallet_solution_id          UUID                     NOT NULL,
    dim_credential_configuration_id INTEGER                  NOT NULL,
    dim_date_id                     DATE                     NOT NULL,
    CONSTRAINT fact_pid_credentials_issued_access_token_jti_fk FOREIGN KEY (access_token_jti) REFERENCES fact_auth_usage (access_token_jti),
    CONSTRAINT fact_pid_credentials_issued_dim_wallet_solution_fk FOREIGN KEY (dim_wallet_solution_id) REFERENCES dim_wallet_solution (client_id),
    CONSTRAINT fact_pid_credentials_issued_dim_credential_configuration_id_fk FOREIGN KEY (dim_credential_configuration_id) REFERENCES dim_credential_configuration (id),
    CONSTRAINT fact_pid_credentials_issued_dim_date_fk FOREIGN KEY (dim_date_id) REFERENCES dim_date (date)
);
CREATE INDEX IF NOT EXISTS fact_pid_issued_access_token_jti_idx ON fact_pid_credentials_issued (access_token_jti);
CREATE INDEX IF NOT EXISTS fact_pid_issued_dim_date_idx ON fact_pid_credentials_issued (dim_date_id);
GRANT SELECT, INSERT ON TABLE fact_pid_credentials_issued TO ${APP_USER};

