#!/bin/bash
#
# Copyright 2024-2026 Bundesdruckerei GmbH
# For the license see the accompanying file LICENSE.MD.
#

set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    CREATE USER $APP_USER WITH PASSWORD '$APP_USER_PASSWORD';
    CREATE USER $BATCH_USER WITH PASSWORD '$BATCH_USER_PASSWORD';
    CREATE SCHEMA IF NOT EXISTS batch;
    GRANT USAGE, CREATE ON SCHEMA batch TO $BATCH_USER;
EOSQL

