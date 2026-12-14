--
-- Copyright 2024-2026 Bundesdruckerei GmbH
-- For the license see the accompanying file LICENSE.MD.
--

CREATE INDEX if not exists eid_session_token_id_idx ON eid_session (token_id);

