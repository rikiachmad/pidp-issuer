/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@RequiredArgsConstructor
@Component
public class DimAuthTypePostgresAdapter {
    // the constants must be equals to the db entries - see db/migrations/V0.10.0__add_metric_tables.sql
    private static final String E_ID = "eID";
    private static final String REFRESH = "Refresh";

    private final DimAuthTypeRepository dimAuthTypeRepository;

    public int getAuthTypeIDForEID() {
        return dimAuthTypeRepository.findByAuthTypeName(E_ID).orElseThrow().getId();
    }

    public int getAuthTypeIDForRefresh() {
        return dimAuthTypeRepository.findByAuthTypeName(REFRESH).orElseThrow().getId();
    }
}
