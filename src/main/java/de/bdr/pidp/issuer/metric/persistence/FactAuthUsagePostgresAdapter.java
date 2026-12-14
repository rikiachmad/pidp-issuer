/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import de.bdr.pidp.issuer.metric.config.TransactionalAsyncReplication;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@RequiredArgsConstructor
@Component
public class FactAuthUsagePostgresAdapter {
    private final FactAuthUsageRepository factAuthUsageRepository;

    @TransactionalAsyncReplication
    public void saveAuthUsage(FactAuthUsageEntity factAuthUsageEntity) {
        factAuthUsageRepository.save(factAuthUsageEntity);
    }
}
