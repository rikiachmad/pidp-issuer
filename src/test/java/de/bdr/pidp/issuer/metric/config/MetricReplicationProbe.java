/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.config;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Component;

@Component
public class MetricReplicationProbe {

    @PersistenceContext
    private EntityManager entityManager;

    @TransactionalAsyncReplication
    public String getCommitMode() {

        return (String) entityManager
            .createNativeQuery(
                "SHOW synchronous_commit"
            )
            .getSingleResult();
    }
}
