/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import org.springframework.data.jpa.repository.JpaRepository;

public interface FactPidCredentialsIssuedRepository extends JpaRepository<FactPidCredentialsIssuedEntity, Long> {
}
