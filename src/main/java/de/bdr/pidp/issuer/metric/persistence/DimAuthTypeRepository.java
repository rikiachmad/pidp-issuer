/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface DimAuthTypeRepository extends JpaRepository<DimAuthTypeEntity, Integer> {
    Optional<DimAuthTypeEntity> findByAuthTypeName(String authTypeName);
}
