/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface DimCredentialConfigurationRepository extends JpaRepository<DimCredentialConfigurationEntity, Integer> {

    @Modifying
    @Query(value = """
        INSERT INTO dim_credential_configuration (credential_configuration_id_name)
        VALUES (:name)
        ON CONFLICT (credential_configuration_id_name) DO NOTHING
        """, nativeQuery = true)
    void insertIfAbsent(@Param("name") String name);
}
