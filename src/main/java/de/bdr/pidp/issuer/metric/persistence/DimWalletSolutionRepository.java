/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.UUID;

public interface DimWalletSolutionRepository extends JpaRepository<DimWalletSolutionEntity, UUID> {

    @Modifying
    @Query(value = """
        INSERT INTO dim_wallet_solution (client_id, wallet_solution_name)
        VALUES (:id, :name)
        ON CONFLICT (client_id) DO NOTHING
        """, nativeQuery = true)
    void insertIfAbsent(@Param("id") UUID clientID, @Param("name")String walletSolutionName);
}
