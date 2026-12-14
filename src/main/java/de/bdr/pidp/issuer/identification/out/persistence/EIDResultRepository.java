/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.identification.out.persistence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.NativeQuery;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface EIDResultRepository extends JpaRepository<EIDResultEntity, String> {

    @Modifying
    @NativeQuery(value = "DELETE FROM eid_result e WHERE e.expires < :refTime")
    int deleteAllByExpiresBefore(Instant refTime);

    // @Modifying can NOT be used here: it restricts the return type to void/int/long and
    // forces executeUpdate(), which discards the RETURNING result set.
    @Query(value = "DELETE FROM eid_result WHERE external_id = :externalId RETURNING *", nativeQuery = true)
    Optional<EIDResultEntity> deleteAndReturnByExternalId(@Param("externalId") String externalId);
}
