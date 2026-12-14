/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.adapter.out;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.NativeQuery;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface ChallengeRepository extends JpaRepository<ChallengeEntity, Long> {
    Optional<ChallengeEntity> findFirstByChallenge(String challenge);

    @Modifying
    @NativeQuery(value = "DELETE FROM challenge c WHERE c.expires < :time")
    int deleteAllByExpiresBefore(Instant time);

    // @Modifying can NOT be used here: it restricts the return type to void/int/long and
    // forces executeUpdate(), which discards the RETURNING result set.
    @Query(value = "DELETE FROM challenge WHERE challenge = :challenge RETURNING *", nativeQuery = true)
    Optional<ChallengeEntity> deleteAndReturnByChallenge(@Param("challenge") String challenge);
}
