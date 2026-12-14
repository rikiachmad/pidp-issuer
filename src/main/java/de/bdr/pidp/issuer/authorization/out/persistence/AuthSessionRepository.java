/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.out.persistence;

import org.jspecify.annotations.NullMarked;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.NativeQuery;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

@NullMarked
public interface AuthSessionRepository extends JpaRepository<AuthSessionEntity, Long> {
    Optional<AuthSessionEntity> findFirstByRequestUri(String requestUri);
    Optional<AuthSessionEntity> findFirstByAuthorizationCode(String authorizationCode);
    Optional<AuthSessionEntity> findFirstByIssuerState(String issuerState);
    Optional<AuthSessionEntity> findFirstByAccessTokenID(String accessTokenID);
    Optional<AuthSessionEntity> findFirstBySeedCredentialRef(String seedCredentialRef);
    Optional<AuthSessionEntity> findFirstByRefreshTokenID(String refreshTokenID);

    @Modifying
    @NativeQuery(value = "DELETE FROM auth_session p WHERE p.expires < :now")
    int deleteAllByExpiresBefore(Instant now);

    @Modifying(clearAutomatically = true)
    @Query("UPDATE AuthSessionEntity e SET e.authorizationCodeConsumed = true " +
           "WHERE e.authorizationCode = :authorizationCode AND e.authorizationCodeConsumed = false")
    int markAuthorizationCodeAsConsumed(@Param("authorizationCode") String authorizationCode);
}
