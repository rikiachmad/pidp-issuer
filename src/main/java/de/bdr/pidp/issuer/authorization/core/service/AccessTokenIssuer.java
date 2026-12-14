/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import com.nimbusds.oauth2.sdk.id.Issuer;
import de.bdr.pidp.issuer.authorization.config.ReadOnlyAuthMetadata;
import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.authorization.core.domain.AccessTokenKeyRefreshEvent;
import de.bdr.pidp.issuer.authorization.core.domain.SeedCredentialReference;
import de.bdr.pidp.issuer.authorization.port.out.AccessTokenSigningPortOut;
import de.bdr.pidp.issuer.authorization.port.out.KMSKeyException;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.constants.AccessTokenClaims;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import de.bdr.pidp.issuer.base.jwt.JOSEObjectTypes;
import de.bdr.pidp.issuer.base.jwt.RemoteSigner;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NullMarked;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

@Slf4j
@NullMarked
@Service
public class AccessTokenIssuer {
    private static final int MAX_SIGNING_ATTEMPTS = 2;

    private final AccessTokenSigningPortOut signatureProvider;

    private final Issuer issuer;
    private final Issuer audience;
    private final Duration accessTokenLifetime;
    private final KeyID signingAlias;
    private final AtomicReference<AccessTokenSigningPortOut.KeyAttributes> keyAttributes;
    private final ApplicationEventPublisher applicationEventPublisher;

    public AccessTokenIssuer(AccessTokenSigningPortOut signatureProvider, ReadOnlyAuthMetadata metadata, AuthorizationConfiguration config, ApplicationEventPublisher applicationEventPublisher) {
        this.signatureProvider = signatureProvider;
        this.issuer = metadata.getIssuer();
        this.audience = metadata.getIssuer(); // (== issuer_config.credential_issuer_identifier)
        this.accessTokenLifetime = config.getAccessTokenLifetime();
        this.signingAlias = new KeyID(config.getAtSigAlias());
        this.keyAttributes = new AtomicReference<>(signatureProvider.getSigningKeyAttributes(signingAlias));
        this.applicationEventPublisher = applicationEventPublisher;
    }

    /**
     * @param clientID       client ID
     * @param scope          requested scope from PAR
     * @param jkt            JWK thumbprint of DPoP JWK
     * @param seedRef        ref to the seed credential
     * @param refreshTokenId jti of refresh token
     * @return signed JWT access token
     */
    public SignedJWT buildAccessToken(UUID accessTokenID, String clientID, String scope, Base64URL jkt, SeedCredentialReference seedRef, String refreshTokenId) {
        var claims = buildClaims(accessTokenID, clientID, scope, jkt, seedRef, refreshTokenId);

        for (int attempt = 1; true; attempt++) {
            var keyAttr = keyAttributes.get();
            var keyID = keyAttr.keyID();
            var alg = keyAttr.algorithm();

            var header = buildHeader(alg, keyID);

            Function<byte[], Base64URL> signCallback = hash -> signatureProvider.sign(keyID, hash);
            var signer = new RemoteSigner(Set.of(alg), signCallback);
            var jwt = new SignedJWT(header, claims);

            try {
                jwt.sign(signer);
                return jwt;
            } catch (JOSEException e) {
                if (e.getCause() instanceof KMSKeyException keyEx && attempt < MAX_SIGNING_ATTEMPTS) {
                    log.warn("Could not sign access token with key version {}, refreshing key and retrying", keyID.version(), keyEx);
                    refreshAccessTokenSigningKey();
                } else {
                    throw new PidServerException("Could not sign access token", e);
                }
            }
        }
    }

    private JWSHeader buildHeader(JWSAlgorithm alg, VersionedKeyID keyID) {
        return new JWSHeader.Builder(alg)
            .type(JOSEObjectTypes.ACCESS_TOKEN)
            .keyID(keyID.toString())
            .build();
    }

    private JWTClaimsSet buildClaims(UUID accessTokenID, String clientID, String scope, Base64URL jkt, SeedCredentialReference seedRef, String refreshTokenId) {
        var cnf = new JWKThumbprintConfirmation(jkt).toJWTClaim();
        var now = Instant.now();

        return new JWTClaimsSet.Builder()
            .issuer(issuer.getValue())
            .subject(seedRef.subject())
            .issueTime(Date.from(now))
            .jwtID(accessTokenID.toString())
            .claim(AccessTokenClaims.CLIENT_ID, clientID)
            .claim(AccessTokenClaims.SCOPE, scope)
            .claim(cnf.getKey(), cnf.getValue())

            .audience(audience.getValue())
            .expirationTime(Date.from(now.plus(accessTokenLifetime)))
            .claim(AccessTokenClaims.SEED_CREDENTIAL_REFERENCE, seedRef.jwtID())
            .claim(AccessTokenClaims.REFRESH_TOKEN_REFERENCE, refreshTokenId)
            .build();
    }

    @Scheduled(fixedRateString = "${pidi.authorization.at-sig-key-refresh-interval}")
    private void refreshAccessTokenSigningKey() {
        log.debug("Checking access token signing key for rotation (alias: {})", signingAlias.value());
        var latest = signatureProvider.getSigningKeyAttributes(signingAlias);
        var previousKID = keyAttributes.get().keyID();
        var latestKID = latest.keyID();
        if (!previousKID.equals(latestKID)) {
            log.info("Access token signing key rotated: version {} -> {}", previousKID.version(), latestKID.version());
            keyAttributes.set(latest);
        }
        applicationEventPublisher.publishEvent(new AccessTokenKeyRefreshEvent(signingAlias));
    }
}
