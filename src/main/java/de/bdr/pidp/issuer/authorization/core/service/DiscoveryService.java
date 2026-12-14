/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.oauth2.sdk.id.Issuer;
import de.bdr.pidp.issuer.authorization.config.ReadOnlyAuthMetadata;
import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.authorization.core.domain.AccessTokenKeyRefreshEvent;
import de.bdr.pidp.issuer.authorization.in.DiscoveryPortIn;
import de.bdr.pidp.issuer.authorization.port.out.AccessTokenSigningPortOut;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NullMarked;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

@Slf4j
@NullMarked
@Service
public class DiscoveryService implements DiscoveryPortIn {

    private final ReadOnlyAuthMetadata metadata;
    private final AccessTokenSigningPortOut accessTokenSignatureProvider;
    private final AtomicReference<JWKSet> accessTokenPublicKeySet;

    public DiscoveryService(ReadOnlyAuthMetadata metadata, AccessTokenSigningPortOut accessTokenSignatureProvider, AuthorizationConfiguration config) {
        this.metadata = metadata;
        this.accessTokenSignatureProvider = accessTokenSignatureProvider;
        var atSigningAlias = new KeyID(config.getAtSigAlias());
        var atPubKeySet = new JWKSet(accessTokenSignatureProvider.getPublicKeys(atSigningAlias));
        this.accessTokenPublicKeySet = new AtomicReference<>(atPubKeySet);
    }

    @Override
    public Issuer provideIssuer() {
        return metadata.getIssuer();
    }

    @Override
    public List<JWSAlgorithm> provideDPoPSigningAlgorithms() {
        return metadata.getDPoPJWSAlgs();
    }

    @Override
    public JWKSet provideAccessTokenPublicKeys() {
        return accessTokenPublicKeySet.get();
    }

    @EventListener
    void refreshAccessTokenVerificationKeys(AccessTokenKeyRefreshEvent event) {
        log.debug("Refreshing access token public key set (alias: {})", event.signingAlias().value());
        var pub = accessTokenSignatureProvider.getPublicKeys(event.signingAlias());
        accessTokenPublicKeySet.set(new JWKSet(pub));
    }
}
