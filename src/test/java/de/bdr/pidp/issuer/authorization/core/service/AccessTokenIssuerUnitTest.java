/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.service;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.SignedJWT;
import de.bdr.pidp.issuer.authorization.ConfigTestData;
import de.bdr.pidp.issuer.authorization.config.MetaTestData;
import de.bdr.pidp.issuer.authorization.core.domain.SeedCredentialReference;
import de.bdr.pidp.issuer.authorization.port.out.AccessTokenSigningPortOut;
import de.bdr.pidp.issuer.authorization.port.out.KMSKeyException;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AccessTokenIssuerUnitTest {
    private static final KeyID KEY_ID = new KeyID(ConfigTestData.AUTH_CONFIG.getAtSigAlias());
    private static final VersionedKeyID KEY_V1 = new VersionedKeyID(KEY_ID, 1);
    private static final VersionedKeyID KEY_V2 = new VersionedKeyID(KEY_ID, 2);

    @Mock
    private AccessTokenSigningPortOut signatureProvider;

    @Mock
    private ApplicationEventPublisher applicationEventPublisher;

    private AccessTokenIssuer tokenIssuer;

    @BeforeEach
    void setUp() {
        when(signatureProvider.getSigningKeyAttributes(KEY_ID))
            .thenReturn(new AccessTokenSigningPortOut.KeyAttributes(KEY_V1, JWSAlgorithm.ES256));
        tokenIssuer = new AccessTokenIssuer(signatureProvider, MetaTestData.AUTH_METADATA, ConfigTestData.AUTH_CONFIG, applicationEventPublisher);
    }

    private static Base64URL signature() {
        return Base64URL.encode("sig");
    }

    private SignedJWT buildToken() {
        return tokenIssuer.buildAccessToken(UUID.randomUUID(), "cl", "scope",
            Base64URL.encode("jkt"), new SeedCredentialReference("seed_jti", "seed_sub"), "rt_jti");
    }

    @Test
    void buildAccessToken_shouldSignWithCachedKeyVersion() {
        when(signatureProvider.sign(eq(KEY_V1), any(byte[].class))).thenReturn(signature());

        var token = buildToken();

        assertThat(token).isNotNull();
        assertThat(token.getHeader().getKeyID()).isEqualTo(KEY_V1.toString());
        verify(signatureProvider).sign(eq(KEY_V1), any(byte[].class));
    }

    @Test
    void buildAccessToken_shouldRefreshAndRetryWithNewVersionWhenKeyUnavailable() {
        when(signatureProvider.getSigningKeyAttributes(KEY_ID))
            .thenReturn(new AccessTokenSigningPortOut.KeyAttributes(KEY_V2, JWSAlgorithm.ES256));
        when(signatureProvider.sign(eq(KEY_V1), any(byte[].class)))
            .thenThrow(new KMSKeyException("key version 1 no longer available"));
        when(signatureProvider.sign(eq(KEY_V2), any(byte[].class))).thenReturn(signature());

        var token = buildToken();

        assertThat(token).isNotNull();
        verify(signatureProvider, times(2)).getSigningKeyAttributes(KEY_ID);
        verify(signatureProvider).sign(eq(KEY_V1), any(byte[].class));
        verify(signatureProvider).sign(eq(KEY_V2), any(byte[].class));
    }

    @Test
    void buildAccessToken_shouldFailWhenRefreshYieldsNoNewVersion() {
        when(signatureProvider.getSigningKeyAttributes(KEY_ID))
            .thenReturn(new AccessTokenSigningPortOut.KeyAttributes(KEY_V1, JWSAlgorithm.ES256));
        when(signatureProvider.sign(eq(KEY_V1), any(byte[].class)))
            .thenThrow(new KMSKeyException("key version 1 no longer available"));

        assertThatThrownBy(this::buildToken)
            .isInstanceOf(PidServerException.class)
            .hasMessage("Could not sign access token");
    }
}
