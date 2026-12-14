/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.adapter.out;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMKeyAttributes;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMKeyException;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMSigningService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HSMRefreshTokenSignerAdapterUnitTest {

    @Mock
    private HSMSigningService hsmSigningService;

    @Mock
    private AuthorizationConfiguration configuration;

    @Mock
    private X509Certificate mockCert;

    private final String keyPattern = "test-key_";
    private final String currentKeyIdStr = keyPattern + "20261116_v00/0";
    private final VersionedKeyID currentKeyID = VersionedKeyID.parse(currentKeyIdStr);
    private final HSMKeyAttributes currentAttr = new HSMKeyAttributes(currentKeyID, JWSAlgorithm.ES384);

    @BeforeEach
    void setUp() {
        lenient().when(configuration.getPpIntRefreshTokenAuthPattern()).thenReturn(Set.of(keyPattern));
        lenient().when(configuration.getPpIntRefreshTokenAuthCur()).thenReturn(currentKeyIdStr);

        try {
            lenient().doNothing().when(mockCert).checkValidity();
        } catch (Exception _) {
            // ignore
        }
    }

    private HSMRefreshTokenSignerAdapter createAdapter() {
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(currentAttr));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenReturn(mockCert);

        return new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService);
    }

    @Test
    void constructor_shouldInitializeCorrectly() {
        var adapter = createAdapter();
        assertThat(adapter).isNotNull();
        verify(hsmSigningService).getAllKeyAttributes();
        verify(hsmSigningService).getX509Certificate(currentKeyID);
    }

    @Test
    void constructor_shouldInitializeCorrectlyWhenCertificateIsMissingOrExpired() throws CertificateNotYetValidException, CertificateExpiredException {
        String missingCertKeyIdStr = keyPattern + "20261016_v00/0";
        VersionedKeyID missingCertKeyID = VersionedKeyID.parse(missingCertKeyIdStr);
        HSMKeyAttributes missingCertAttr = new HSMKeyAttributes(missingCertKeyID, JWSAlgorithm.ES384);

        String expCertKeyIdStr = keyPattern + "20251016_v00/0";
        VersionedKeyID expCertKeyID = VersionedKeyID.parse(expCertKeyIdStr);
        HSMKeyAttributes expCertAttr = new HSMKeyAttributes(expCertKeyID, JWSAlgorithm.ES384);

        X509Certificate mockOtherCert = mock(X509Certificate.class);
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(expCertAttr, currentAttr, missingCertAttr));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenReturn(mockCert);
        when(hsmSigningService.getX509Certificate(expCertKeyID)).thenReturn(mockOtherCert);
        doThrow(new CertificateExpiredException()).when(mockOtherCert).checkValidity();
        when(hsmSigningService.getX509Certificate(missingCertKeyID)).thenThrow(HSMKeyException.class);

        assertThat(new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService)).isNotNull();
        verify(hsmSigningService).getAllKeyAttributes();
        verify(hsmSigningService).getX509Certificate(expCertKeyID);
        verify(hsmSigningService).getX509Certificate(currentKeyID);
        verify(hsmSigningService).getX509Certificate(missingCertKeyID);
    }

    @Test
    void constructor_shouldThrowException_whenCurrentKeyNotFound() {
        VersionedKeyID otherKeyID = VersionedKeyID.parse("other/1");
        HSMKeyAttributes otherKey = new HSMKeyAttributes(otherKeyID, JWSAlgorithm.ES384);
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(otherKey));

        assertThatThrownBy(() -> new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("No key for signing configured!");
    }

    @Test
    void constructor_shouldThrowException_whenCurrentKeyIsNotCorrectConfigured() {
        when(configuration.getPpIntRefreshTokenAuthCur()).thenReturn("invalidKeyWithoutVersion");

        assertThatThrownBy(() -> new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService))
            .isInstanceOf(IllegalArgumentException .class)
            .hasMessageContaining("Invalid KeyID or version");
    }

    @Test
    void constructor_shouldThrowException_whenCurrentKeyIsExpired() throws Exception {
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(currentAttr));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenReturn(mockCert);

        doThrow(new CertificateExpiredException()).when(mockCert).checkValidity();

        assertThatThrownBy(() -> new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("Certificate for signing key is expired");
    }

    @Test
    void constructor_shouldThrowException_whenCurrentKeyHasNoCertificate() {
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(currentAttr));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenThrow(HSMKeyException.class);

        assertThatThrownBy(() -> new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("No certificate for signing key found");
    }

    @Test
    void constructor_shouldLoadOnlyMatchingKeys() throws Exception {
        HSMKeyAttributes matchingKey = new HSMKeyAttributes(currentKeyID, JWSAlgorithm.ES384);
        HSMKeyAttributes nonMatchingKey = new HSMKeyAttributes(VersionedKeyID.parse("wrong-prefix/1"), JWSAlgorithm.ES384);

        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(matchingKey, nonMatchingKey));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenReturn(mockCert);

        doNothing().when(mockCert).checkValidity();

        new HSMRefreshTokenSignerAdapter(configuration, hsmSigningService);

        verify(hsmSigningService).getX509Certificate(currentKeyID);
        verify(hsmSigningService, never()).getX509Certificate(nonMatchingKey.keyID());
    }

    @Test
    void signingContext_shouldReturnCorrectContext() {
        var adapter = createAdapter();
        Date notAfter = new Date();
        when(mockCert.getNotAfter()).thenReturn(notAfter);

        var context = adapter.signingContext();

        assertThat(context.algorithm()).isEqualTo(JWSAlgorithm.ES384);
        assertThat(context.keyID()).isEqualTo(currentKeyIdStr);
        assertThat(context.certExpirationTime()).isEqualTo(notAfter.toInstant());
    }

    @Test
    void jwkSource_shouldReturnEmpty_whenCertificateIsExpired() throws KeySourceException {
        var adapter = createAdapter();
        Date notAfter = Date.from(Instant.now().minusSeconds(10));
        when(mockCert.getNotAfter()).thenReturn(notAfter);

        var source = adapter.jwkSource();

        JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyID(currentKeyIdStr).build());
        var jwks = source.get(selector, null);

        assertThat(jwks).isEmpty();
    }

    @Test
    void jwkSource_shouldReturnEmpty_whenKidUnknown() throws KeySourceException {
        var adapter = createAdapter();
        var source = adapter.jwkSource();

        JWKSelector selector = new JWKSelector(new JWKMatcher.Builder().keyID("unknown").build());
        var jwks = source.get(selector, null);

        assertThat(jwks).isEmpty();
    }
}
