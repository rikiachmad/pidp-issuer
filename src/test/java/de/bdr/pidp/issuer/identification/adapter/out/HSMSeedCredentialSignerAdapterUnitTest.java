/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.identification.adapter.out;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMKeyAttributes;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMSigningService;
import de.bdr.pidp.issuer.identification.config.IdentificationConfiguration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HSMSeedCredentialSignerAdapterUnitTest {

    @Mock
    private HSMSigningService hsmSigningService;

    @Mock
    private IdentificationConfiguration configuration;


    @Mock
    private X509Certificate mockCert;

    private final String keyPattern = "test-key_";
    private final String currentKeyIdStr = keyPattern + "20261116_v00/0";
    private final VersionedKeyID currentKeyID = VersionedKeyID.parse(currentKeyIdStr);
    private final HSMKeyAttributes currentAttr = new HSMKeyAttributes(currentKeyID, JWSAlgorithm.ES384);

    @BeforeEach
    void setUp() {
        lenient().when(configuration.getPpIntSeedCredentialAuthPattern()).thenReturn(Set.of(keyPattern));
        lenient().when(configuration.getPpIntSeedCredentialAuthCur()).thenReturn(currentKeyIdStr);

        try {
            lenient().doNothing().when(mockCert).checkValidity();
        } catch (Exception _) {
            // ignore
        }
    }

    private HSMSeedCredentialSignerAdapter createAdapter() {
        when(hsmSigningService.getAllKeyAttributes()).thenReturn(List.of(currentAttr));
        when(hsmSigningService.getX509Certificate(currentKeyID)).thenReturn(mockCert);

        return new HSMSeedCredentialSignerAdapter(configuration, hsmSigningService);
    }

    @Test
    void constructor_shouldInitializeCorrectly() {
        var adapter = createAdapter();
        assertThat(adapter).isNotNull();
        verify(hsmSigningService).getAllKeyAttributes();
        verify(hsmSigningService).getX509Certificate(currentKeyID);
    }

    @Test
    void constructor_shouldThrowException_whenCurrentKeyIsNotCorrectConfigured() {
        when(configuration.getPpIntSeedCredentialAuthCur()).thenReturn("invalidKeyWithoutVersion");

        assertThatThrownBy(() -> new HSMSeedCredentialSignerAdapter(configuration, hsmSigningService))
            .isInstanceOf(IllegalArgumentException .class)
            .hasMessageContaining("Invalid KeyID or version");
    }

    @Test
    void signingContext_shouldReturnCorrectContext() {
        var adapter = createAdapter();

        var context = adapter.signingContext();

        assertThat(context.algorithm()).isEqualTo(JWSAlgorithm.ES384);
        assertThat(context.keyID()).isEqualTo(currentKeyIdStr);
        assertThat(context.cert()).isEqualTo(mockCert);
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
