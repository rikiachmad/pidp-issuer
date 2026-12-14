/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.identification.core.seedcredential;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import de.bdr.pidp.issuer.base.FileResourceHelper;
import de.bdr.pidp.issuer.identification.config.IdentificationConfiguration;
import de.bdr.pidp.issuer.identification.port.out.EncryptionKeyPortOut;
import de.bdr.pidp.issuer.identification.port.out.SeedCredentialSignerPortOut;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.crypto.SecretKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@TestInstance(TestInstance.Lifecycle.PER_METHOD)
class SeedCredentialKeyOperatorTest {

    private final String seedSigAlias = "seed-sig-alias";

    @Mock
    private JWSSigner jwsSigner;
    @Mock
    private X509Certificate mockCert;
    @Mock
    private SecretKey secretKey;
    @Mock
    private JWKSource<SecurityContext> jwkSource;
    @Mock
    private IdentificationConfiguration configuration;
    @Mock
    private SeedCredentialSignerPortOut signatureProvider;
    @Mock
    private EncryptionKeyPortOut encKeyProvider;
    @Mock
    private FileResourceHelper fileResourceHelper;

    private SeedCredentialKeyOperator operator;

    @BeforeEach
    void setUp() {
        SeedCredentialSignerPortOut.SigningContext context = new SeedCredentialSignerPortOut.SigningContext(
            jwsSigner,
            mockCert,
            JWSAlgorithm.ES384,
            seedSigAlias
        );
        when(configuration.getSeedPassword()).thenReturn("password");
        when(configuration.getSeedEncAlias()).thenReturn("seed-enc-alias");
        when(configuration.getSeedSigAlias()).thenReturn(seedSigAlias);
        when(configuration.getSeedPath()).thenReturn("path/to/seed");
        when(configuration.getCredentialIssuerIdentifier()).thenReturn("issuer");
        when(configuration.getTimeTolerance()).thenReturn(Duration.ofSeconds(60));
        when(signatureProvider.jwkSource()).thenReturn(jwkSource);
        when(encKeyProvider.getLatestVersion(any())).thenReturn(1);
        when(encKeyProvider.fetchEncryptionKey(any())).thenReturn(secretKey);
        lenient().when(jwsSigner.supportedJWSAlgorithms()).thenReturn(Set.of(JWSAlgorithm.ES384));
        try {
            lenient().when(jwsSigner.sign(any(), any())).thenReturn(Base64URL.from("signed seedcredential"));
        } catch (JOSEException _) {
            // ignore
        }
        lenient().when(signatureProvider.signingContext()).thenReturn(context);
        try {
            lenient().when(mockCert.getEncoded()).thenReturn("encoded_ASN.1 DER_Cert".getBytes());
        } catch (CertificateEncodingException _) {
            // ignore
        }

        operator = new SeedCredentialKeyOperator(configuration, fileResourceHelper, encKeyProvider, signatureProvider);
    }

    @Test
    void signSeedCredential_WithProvider_ShouldSignSuccessfully() throws Exception {
        // Arrange
        var farFuture = Date.from(Instant.now().plus(730, ChronoUnit.DAYS));
        var claims = new JWTClaimsSet.Builder().issuer("issuer").expirationTime(farFuture).build();
        when(mockCert.getNotAfter()).thenReturn(farFuture);

        // Act
        SignedJWT result = operator.signSeedCredential(claims);

        // Assert
        assertNotNull(result);
        assertEquals(seedSigAlias, result.getHeader().getKeyID());
        assertEquals(JWSAlgorithm.ES384, result.getHeader().getAlgorithm());
        assertEquals("issuer", result.getJWTClaimsSet().getIssuer());
    }

    @Test
    void signSeedCredential_WithProvider_ShouldClipExpirationToCertDate() throws Exception {
        // Arrange
        Date certExpiry = new Date(1000000);
        Date claimsExpiry = new Date(2000000); // Later than the certificate!
        var claims = new JWTClaimsSet.Builder().expirationTime(claimsExpiry).build();

        when(mockCert.getNotAfter()).thenReturn(certExpiry);

        // Act
        SignedJWT result = operator.signSeedCredential(claims);

        // Assert
        assertEquals(certExpiry, result.getJWTClaimsSet().getExpirationTime(),
            "The JWT expiration time should be clipped to the certificate expiration date");
    }

    @Test
    void signSeedCredential_WithProvider_ShouldKeepClaimsExpirationIfCertIsLonger() throws Exception {
        // Arrange
        Date certExpiry = new Date(2000000);
        Date claimsExpiry = new Date(1000000); // Earlier than the certificate!
        var claims = new JWTClaimsSet.Builder().expirationTime(claimsExpiry).build();

        when(mockCert.getNotAfter()).thenReturn(certExpiry);

        // Act
        SignedJWT result = operator.signSeedCredential(claims);

        // Assert
        assertEquals(claimsExpiry, result.getJWTClaimsSet().getExpirationTime(),
            "The JWT expiration time should remain the claims expiration if the certificate is valid longer");
    }

    @Test
    void refreshKeyEncryptionKey_shouldUpdateKey_whenNewVersionExists() {
        // Arrange: simulate new key version available
        when(encKeyProvider.getLatestVersion(any())).thenReturn(2);

        // Act
        operator.refreshKeyEncryptionKey();

        // Assert
        verify(encKeyProvider, times(2)).getLatestVersion(any());
        verify(encKeyProvider, times(2)).fetchEncryptionKey(any()); // 1x constructor, 1x refresh
    }

    @Test
    void refreshKeyEncryptionKey_shouldDoNothing_whenVersionIsSame() {
        // Act
        operator.refreshKeyEncryptionKey();

        // Assert
        verify(encKeyProvider, times(2)).getLatestVersion(any());
        verify(encKeyProvider, times(1)).fetchEncryptionKey(any()); // only in constructor
    }
}
