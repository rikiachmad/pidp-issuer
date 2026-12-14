/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.signer;

import com.nimbusds.jose.JOSEException;
import de.bdr.pidp.issuer.base.FileResourceHelper;
import de.bdr.pidp.issuer.issuance.config.IssuanceTestMetadata;
import de.bdr.pidp.issuer.issuance.config.MetadataSignerConfiguration;
import de.bdr.pidp.issuer.issuance.config.model.RegistrationCertIssuerInfo;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Isolated;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.Collections;
import java.util.List;

import static de.bdr.pidp.issuer.issuance.ConfigTestData.METADATA_SIGNER_CONFIG;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

@Isolated
@ExtendWith({MockitoExtension.class, OutputCaptureExtension.class})
class MetadataSignerTest {

    private final FileResourceHelper fileResourceHelper = new FileResourceHelper();
    @Spy
    private MetadataSignerConfiguration metadataConfig = METADATA_SIGNER_CONFIG;

    @Test
    void metadataSignerCreated() {
        var metadataSigner = new MetadataSigner(fileResourceHelper, metadataConfig, IssuanceTestMetadata.ISSUANCE_METADATA);
        assertThat(metadataSigner).isNotNull();
    }

    @Test
    void credentialMetadataJwtECKeyNotFoundInKeyStore() {
        when(metadataConfig.getSignerAlias()).thenReturn("2");
        assertThatThrownBy(() -> new MetadataSigner(fileResourceHelper, metadataConfig, IssuanceTestMetadata.ISSUANCE_METADATA)).hasMessage("Metadata keystore could not be loaded: Key not found in keystore.");
    }

    @Test
    void credentialMetadataJwtFalseKeyStore() {
        when(metadataConfig.getSignerPath()).thenReturn("src/test/resources/keystore/rsa-keypair-test.p12");
        when(metadataConfig.getSignerPassword()).thenReturn("rsa-keypair-test");
        when(metadataConfig.getSignerAlias()).thenReturn("rsa-keypair-test");
        assertThatThrownBy(() -> new MetadataSigner(fileResourceHelper, metadataConfig, IssuanceTestMetadata.ISSUANCE_METADATA)).hasMessage("Metadata keystore could not be loaded.")
            .hasCauseInstanceOf(JOSEException.class).cause().hasMessageContaining("The key algorithm is not EC");
    }

    @Test
    void credentialMetadataJwtFalseCurve() {
        when(metadataConfig.getSignerPath()).thenReturn("src/test/resources/keystore/metadata-test-384.p12");
        when(metadataConfig.getSignerAlias()).thenReturn("metadata-test-384");
        assertThatThrownBy(() -> new MetadataSigner(fileResourceHelper, metadataConfig, IssuanceTestMetadata.ISSUANCE_METADATA)).hasMessage("Metadata keystore could not be loaded: Key is not EC256 key.");
    }

    @Test
    void logAlertMessageWhenNoRegistrationCertIsConfigured(CapturedOutput captured) {
        var metadata = spy(IssuanceTestMetadata.ISSUANCE_METADATA);
        doReturn(Collections.emptyList()).when(metadata).issuerInfo();

        new MetadataSigner(fileResourceHelper, metadataConfig, metadata);

        assertThat(captured.getOut()).contains("Registration certificate is not configured for metadata");
    }

    /**
     * Access certificate O = PID Provider
     * Registration certificate sub_ln = Bundesdruckerei GmbH
     */
    @Test
    void logAlertMessageWhenSubLnDoesNotMatchAccCertOrg(CapturedOutput captured) {
        var metadata = spy(IssuanceTestMetadata.ISSUANCE_METADATA);
        var regIss = new RegistrationCertIssuerInfo(TestUtils.readJWT("registration/sandbox-registration-certificate.jwt"));
        doReturn(List.of(regIss)).when(metadata).issuerInfo();

        new MetadataSigner(fileResourceHelper, metadataConfig, metadata);

        assertThat(captured.getOut())
            .containsPattern("Registration certificate 'sub_ln' claim \\([\\w\\s]+\\) does not match Access Certificate subject org identifier \\([\\w\\s]+\\)")
            .contains("Registration certificate 'sub_ln' claim (Bundesdruckerei GmbH) does not match Access Certificate subject org identifier (PID Provider)");
    }

    /**
     * Access certificate O = PID Provider
     * Registration certificate sub_ln = PID Provider
     */
    @Test
    void noAlertLogWhenSubLnMatchesAccCertOrg(CapturedOutput captured) {
        var metadata = spy(IssuanceTestMetadata.ISSUANCE_METADATA);
        var regIss = new RegistrationCertIssuerInfo(TestUtils.readJWT("registration/registration-certificate-PID-Provider.jwt"));
        doReturn(List.of(regIss)).when(metadata).issuerInfo();

        new MetadataSigner(fileResourceHelper, metadataConfig, metadata);

        assertThat(captured.getOut())
            .doesNotContainPattern("Registration certificate 'sub_ln' claim \\([\\w\\s]+\\) does not match Access Certificate subject org identifier \\([\\w\\s]+\\)")
            .doesNotContain("Registration certificate is not configured for metadata");
    }
}
