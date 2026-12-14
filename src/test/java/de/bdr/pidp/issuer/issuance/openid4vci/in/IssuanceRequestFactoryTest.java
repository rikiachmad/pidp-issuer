/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.in;

import de.bdr.pidp.issuer.issuance.RequestUtil;
import de.bdr.pidp.issuer.issuance.config.IssuanceTestMetadata;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.config.model.CredentialRequestEncryption;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofType;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpMethod;
import org.springframework.util.MultiValueMap;

import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IssuanceRequestFactoryTest {
    private static final MultiValueMap<String, String> HTTP_HEADERS = MultiValueMap.fromMultiValue(RequestUtil.HTTP_HEADER);

    @DisplayName("process not encrypted credential request")
    @Test
    void test001() {
        var adapter = new IssuanceRequestFactory(IssuanceTestMetadata.ISSUANCE_METADATA);

        String body = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList());

        var credentialRequest = adapter.getCredentialRequest(HttpMethod.POST, false, HTTP_HEADERS, body);

        assertThat(credentialRequest.getBody()).isEqualTo(body);
    }

    @DisplayName("Unencrypted credential request is not processed if encryption is required")
    @Test
    void test006() {
        CredentialRequestEncryption requestEncryptionMock = mock(CredentialRequestEncryption.class);
        var metadataMock = mock(CredentialIssuerMetadata.class);
        when(metadataMock.credentialRequestEncryption()).thenReturn(requestEncryptionMock);
        when(requestEncryptionMock.encryptionRequired()).thenReturn(true);

        var adapter = new IssuanceRequestFactory(metadataMock);

        String body = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList());

        assertThatThrownBy(() -> adapter.getCredentialRequest(HttpMethod.POST, false, HTTP_HEADERS, body))
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("Encrypted credential request is not processed if encryption is not supported")
    @Test
    void test007() {
        var metadataMock = mock(CredentialIssuerMetadata.class);
        when(metadataMock.credentialRequestEncryption()).thenReturn(null);

        var adapter = new IssuanceRequestFactory(metadataMock);

        var requestBody = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList());
        var body = TestUtils.generateEncryptedJWT(TestUtils.REQUEST_ENCRYPTION_PUB.toECKey(), requestBody).serialize();

        assertThatThrownBy(() -> adapter.getCredentialRequest(HttpMethod.POST, true, HTTP_HEADERS, body))
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("process credential request without body")
    @ParameterizedTest
    @NullAndEmptySource
    void test011(String requestBody) {
        var metadataMock = mock(CredentialIssuerMetadata.class);
        var adapter = new IssuanceRequestFactory(metadataMock);

        assertThatThrownBy(() -> adapter.getCredentialRequest(HttpMethod.POST, false, HTTP_HEADERS, requestBody))
            .isInstanceOf(InvalidCredentialRequestException.class).hasMessage("Request body is missing");
    }
}
