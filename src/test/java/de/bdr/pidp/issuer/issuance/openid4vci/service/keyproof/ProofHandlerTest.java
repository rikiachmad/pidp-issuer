/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof;

import de.bdr.pidp.issuer.base.Nonce;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.RandomUtil;
import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import de.bdr.pidp.issuer.issuance.RequestUtil;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidNonceException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidProofException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.OIDException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.CNonceService;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest.CredentialRequestBody;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofType;
import de.bdr.pidp.issuer.testdata.ClientIds;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import tools.jackson.databind.json.JsonMapper;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

import static de.bdr.pidp.issuer.issuance.ConfigTestData.ISSUANCE_CONFIG;
import static de.bdr.pidp.issuer.issuance.config.IssuanceTestMetadata.ISSUANCE_METADATA;
import static de.bdr.pidp.issuer.testdata.TestUtils.KEY_ATTESTATION_TRUST_ANCHOR;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

@ExtendWith(MockitoExtension.class)
@SuppressWarnings("java:S9015") // Use "@Mock" annotation instead of "mock()" for field declaration.
class ProofHandlerTest {
    private static final JsonMapper JSON_MAPPER = new JsonMapper();

    private final int maxKeysSize = Objects.requireNonNull(ISSUANCE_METADATA.batchCredentialIssuance()).batchSize();
    private static final CNonceService cNonceService = mock(CNonceService.class);
    private static final ClientConfigurationService clientConfigurationService = mock(ClientConfigurationService.class);
    private final AttestationProofHandler attestationProofHandler = new AttestationProofHandler(clientConfigurationService, ISSUANCE_CONFIG, ISSUANCE_METADATA, cNonceService);

    private static CredentialRequestBody initKeyAttestationProofRequest(String clientId, Nonce nonce, String jwtNonce) {
        doReturn(false).when(cNonceService).consume(any());
        doReturn(true).when(cNonceService).consume(nonce.nonce());
        doReturn(KEY_ATTESTATION_TRUST_ANCHOR).when(clientConfigurationService).getKeyAttestationCerts(UUID.fromString(clientId));

        var jwt = TestUtils.getValidKeyAttestationJwt(jwtNonce);
        var body = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V2.getName(), ProofType.ATTESTATION, List.of(jwt.serialize()));
        return JSON_MAPPER.readValue(body, CredentialRequestBody.class);
    }

    private static CredentialRequestBody initKeyAttestationProofRequest(String clientId, Nonce nonce, String jwtNonce, int nrKeys, int nrProofs) {
        doReturn(false).when(cNonceService).consume(any());
        doReturn(true).when(cNonceService).consume(nonce.nonce());
        doReturn(KEY_ATTESTATION_TRUST_ANCHOR).when(clientConfigurationService).getKeyAttestationCerts(UUID.fromString(clientId));

        var jwt = TestUtils.getValidKeyAttestationJwt(jwtNonce, nrKeys);
        var body = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V2.getName(), ProofType.ATTESTATION, Collections.nCopies(nrProofs, jwt.serialize()));
        return JSON_MAPPER.readValue(body, CredentialRequestBody.class);
    }

    private static CredentialRequestBody initNoProofsRequest() {
        var body = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V2.getName(), ProofType.ATTESTATION, List.of());
        return JSON_MAPPER.readValue(body, CredentialRequestBody.class);
    }

    @DisplayName("Verify key attestation proof valid on credential request")
    @Test
    void test012() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce());

        var jwks = attestationProofHandler.resolveHolderBindingKeys(request, clientId);

        var expectedJwk = TestUtils.ATTESTED_KEYS.getFirst();
        assertThat(jwks).containsExactly(expectedJwk);
    }

    @DisplayName("Verify key attestation proof valid on credential batch request with max keys size")
    @Test
    void test013() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce(), maxKeysSize, 1);

        var jwks = attestationProofHandler.resolveHolderBindingKeys(request, clientId);

        var expectedJwk = TestUtils.ATTESTED_KEYS.getFirst();
        assertThat(jwks).containsAll(Collections.nCopies(maxKeysSize, expectedJwk));
    }

    @DisplayName("Verify exception with key attestation proof when missing client id")
    @Test
    void test014() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce());

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, null))
            .hasMessage("clientId not found")
            .isInstanceOf(PidServerException.class);
    }

    @DisplayName("Verify key attestation proofs exception when more than one proof provided")
    @Test
    void test015() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var invalidCountKeyAttestationProofs = 2;
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce(), 1, invalidCountKeyAttestationProofs);

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, clientId))
            .hasMessage("Too many proofs")
            .asInstanceOf(InstanceOfAssertFactories.type(InvalidProofException.class))
            .extracting(OIDException::getErrorCode).isEqualTo("invalid_proof");
    }

    @DisplayName("Verify key attestation proof exception when more keys provided than allowed")
    @Test
    void test016() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var invalidKeyAttestationKeysSize = maxKeysSize + 1;
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce(), invalidKeyAttestationKeysSize, 1);

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, clientId))
            .hasMessage("Too many keys")
            .asInstanceOf(InstanceOfAssertFactories.type(InvalidProofException.class))
            .extracting(OIDException::getErrorCode).isEqualTo("invalid_proof");
    }

    @DisplayName("Verify key attestation proof exception when credential configuration id not supported")
    @Test
    void test017() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce());

        var original = ReflectionTestUtils.getField(attestationProofHandler, "keyAttestationVerifiers");
        try {
            ReflectionTestUtils.setField(attestationProofHandler, "keyAttestationVerifiers", Collections.emptyMap());

            assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, clientId))
                .hasMessage("Attestation proof not supported for given credential_configuration_id")
                .asInstanceOf(InstanceOfAssertFactories.type(InvalidProofException.class))
                .extracting(OIDException::getErrorCode).isEqualTo("invalid_proof");
        } finally {
            ReflectionTestUtils.setField(attestationProofHandler, "keyAttestationVerifiers", original);
        }
    }

    @DisplayName("Verify exception when proofs are empty on credential request")
    @Test
    void test018() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var request = initNoProofsRequest();

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, clientId))
            .hasMessage("Proof is missing")
            .asInstanceOf(InstanceOfAssertFactories.type(InvalidProofException.class))
            .extracting(OIDException::getErrorCode).isEqualTo("invalid_proof");
    }

    @DisplayName("Verify exception when proofs are not expected but provided")
    @Test
    void test019() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        var nonce = new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity());
        var request = initKeyAttestationProofRequest(clientId, nonce, nonce.nonce());

        var metadataWithNoBatch = mock(CredentialIssuerMetadata.class);
        doReturn(0).when(metadataWithNoBatch).evaluateMaxBatchSize();
        doReturn(Map.of()).when(metadataWithNoBatch).credentialConfigurationsSupported();
        var handlerWithoutBatch = new AttestationProofHandler(clientConfigurationService, ISSUANCE_CONFIG, metadataWithNoBatch, cNonceService);

        assertThatThrownBy(() -> handlerWithoutBatch.resolveHolderBindingKeys(request, clientId))
            .hasMessage("No proofs expected")
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("Verify exception with invalid c_nonce in key attestation proof")
    @Test
    void test020() {
        var clientId = ClientIds.validClientIdForSelfSigned().toString();
        // No nonce is mocked as consumed, so the nonce embedded in the attestation cannot be validated
        var request = initKeyAttestationProofRequest(clientId, new Nonce(RandomUtil.randomString(), ISSUANCE_CONFIG.getProofValidity()), "invalid-c-nonce");

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, clientId))
            .asInstanceOf(InstanceOfAssertFactories.type(InvalidNonceException.class))
            .extracting(OIDException::getErrorCode).isEqualTo("invalid_nonce");
    }

    @DisplayName("Verify missing client id takes precedence over proof validation")
    @Test
    void test021() {
        var request = initNoProofsRequest();

        assertThatThrownBy(() -> attestationProofHandler.resolveHolderBindingKeys(request, null))
            .hasMessage("clientId not found")
            .isInstanceOf(PidServerException.class);
    }
}
