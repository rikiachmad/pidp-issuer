/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle;

import com.nimbusds.jwt.SignedJWT;
import de.bdr.pidp.issuer.authorization.core.exception.InvalidClientException;
import de.bdr.pidp.issuer.authorization.core.particle.clientattestation.ClientAttestationVerifier;
import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;


@ExtendWith(MockitoExtension.class)
class ClientAttestationValidatorTest {

    @Mock
    private ClientAttestationVerifier clientAttestationVerifier;

    @Mock
    private ClientConfigurationService clientConfigurationService;

    @InjectMocks
    private ClientAttestationValidator validator;

    @DisplayName("Verify Client Attestation valid")
    @Test
    void test001() {
        doReturn(TestUtils.CLIENT_ATTESTATION_TRUST_ANCHOR_SELF_SIGNED).when(clientConfigurationService).getClientAttestationCerts(any());
        doReturn(new ClientAttestationVerifier.AttestationValues(TestUtils.DEVICE_PUBLIC_KEY, TestUtils.CLIENT_ATTESTATION_CLIENT_STATUS_REF)).when(clientAttestationVerifier).verify(any(), any(), any(), any());

        assertThatNoException().isThrownBy(() -> validator.validateClientAttestation(
            TestUtils.getValidClientAttestationJwt(), TestUtils.getValidClientAttestationPopJwt("anyChallenge"), UUID.randomUUID().toString()));
    }

    @DisplayName("Verify Client Attestation with status list ref valid")
    @Test
    void test002() {
        doReturn(TestUtils.CLIENT_ATTESTATION_TRUST_ANCHOR_SELF_SIGNED).when(clientConfigurationService).getClientAttestationCerts(any());
        doReturn(new ClientAttestationVerifier.AttestationValues(TestUtils.DEVICE_PUBLIC_KEY, TestUtils.CLIENT_ATTESTATION_CLIENT_STATUS_REF)).when(clientAttestationVerifier).verify(any(), any(), any(), any());

        assertThatNoException().isThrownBy(() -> validator.validateClientAttestation(
            TestUtils.getValidClientAttestationJwt(), TestUtils.getValidClientAttestationPopJwt("anyChallenge"), UUID.randomUUID().toString()));
    }

    @DisplayName("Throw error when Client Attestation without required client status ref")
    @Test
    void test003() {
        SignedJWT validClientAttestationJwt = TestUtils.getValidClientAttestationJwt();
        SignedJWT validClientAttestationPopJwt = TestUtils.getValidClientAttestationPopJwt("anyChallenge");
        String clientID = UUID.randomUUID().toString();
        doReturn(TestUtils.CLIENT_ATTESTATION_TRUST_ANCHOR_SELF_SIGNED).when(clientConfigurationService).getClientAttestationCerts(any());
        doReturn(new ClientAttestationVerifier.AttestationValues(TestUtils.DEVICE_PUBLIC_KEY, null)).when(clientAttestationVerifier).verify(any(), any(), any(), any());

        assertThatThrownBy(() -> validator.validateClientAttestation(
            validClientAttestationJwt, validClientAttestationPopJwt, clientID))
            .hasMessage("Invalid 'client_status' claim at Client Attestation")
            .isInstanceOf(InvalidClientException.class);
    }

    @DisplayName("Verify Client Attestation without required client status ref but allowed for this clientID")
    @Test
    void test004() {
        String clientID = UUID.randomUUID().toString();
        doReturn(TestUtils.CLIENT_ATTESTATION_TRUST_ANCHOR_SELF_SIGNED).when(clientConfigurationService).getClientAttestationCerts(any());
        doReturn(new ClientAttestationVerifier.AttestationValues(TestUtils.DEVICE_PUBLIC_KEY, null)).when(clientAttestationVerifier).verify(any(), any(), any(), any());
        doReturn(Set.of(clientID)).when(clientConfigurationService).getDisabledClientsForWalletStatusListReference();

        var attestationValues = validator.validateClientAttestation(
            TestUtils.getValidClientAttestationJwt(), TestUtils.getValidClientAttestationPopJwt("anyChallenge"), clientID);

        assertThat(attestationValues).isNotNull()
            .hasFieldOrPropertyWithValue("confirmationKey", TestUtils.DEVICE_PUBLIC_KEY)
            .hasFieldOrPropertyWithValue("clientStatusRef", null);
    }
}
