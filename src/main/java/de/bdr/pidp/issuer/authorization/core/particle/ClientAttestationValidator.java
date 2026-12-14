/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import de.bdr.pidp.issuer.authorization.core.exception.InvalidClientException;
import de.bdr.pidp.issuer.authorization.core.particle.clientattestation.ClientAttestationVerifier;
import de.bdr.pidp.issuer.base.jwt.ClientStatusRef;
import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
@RequiredArgsConstructor
public class ClientAttestationValidator {

    private final ClientAttestationVerifier clientAttestationVerifier;
    private final ClientConfigurationService clientConfigurationService;

    public AttestationValues validateClientAttestation(SignedJWT attestation, SignedJWT attestationPoP, String clientId) {
        var clientAttestationCert = clientConfigurationService.getClientAttestationCerts(UUID.fromString(clientId));
        var values = clientAttestationVerifier.verify(attestation, attestationPoP, clientAttestationCert, clientId);

        if (values.clientStatusRef() == null && !clientConfigurationService.getDisabledClientsForWalletStatusListReference().contains(clientId)) {
            throw new InvalidClientException("Invalid 'client_status' claim at Client Attestation");
        }

        return new AttestationValues(values.confirmationKey(), values.clientStatusRef());
    }

    public record AttestationValues(JWK confirmationKey, @Nullable ClientStatusRef clientStatusRef) {
    }
}
