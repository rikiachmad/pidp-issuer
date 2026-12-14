/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof;

import com.nimbusds.jose.jwk.JWK;
import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import de.bdr.pidp.issuer.issuance.config.IssuanceConfiguration;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.config.model.SupportedProofType;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidProofException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.CNonceService;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.AttestationProof;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofType;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class AttestationProofHandler extends ProofHandler<AttestationProof> {

    private final Map<CredentialConfigurationID, KeyAttestationProofVerifier> keyAttestationVerifiers;
    private final ClientConfigurationService clientConfigurationService;

    public AttestationProofHandler(ClientConfigurationService clientConfigurationService, IssuanceConfiguration config, CredentialIssuerMetadata metadata, CNonceService cNonceService) {
        super(ProofType.ATTESTATION, AttestationProof.class, metadata);

        this.clientConfigurationService = clientConfigurationService;

        keyAttestationVerifiers = new EnumMap<>(CredentialConfigurationID.class);
        for (var entry : metadata.credentialConfigurationsSupported().entrySet()) {
            var credentialID = entry.getKey();
            var credentialConfig = entry.getValue();

            var proofTypes = credentialConfig.proofTypesSupported();
            if (proofTypes != null) {
                var attestationProofType = proofTypes.get(SupportedProofType.ATTESTATION);
                if (attestationProofType != null) {
                    var verifier = new KeyAttestationProofVerifier(cNonceService, config, attestationProofType, clientConfigurationService.getDisabledClientsForCrlCheck());
                    keyAttestationVerifiers.put(credentialID, verifier);
                }
            }
        }
    }

    @Override
    public Collection<JWK> verifyAndExtractBindingKeys(String clientId, CredentialConfigurationID credentialID, List<AttestationProof> proofs) {
        if (proofs.size() > 1) {
            throw new InvalidProofException("Too many proofs");
        }
        var keyAttestationCert = clientConfigurationService.getKeyAttestationCerts(UUID.fromString(clientId));
        var verifier = keyAttestationVerifiers.get(credentialID);
        if (verifier == null) {
            throw new InvalidProofException("Attestation proof not supported for given credential_configuration_id");
        }
        var jwks = verifier.verify(proofs.getFirst().signedJWT(), keyAttestationCert, new ArrayList<>(), clientId);
        if (jwks.size() > maxBatchSize) {
            throw new InvalidProofException("Too many keys");
        }
        return jwks;
    }
}
