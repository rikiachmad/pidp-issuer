/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof;

import com.nimbusds.jose.jwk.JWK;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidProofException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.Proof;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofType;

import java.util.Collection;
import java.util.Collections;
import java.util.List;

public abstract class ProofHandler<T extends Proof> {

    private final ProofType proofType;
    private final Class<T> proofClass;
    protected final int maxBatchSize;

    protected ProofHandler(ProofType proofType, Class<T> proofClass, CredentialIssuerMetadata metadata) {
        this.proofType = proofType;
        this.proofClass = proofClass;
        this.maxBatchSize = metadata.evaluateMaxBatchSize();
    }

    public Collection<JWK> resolveHolderBindingKeys(CredentialRequest.CredentialRequestBody requestBody, String clientId) {
        if (clientId == null) {
            throw new PidServerException("clientId not found");
        }

        var proofs = requestBody.getProofs();
        checkProofs(proofs);

        if (readProofType(proofs) == proofType) {
            var typeProofs = proofs.stream().map(proofClass::cast).toList();
            return verifyAndExtractBindingKeys(clientId, requestBody.getCredentialConfigurationID(), typeProofs);
        }
        return Collections.emptyList();
    }

    public abstract Collection<JWK> verifyAndExtractBindingKeys(String clientId, CredentialConfigurationID credentialID, List<T> proofs);

    private ProofType readProofType(List<Proof> proofs) {
        return proofs.getFirst().getProofType();
    }

    private void checkProofs(Collection<Proof> proofs) {
        if (maxBatchSize == 0 && !proofs.isEmpty()) {
            throw new InvalidCredentialRequestException("No proofs expected");
        }
        if (proofs.size() > maxBatchSize) {
            throw new InvalidProofException("Too many proofs");
        }
        if (proofs.isEmpty()) {
            throw new InvalidProofException("Proof is missing");
        }
    }
}
