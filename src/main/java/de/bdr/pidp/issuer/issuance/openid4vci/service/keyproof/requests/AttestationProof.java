/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests;

import com.nimbusds.jwt.SignedJWT;

import java.text.ParseException;

public record AttestationProof(SignedJWT signedJWT) implements Proof {
    private static final ProofType PROOF_TYPE = ProofType.ATTESTATION;

    AttestationProof(String jwt) {
        SignedJWT signedJWT;
        try {
            signedJWT = SignedJWT.parse(jwt);
        } catch (ParseException e) {
            throw new IllegalArgumentException("JWT could not be parsed", e);
        }
        this(signedJWT);
    }

    @Override
    public ProofType getProofType() {
        return PROOF_TYPE;
    }
}
