/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@RequiredArgsConstructor(access = AccessLevel.PRIVATE)
public final class ProofFactory {
    private static final Map<String, Function<String, Proof>> REGISTRY = new HashMap<>();

    static {
        register(ProofType.ATTESTATION.getValue(), AttestationProof::new);
    }

    private static void register(String type, Function<String, Proof> creator) {
        REGISTRY.put(type, creator);
    }

    public static Proof create(String type, String value) {
        Function<String, Proof> creator = REGISTRY.get(type);
        if (creator == null) {
            throw new IllegalArgumentException("Unsupported proof type: " + type);
        }
        return creator.apply(value);
    }
}
