/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core;

import com.nimbusds.jose.jwk.JWK;
import org.jspecify.annotations.NullMarked;

@NullMarked
public record PidBindingKeyAndStatusReference(JWK holderBindingKey, StatusReference statusReference) {
}
