/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle.clientattestation;

import com.nimbusds.jwt.proc.BadJWTException;

class MissingChallengeException extends BadJWTException {
    MissingChallengeException(String message) {
        super(message);
    }
}
