/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.exception;

public class UseAttestationChallengeException extends OAuthException {
    public UseAttestationChallengeException(Throwable cause) {
        super("use_attestation_challenge", null, cause);
    }
}
