/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.exception;

import lombok.Getter;

@Getter
public class AdmissionControlRateLimitExhaustedException extends RuntimeException {

    private final long secondsToWaitForRefill;

    public AdmissionControlRateLimitExhaustedException(long secondsToWaitForRefill) {
        this.secondsToWaitForRefill = secondsToWaitForRefill;
    }
}
