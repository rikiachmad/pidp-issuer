/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.port.out;

public interface AuthAdmissionControl {
    default AuthAdmissionControlResult checkAdmissionForRequests() {
        return new AuthAdmissionControlResult(true, 0);
    }
}
