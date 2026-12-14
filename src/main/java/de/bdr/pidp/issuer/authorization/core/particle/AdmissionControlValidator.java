/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle;

import de.bdr.pidp.issuer.authorization.core.exception.AdmissionControlRateLimitExhaustedException;
import de.bdr.pidp.issuer.authorization.port.out.AuthAdmissionControl;
import de.bdr.pidp.issuer.authorization.port.out.AuthAdmissionControlResult;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class AdmissionControlValidator {

    private final AuthAdmissionControl admissionControl;

    public void validateAdmission() {
        try {
            AuthAdmissionControlResult result = admissionControl.checkAdmissionForRequests();
            if (!result.consumed()) {
                throw new AdmissionControlRateLimitExhaustedException(result.secondsToWaitForRefill());
            }
        } catch (AdmissionControlRateLimitExhaustedException e) {
            throw e;
        } catch (RuntimeException e) {
            // An unexpected admission control error must not break the request, only log it.
            log.error("Unexpected admission control error", e);
        }
    }
}
