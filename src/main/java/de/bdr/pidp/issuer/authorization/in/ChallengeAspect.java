/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.in;

import de.bdr.pidp.issuer.authorization.config.ReadOnlyAuthMetadata;
import de.bdr.pidp.issuer.authorization.core.exception.OAuthException;
import de.bdr.pidp.issuer.authorization.core.service.AuthChallengeService;
import org.aspectj.lang.annotation.AfterReturning;
import org.aspectj.lang.annotation.AfterThrowing;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;

@Aspect
@Component
public class ChallengeAspect {
    private static final String CHALLENGE_HEADER = "OAuth-Client-Attestation-Challenge";
    private final AuthChallengeService authChallengeService;
    private final boolean challengeSupported;

    public ChallengeAspect(AuthChallengeService authChallengeService, ReadOnlyAuthMetadata authMetadata) {
        this.authChallengeService = authChallengeService;
        this.challengeSupported = authMetadata.isChallengeSupported();
    }

    @AfterThrowing(pointcut =
        "execution(* de.bdr.pidp.issuer.authorization.in.OAuthController.token(..)) || " +
            "execution(* de.bdr.pidp.issuer.authorization.in.OAuthController.refreshToken(..)) || " +
            "execution(* de.bdr.pidp.issuer.authorization.in.OAuthController.par(..))", throwing = "ex")
    public void onException(Exception ex) {
        if (challengeSupported && ex instanceof OAuthException ox) {
            var challenge = authChallengeService.provide();
            ox.addHeader(CHALLENGE_HEADER, challenge.nonce());
        }
    }

    @AfterReturning(pointcut =
        "execution(* de.bdr.pidp.issuer.authorization.in.OAuthController.par(..))",
        returning = "response")
    public void onParSuccess(Object response) {
        if (challengeSupported && response instanceof ResponseEntity<?> entity) {
            var challenge = authChallengeService.provide();
            entity.getHeaders().set(CHALLENGE_HEADER, challenge.nonce());
        }
    }
}
