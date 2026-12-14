/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.in;

import de.bdr.pidp.issuer.end2end.integration.RestAssuredWebTest;
import de.bdr.pidp.issuer.end2end.requests.PushedAuthorizationRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.RefreshTokenRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.TokenRequestBuilder;
import de.bdr.pidp.issuer.end2end.steps.Steps;
import de.bdr.pidp.issuer.testdata.TestRefreshTokenIssuer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.test.util.ReflectionTestUtils;

import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

class ChallengeAspectITest extends RestAssuredWebTest {

    @Autowired
    private ChallengeAspect challengeAspect;

    private final Steps steps = new Steps();

    @Test
    void shouldIssueNewChallengeOnRefreshTokenRequest() {
        // given
        var challenge = steps.doChallenge();
        var refreshTokenDummy = TestRefreshTokenIssuer.buildRefreshToken().serialize();

        // when
        RefreshTokenRequestBuilder.valid(null, challenge.attestationChallenge(), refreshTokenDummy)
            .doRequest()
        .then()
            .status(HttpStatus.BAD_REQUEST)
            .header("OAuth-Client-Attestation-Challenge", not(emptyString()));
    }

    @Test
    void shouldIssueNewChallengeOnSuccessfulPAR() {
        // given
        var challenge = steps.doChallenge();

        // when
        PushedAuthorizationRequestBuilder.valid(challenge.attestationChallenge())
            .doRequest()
        .then()
            .status(HttpStatus.CREATED)
            .header("OAuth-Client-Attestation-Challenge", not(emptyString()));
    }

    @Test
    void shouldIssueNewChallengeOnPAR() {
        // when
        PushedAuthorizationRequestBuilder.valid(null)
            .doRequest()
        .then()
            .status(HttpStatus.BAD_REQUEST)
            .header("OAuth-Client-Attestation-Challenge", not(emptyString()));
    }

    @Test
    void shouldIssueNewChallengeOnToken() {
        // given
        var challenge = steps.doChallenge();
        var parResponse = steps.doPAR(challenge.attestationChallenge());
        var authResponse = steps.doAuthorize(parResponse.requestUri());
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState());

        // when
        TokenRequestBuilder.valid(faResponse.dpopNonce(), null)
            .doRequest()
        .then()
            .status(HttpStatus.BAD_REQUEST)
            .header("OAuth-Client-Attestation-Challenge", not(emptyString()));
    }

    @Test
    void shouldNotIssueChallengeWhenNotSupported() {
        try {
            // given
            ReflectionTestUtils.setField(challengeAspect, "challengeSupported", false);

            // when
            PushedAuthorizationRequestBuilder.valid(null)
                .doRequest()
            .then()
                .status(HttpStatus.BAD_REQUEST)
                .header("OAuth-Client-Attestation-Challenge", nullValue());
        } finally {
            ReflectionTestUtils.setField(challengeAspect, "challengeSupported", true);
        }
    }
}
