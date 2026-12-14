/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.end2end.integration;

import de.bdr.pidp.issuer.eidauthmock.client.model.EidAuthMockBehaviour;
import de.bdr.pidp.issuer.end2end.requests.MockBehaviorRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.TokenRequestBuilder;
import de.bdr.pidp.issuer.end2end.steps.Steps;
import de.bdr.pidp.issuer.testdata.TestConfig;
import io.restassured.module.webtestclient.response.WebTestClientResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.parallel.Isolated;
import org.springframework.http.HttpStatus;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Integration test that verifies an authorization code can only be redeemed once (OAuth 2.0 §4.1.2).
 * <p>
 * Simulates two concurrent token requests using the same authorization code.
 * Exactly one must succeed (HTTP 200), the other must be rejected (HTTP 400).
 */
@Isolated
@TestInstance(TestInstance.Lifecycle.PER_METHOD)
class TokenServiceConcurrencyITest extends RestAssuredWebTest {

    private final Steps steps = new Steps();

    @BeforeEach
    void setUp() {
        new MockBehaviorRequestBuilder()
            .withBehavior(EidAuthMockBehaviour.SUCCESS)
            .withHost(TestConfig.getEidMockHostname())
            .doRequest();
    }

    @Test
    @DisplayName("Authorization code must be redeemed only once - concurrent requests")
    void authorizationCodeMustBeSingleUse() throws Exception {
        // given - run full flow to obtain a valid authorization code
        var challenge = steps.doChallenge();
        var parResponse = steps.doPAR(challenge.attestationChallenge());
        var authResponse = steps.doAuthorize(parResponse.requestUri());
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState());

        String authorizationCode = faResponse.code();
        String dpopNonce = faResponse.dpopNonce();

        // when - fire two concurrent token requests with the same authorization code
        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch startLatch = new CountDownLatch(1);
        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger errorCount = new AtomicInteger(0);

        try {
            WebTestClientResponse[] responses = new WebTestClientResponse[2];

            CompletableFuture<Void>[] futures = new CompletableFuture[2];
            for (int i = 0; i < 2; i++) {
                final int idx = i;
                futures[i] = CompletableFuture.runAsync(() -> {
                    try {
                        startLatch.await();
                    } catch (InterruptedException _) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    var tokChallenge = steps.doChallenge();
                    var response = TokenRequestBuilder.valid(dpopNonce, tokChallenge.attestationChallenge())
                        .withAuthorizationCode(authorizationCode)
                        .doRequest();
                    responses[idx] = response;
                    if (response.getStatusCode() == HttpStatus.OK.value()) {
                        successCount.incrementAndGet();
                    } else {
                        errorCount.incrementAndGet();
                    }
                }, executor);
            }

            // Release both threads at the same time to maximize the race window
            startLatch.countDown();

            CompletableFuture.allOf(futures).get(5, TimeUnit.SECONDS);

            // then - exactly one request succeeds, the other is rejected
            assertThat(successCount.get())
                .as("Exactly one token request should succeed, but %d succeeded", successCount.get())
                .isEqualTo(1);
            assertThat(errorCount.get())
                .as("Exactly one token request should fail, but %d failed", errorCount.get())
                .isEqualTo(1);

            // The failed request must return HTTP 400 with error code "invalid_grant"
            for (var response : responses) {
                if (response.getStatusCode() != HttpStatus.OK.value()) {
                    assertThat(response.getStatusCode())
                        .as("Failed request should return 400")
                        .isEqualTo(HttpStatus.BAD_REQUEST.value());
                    assertThat(response.jsonPath().getString("error"))
                        .as("Failed request should return error code 'invalid_grant'")
                        .isEqualTo("invalid_grant");
                    assertThat(response.jsonPath().getString("error_description"))
                        .as("Failed request should return a descriptive error message")
                        .contains("single-use");
                }
            }
        } finally {
            executor.shutdownNow();
        }
    }
}
