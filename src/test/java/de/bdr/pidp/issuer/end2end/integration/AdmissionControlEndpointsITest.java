/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.end2end.integration;


import de.bdr.pidp.issuer.admissioncontrol.AdmissionControlBuckets;
import de.bdr.pidp.issuer.admissioncontrol.AdmissionControlConfiguration;
import de.bdr.pidp.issuer.eidauthmock.client.model.EidAuthMockBehaviour;
import de.bdr.pidp.issuer.end2end.requests.MockBehaviorRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.PushedAuthorizationRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.RefreshTokenRequestBuilder;
import de.bdr.pidp.issuer.end2end.steps.Steps;
import de.bdr.pidp.issuer.testdata.TestConfig;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.TimeMeter;
import io.github.bucket4j.TokensInheritanceStrategy;
import io.restassured.module.webtestclient.response.WebTestClientResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "pidi.issuance.credential-response-enc-required=false",
    "pidi.issuance.registration-cert-path=classpath:registration/sandbox-registration-certificate.jwt"
})
@Isolated
@Import(AdmissionControlEndpointsITest.AdmissionControlEndpointsTestConfig.class)
class AdmissionControlEndpointsITest extends RestAssuredWebTest {

    private static final String RETRY_AFTER_HEADER = "Retry-After";

    @Autowired
    private TestAdmissionControlBuckets testBuckets;

    @Autowired
    private TestTimeMeter testTimeMeter;

    private final Steps steps = new Steps();

    @BeforeEach
    void setUp() {
        testBuckets.resetBucket(buildConfiguration(singleLimit(10, Duration.ofMinutes(1))));
        new MockBehaviorRequestBuilder()
            .withBehavior(EidAuthMockBehaviour.SUCCESS)
            .withHost(TestConfig.getEidMockHostname())
            .doRequest();
    }

    // ------------------------------------------------------------------
    // PAR endpoint
    // ------------------------------------------------------------------

    @Nested
    @DisplayName("PAR endpoint admission control")
    class ParAdmissionControl {

        @Test
        @DisplayName("Happy path - limit is fully consumed, last request still admitted")
        void parHappyPathConsumesFullCapacity() {
            int capacity = 3;
            resetBucket(singleLimit(capacity, Duration.ofMinutes(1)));

            for (int i = 1; i <= capacity; i++) {
                WebTestClientResponse response = doParRequest();

                assertThat(response.getStatusCode())
                    .as("PAR request %d of %d should be admitted (201)", i, capacity)
                    .isEqualTo(201);
            }
        }

        @Test
        @DisplayName("Limit exceeded - 429 with a positive retry-after wait time")
        void parLimitExceededReturns429WithRetryAfter() {
            resetBucket(singleLimit(1, Duration.ofSeconds(10)));

            assertThat(doParRequest().getStatusCode()).isEqualTo(201);

            WebTestClientResponse rejected = doParRequest();

            assertThat(rejected.getStatusCode()).isEqualTo(429);

            long retryAfter = Long.parseLong(
                rejected.getHeader(RETRY_AFTER_HEADER));

            assertThat(retryAfter)
                .as("retry-after should be within (0, refillDuration]")
                .isPositive()
                .isLessThanOrEqualTo(10);
        }

        @Test
        @DisplayName("Multiple rate limits - the strictest limit determines admission")
        void parStrictestOfMultipleLimitsWins() {
            resetBucket(multipleLimits(
                rateLimit(1, Duration.ofMinutes(1)),
                rateLimit(50, Duration.ofHours(1))
            ));

            assertThat(doParRequest().getStatusCode()).isEqualTo(201);

            WebTestClientResponse rejected = doParRequest();

            assertThat(rejected.getStatusCode()).isEqualTo(429);
        }

        @Test
        @DisplayName("Limit exceeded - advancing time allows the request again")
        void parRequestSucceedsAfterAdvancingTime() {
            resetBucket(singleLimit(1, Duration.ofSeconds(2)));

            assertThat(doParRequest().getStatusCode()).isEqualTo(201);

            WebTestClientResponse rejected = doParRequest();

            assertThat(rejected.getStatusCode()).isEqualTo(429);

            long retryAfterSeconds = Long.parseLong(
                rejected.getHeader(RETRY_AFTER_HEADER));

            testTimeMeter.advance(
                Duration.ofSeconds(retryAfterSeconds + 1));

            assertThat(doParRequest().getStatusCode())
                .as("PAR request after advancing time should be admitted")
                .isEqualTo(201);
        }
    }

    // ------------------------------------------------------------------
    // Token refresh request
    // ------------------------------------------------------------------

    @Nested
    @DisplayName("Token refresh admission control")
    class TokenRefreshAdmissionControl {

        @Test
        @DisplayName("Happy path - refresh limit is fully consumed")
        void refreshHappyPathConsumesFullCapacity() {
            String refreshToken = obtainRefreshToken();
            int capacity = 2;
            resetBucket(singleLimit(capacity, Duration.ofMinutes(1)));

            for (int i = 1; i <= capacity; i++) {
                WebTestClientResponse response = doRefreshRequest(refreshToken);

                assertThat(response.getStatusCode())
                    .as("Refresh request %d of %d should be admitted (200)", i, capacity)
                    .isEqualTo(200);
            }
        }

        @Test
        @DisplayName("Limit exceeded - 429 with a positive retry-after wait time")
        void refreshLimitExceededReturns429WithRetryAfter() {
            String refreshToken = obtainRefreshToken();
            resetBucket(singleLimit(1, Duration.ofSeconds(10)));

            assertThat(doRefreshRequest(refreshToken).getStatusCode()).isEqualTo(200);

            WebTestClientResponse rejected = doRefreshRequest(refreshToken);

            assertThat(rejected.getStatusCode()).isEqualTo(429);

            long retryAfter = Long.parseLong(
                rejected.getHeader(RETRY_AFTER_HEADER));

            assertThat(retryAfter)
                .as("retry-after should be within (0, refillDuration]")
                .isPositive()
                .isLessThanOrEqualTo(10);
        }

        @Test
        @DisplayName("Limit exceeded - advancing time allows the refresh request again")
        void refreshRequestSucceedsAfterAdvancingTime() {
            String refreshToken = obtainRefreshToken();
            resetBucket(singleLimit(1, Duration.ofSeconds(2)));

            assertThat(doRefreshRequest(refreshToken).getStatusCode()).isEqualTo(200);

            WebTestClientResponse rejected = doRefreshRequest(refreshToken);

            assertThat(rejected.getStatusCode()).isEqualTo(429);

            long retryAfterSeconds = Long.parseLong(
                rejected.getHeader(RETRY_AFTER_HEADER));

            testTimeMeter.advance(
                Duration.ofSeconds(retryAfterSeconds + 1));

            assertThat(doRefreshRequest(refreshToken).getStatusCode())
                .as("Refresh request after advancing time should be admitted")
                .isEqualTo(200);
        }
    }

    // ------------------------------------------------------------------
    // Request helpers
    // ------------------------------------------------------------------

    private WebTestClientResponse doParRequest() {
        var challenge = steps.doChallenge();

        return PushedAuthorizationRequestBuilder
            .valid(challenge.attestationChallenge())
            .doRequest();
    }

    /**
     * Performs a valid token refresh request.
     * <p>
     * A fresh refresh token is obtained for every request because the
     * refresh token is rotated after successful use.
     */
    private WebTestClientResponse doRefreshRequest(String refreshToken) {

        var challenge = steps.doChallenge();

        var init = steps.doRefreshTokenInitRequest(
            refreshToken,
            challenge.attestationChallenge());

        return RefreshTokenRequestBuilder
            .valid(
                init.dpopNonce(),
                init.attestationChallenge(),
                refreshToken)
            .doRequest();
    }

    /**
     * Runs the authorization flow up to the token request and returns
     * the freshly issued refresh token.
     */
    private String obtainRefreshToken() {
        var challenge = steps.doChallenge();

        var par = steps.doPAR(
            challenge.attestationChallenge());

        var authorize = steps.doAuthorize(
            par.requestUri());

        var finish = steps.doFinishAuthorization(
            authorize.issuerState());

        var token = steps.doTokenRequest(
            finish.code(),
            finish.dpopNonce(),
            par.challenge());

        return token.refreshToken();
    }

    // ------------------------------------------------------------------
    // Bucket configuration helpers
    // ------------------------------------------------------------------

    private void resetBucket(List<AdmissionControlConfiguration.RateLimit> rateLimits) {

        testBuckets.resetBucket(buildConfiguration(rateLimits));
    }

    private static BucketConfiguration buildConfiguration(List<AdmissionControlConfiguration.RateLimit> rateLimits) {

        var configurationBuilder = BucketConfiguration.builder();

        rateLimits.forEach(rateLimit ->
            configurationBuilder.addLimit(
                Bandwidth.builder()
                    .capacity(rateLimit.getCapacity())
                    .refillGreedy(
                        rateLimit.getCapacity(),
                        rateLimit.getDuration())
                    .build()
            )
        );

        return configurationBuilder.build();
    }

    private static AdmissionControlConfiguration.RateLimit rateLimit(
        int capacity,
        Duration duration) {

        var rateLimit = new AdmissionControlConfiguration.RateLimit();
        rateLimit.setCapacity(capacity);
        rateLimit.setDuration(duration);

        return rateLimit;
    }

    private static List<AdmissionControlConfiguration.RateLimit> singleLimit(int capacity, Duration duration) {

        return List.of(rateLimit(capacity, duration));
    }

    private static List<AdmissionControlConfiguration.RateLimit> multipleLimits(
        AdmissionControlConfiguration.RateLimit... rateLimits) {

        return List.of(rateLimits);
    }


    // ------------------------------------------------------------------
    // Test configuration
    // ------------------------------------------------------------------

    @TestConfiguration(proxyBeanMethods = false)
    static class AdmissionControlEndpointsTestConfig {

        @Bean
        TestTimeMeter testTimeMeter() {
            return new TestTimeMeter();
        }

        @Bean
        @Primary
        TestAdmissionControlBuckets testAdmissionControlBuckets(
            TestTimeMeter timeMeter) {

            return new TestAdmissionControlBuckets(timeMeter);
        }
    }

    // ------------------------------------------------------------------
    // Test time meter
    // ------------------------------------------------------------------

    static class TestTimeMeter implements TimeMeter {

        private final AtomicLong currentTimeNanos = new AtomicLong();

        @Override
        public long currentTimeNanos() {
            return currentTimeNanos.get();
        }

        @Override
        public boolean isWallClockBased() {
            return false;
        }

        final void advance(Duration duration) {
            currentTimeNanos.addAndGet(duration.toNanos());
        }
    }

    // ------------------------------------------------------------------
    // Test buckets
    // ------------------------------------------------------------------

    static class TestAdmissionControlBuckets implements AdmissionControlBuckets {

        private final Bucket bucket;

        TestAdmissionControlBuckets(TestTimeMeter timeMeter) {
            // Initial config is a safety net – every test calls resetBucket() explicitly.
            this.bucket = Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(limit -> limit
                    .capacity(1)
                    .refillGreedy(1, Duration.ofMinutes(1)))
                .build();
        }

        @Override
        public Optional<Bucket> bucket() {
            return Optional.of(bucket);
        }

        void resetBucket(BucketConfiguration configuration) {
            bucket.replaceConfiguration(
                configuration,
                TokensInheritanceStrategy.RESET);
        }
    }
}
