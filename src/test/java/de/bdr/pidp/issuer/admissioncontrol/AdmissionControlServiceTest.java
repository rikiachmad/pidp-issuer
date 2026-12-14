/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AdmissionControlServiceTest {

    private AdmissionControlService subject;

    private void setup(List<AdmissionControlConfiguration.RateLimit> rateLimits) {
        setup(true, rateLimits);
    }

    private void setup(boolean enabled, List<AdmissionControlConfiguration.RateLimit> rateLimits) {
        AdmissionControlConfiguration configuration = new AdmissionControlConfiguration();
        configuration.setEnabled(enabled);
        configuration.setRateLimits(rateLimits);
        subject = new AdmissionControlService(new DefaultAdmissionControlBuckets(configuration));
    }

    private static AdmissionControlConfiguration.RateLimit rateLimit(int capacity, Duration duration) {
        var rateLimit = new AdmissionControlConfiguration.RateLimit();
        rateLimit.setCapacity(capacity);
        rateLimit.setDuration(duration);
        return rateLimit;
    }

    @Test
    void requestAdmittedWithinCapacity() {
        setup(List.of(rateLimit(3, Duration.ofMinutes(1)), rateLimit(3, Duration.ofMinutes(1))));

        var probe = subject.checkAdmissionForRequests();

        assertThat(probe).isNotNull();
        assertThat(probe.consumed()).isTrue();
        assertThat(probe.secondsToWaitForRefill()).isZero();
    }

    @Test
    void requestRejectedAfterCapacityExhausted() {
        setup(List.of(rateLimit(1, Duration.ofMinutes(1)), rateLimit(1, Duration.ofMinutes(1))));

        assertThat(subject.checkAdmissionForRequests().consumed()).isTrue();
        var exhaustedProbe = subject.checkAdmissionForRequests();

        assertThat(exhaustedProbe.consumed()).isFalse();
        assertThat(exhaustedProbe.secondsToWaitForRefill()).isGreaterThanOrEqualTo(0);
    }

    @Test
    void strictestRateLimitIsApplied() {
        // Two limits: capacity 3 (lenient) and capacity 1 (strict).
        // The strictest limit (capacity 1) must determine admission.
        var strict = rateLimit(1, Duration.ofMinutes(1));
        var lenient = rateLimit(3, Duration.ofMinutes(1));
        setup(List.of(strict, lenient));

        assertThat(subject.checkAdmissionForRequests().consumed()).isTrue();
        // The strict limit (capacity 1) is exhausted, even though the
        // more lenient limit (capacity 3) would still have capacity.
        assertThat(subject.checkAdmissionForRequests().consumed()).isFalse();
    }

    @Test
    void requestsAlwaysAdmittedWhenDisabled() {
        setup(false, List.of(rateLimit(1, Duration.ofMinutes(1))));

        for (int i = 0; i < 10; i++) {
            assertThat(subject.checkAdmissionForRequests().consumed()).isTrue();
        }
    }
}
