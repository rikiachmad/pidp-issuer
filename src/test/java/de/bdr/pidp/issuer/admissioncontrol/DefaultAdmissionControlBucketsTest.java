/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import io.github.bucket4j.Bucket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

class DefaultAdmissionControlBucketsTest {

    private static AdmissionControlConfiguration.RateLimit rateLimit(int capacity, Duration duration) {
        var rateLimit = new AdmissionControlConfiguration.RateLimit();
        rateLimit.setCapacity(capacity);
        rateLimit.setDuration(duration);
        return rateLimit;
    }

    private static AdmissionControlConfiguration configuration(boolean enabled, List<AdmissionControlConfiguration.RateLimit> rateLimits) {
        var configuration = new AdmissionControlConfiguration();
        configuration.setEnabled(enabled);
        configuration.setRateLimits(rateLimits);
        return configuration;
    }

    // ---- disabled / empty bucket ----

    @Test
    void bucketIsEmptyWhenAdmissionControlDisabled() {
        var subject = new DefaultAdmissionControlBuckets(
            configuration(false, List.of(rateLimit(10, Duration.ofMinutes(1)))));

        Optional<Bucket> bucket = subject.bucket();

        assertThat(bucket).isEmpty();
    }

    // ---- enabled but missing rate limits ----

    @Test
    void throwsWhenEnabledButRateLimitsIsNull() {
        var configuration = configuration(true, null);

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Rate limits must be configured");
    }

    @Test
    void throwsWhenEnabledButRateLimitsAreEmpty() {
        var configuration = configuration(true, List.of());

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Rate limits must be configured");
    }

    // ---- valid configuration builds a working bucket ----

    @Test
    void buildsBucketWithSingleRateLimit() {
        var subject = new DefaultAdmissionControlBuckets(
            configuration(true, List.of(rateLimit(3, Duration.ofMinutes(1)))));

        Optional<Bucket> bucket = subject.bucket();

        assertThat(bucket).isPresent();
    }

    @Test
    void buildsBucketWithMultipleRateLimitsWhereStrictestApplies() {
        var subject = new DefaultAdmissionControlBuckets(
            configuration(true, List.of(
                rateLimit(1, Duration.ofMinutes(1)),
                rateLimit(10, Duration.ofHours(1)))));

        Bucket bucket = subject.bucket().orElseThrow();

        // The strictest limit (capacity 1) must govern admission, even though
        // the lenient limit (capacity 10) would allow more.
        assertThat(bucket.tryConsume(1)).isTrue();
        assertThat(bucket.tryConsume(1)).isFalse();
    }

    @Test
    void bucketAdmitsUpToCapacity() {
        var subject = new DefaultAdmissionControlBuckets(
            configuration(true, List.of(rateLimit(2, Duration.ofMinutes(1)))));

        Bucket bucket = subject.bucket().orElseThrow();

        assertThat(bucket.tryConsume(2)).isTrue();
        assertThat(bucket.tryConsume(1)).isFalse();
    }

    // ---- validateRateLimit: null entries ----

    @Test
    void throwsWhenRateLimitEntryIsNull() {
        var rateLimits = new ArrayList<AdmissionControlConfiguration.RateLimit>();
        rateLimits.add(null);
        var configuration = configuration(true, rateLimits);

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("rate limit must not be null")
            .hasMessageContaining("index 0");
    }

    // ---- validateRateLimit: capacity ----

    @ParameterizedTest
    @ValueSource(ints = {0, -1, -100})
    void throwsWhenCapacityIsNotPositive(int capacity) {
        var rateLimit = rateLimit(capacity, Duration.ofMinutes(1));
        var configuration = configuration(true, List.of(rateLimit));

        var throwable = catchThrowableOfType(IllegalArgumentException.class,
            () -> new DefaultAdmissionControlBuckets(configuration));

        assertThat(throwable).isNotNull();
        assertThat(throwable.getMessage())
            .contains("capacity must be greater than zero")
            .contains("index 0");
    }

    // ---- validateRateLimit: duration null ----

    @Test
    void throwsWhenDurationIsNull() {
        var rateLimit = rateLimit(3, null);
        var configuration = configuration(true, List.of(rateLimit));

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("duration must not be null")
            .hasMessageContaining("index 0");
    }

    // ---- validateRateLimit: duration zero / negative ----

    @Test
    void throwsWhenDurationIsZero() {
        var rateLimit = rateLimit(3, Duration.ZERO);
        var configuration = configuration(true, List.of(rateLimit));

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("duration must be greater than zero")
            .hasMessageContaining("index 0");
    }

    @Test
    void throwsWhenDurationIsNegative() {
        var rateLimit = rateLimit(3, Duration.ofSeconds(-5));
        var configuration = configuration(true, List.of(rateLimit));

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("duration must be greater than zero")
            .hasMessageContaining("index 0");
    }

    // ---- validation error reporting points to the correct index ----

    @Test
    void reportsCorrectIndexWhenSecondRateLimitIsInvalid() {
        var validFirst = rateLimit(3, Duration.ofMinutes(1));
        var invalidSecond = rateLimit(0, Duration.ofMinutes(1));
        var configuration = configuration(true, List.of(validFirst, invalidSecond));

        assertThatThrownBy(() -> new DefaultAdmissionControlBuckets(configuration))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("index 1")
            .hasMessageContaining("capacity must be greater than zero");
    }
}
