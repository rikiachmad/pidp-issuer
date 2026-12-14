/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;


@Component
public class DefaultAdmissionControlBuckets implements AdmissionControlBuckets {

    private final Optional<Bucket> bucket;

    public DefaultAdmissionControlBuckets(AdmissionControlConfiguration configuration) {
        this.bucket = createBucket(configuration.isEnabled(), configuration.getRateLimits());
    }

    @Override
    public Optional<Bucket> bucket() {
        return bucket;
    }

    private Optional<Bucket> createBucket(boolean enable, List<AdmissionControlConfiguration.RateLimit> rateLimitList) {

        // Rate limiting disabled: unlimited bucket
        if (!enable) {
            return Optional.empty();
        }

        if (rateLimitList == null || rateLimitList.isEmpty()) {
            throw new IllegalArgumentException(
                "Rate limits must be configured when admission control is enabled");
        }

        var bucketBuilder = Bucket.builder();

        for (int i = 0; i < rateLimitList.size(); i++) {
            var rateLimit = rateLimitList.get(i);

            validateRateLimit(rateLimit, i);

            bucketBuilder.addLimit(
                Bandwidth.builder()
                    .capacity(rateLimit.getCapacity())
                    .refillGreedy(
                        rateLimit.getCapacity(),
                        rateLimit.getDuration())
                    .build()
            );
        }

        return Optional.of(bucketBuilder.build());
    }

    private void validateRateLimit(AdmissionControlConfiguration.RateLimit rateLimit, int index) {

        String detail = null;

        if (rateLimit == null) {
            detail = "rate limit must not be null";
        } else if (rateLimit.getCapacity() <= 0) {
            detail = "capacity must be greater than zero";
        } else if (rateLimit.getDuration() == null) {
            detail = "duration must not be null";
        } else if (rateLimit.getDuration().isZero()
            || rateLimit.getDuration().isNegative()) {
            detail = "duration must be greater than zero";
        }

        if (detail != null) {
            throw new IllegalArgumentException(
                String.format(
                    "Invalid rate limit at index %d: %s",
                    index,
                    detail));
        }
    }
}
