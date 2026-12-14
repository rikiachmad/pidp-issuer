/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import de.bdr.pidp.issuer.authorization.port.out.AuthAdmissionControlResult;
import de.bdr.pidp.issuer.authorization.port.out.AuthAdmissionControl;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import org.jspecify.annotations.NonNull;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class AdmissionControlService implements AuthAdmissionControl {
    public static final int BUCKET_NUM_TOKENS = 1;

    private final Optional<Bucket> bucket;

    public AdmissionControlService(AdmissionControlBuckets buckets) {
        this.bucket = buckets.bucket();
    }

    @Override
    public @NonNull AuthAdmissionControlResult checkAdmissionForRequests() {
        return tryConsume(bucket);
    }

    private static @NonNull AuthAdmissionControlResult tryConsume(Optional<Bucket> bucket) {
        return bucket.map(b -> map(b.tryConsumeAndReturnRemaining(BUCKET_NUM_TOKENS)))
                .orElse(new AuthAdmissionControlResult(true, 0));
    }

    private static AuthAdmissionControlResult map(ConsumptionProbe probe) {
        return new AuthAdmissionControlResult(probe.isConsumed(), probe.getNanosToWaitForRefill() / 1_000_000_000);
    }
}
