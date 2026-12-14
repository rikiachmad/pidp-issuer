/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import io.github.bucket4j.Bucket;

import java.util.Optional;

public interface AdmissionControlBuckets {
    Optional<Bucket> bucket();
}
