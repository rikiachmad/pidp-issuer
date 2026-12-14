/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.admissioncontrol;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

@Getter
@Setter
@Validated
@Configuration
@ConfigurationProperties(prefix = "pidi.admission-control")
public class AdmissionControlConfiguration {

    private boolean enabled;

    /**
     * The rate limits applied to this rule. Multiple rate limits can be defined.
     */
    private List<RateLimit> rateLimits;

    @Getter
    @Setter
    public static class RateLimit {

        /**
         * The number of allowed requests within the given time period.
         */
        private int capacity;

        /**
         * The duration of the time period.
         */
        private Duration duration;
    }
}
