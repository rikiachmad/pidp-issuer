/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class MetricReplicationIntegrationTest {

    @Autowired
    private MetricReplicationProbe probe;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void shouldUseLocalCommitForAnnotatedTransaction() {

        // When
        String commitMode = probe.getCommitMode();

        // Then
        assertThat(commitMode).isEqualTo("local");
    }

    @Test
    void shouldNotChangeDefaultCommitModeAfterTransaction() {

        // Given
        String defaultMode = jdbcTemplate.queryForObject(
            "SHOW synchronous_commit",
            String.class
        );

        // When
        String commitMode = probe.getCommitMode();

        // Then
        String actualMode = jdbcTemplate.queryForObject(
            "SHOW synchronous_commit",
            String.class
        );

        assertThat(commitMode).isEqualTo("local");
        assertThat(actualMode).isEqualTo(defaultMode);
    }
}
