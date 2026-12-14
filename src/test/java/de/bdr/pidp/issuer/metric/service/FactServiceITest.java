/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.service;

import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageEIDEvent;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageRefreshEvent;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.core.PidCredentialIssuedEvent;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsageEntity;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsageRepository;
import de.bdr.pidp.issuer.metric.persistence.FactPidCredentialsIssuedRepository;
import de.bdr.pidp.issuer.testdata.ClientIds;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationEventPublisher;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@SpringBootTest
public class FactServiceITest {

    @Autowired
    private ApplicationEventPublisher eventPublisher;

    @Autowired
    private DimensionService dimensionService;

    @Autowired
    private FactPidCredentialsIssuedRepository factPidCredentialsIssuedRepository;

    @Autowired
    private FactAuthUsageRepository factAuthUsageRepository;

    @Test
    void shouldPersistFactAuthUsageEIDAsync() {
        // Given
        var accessTokenID = UUID.randomUUID();
        var authUsageEID = new AuthUsageEIDEvent(accessTokenID, Instant.now());
        // When
        eventPublisher.publishEvent(authUsageEID);
        // Then
        await()
            .atMost(Duration.ofSeconds(2))
            .untilAsserted(() -> {
                var list = factAuthUsageRepository.findAll().stream().filter(e -> e.getAccessTokenJti().equals(accessTokenID)).toList();
                assertThat(list).hasSize(1);
                assertThat(list.getFirst())
                    .hasFieldOrPropertyWithValue("accessTokenJti", accessTokenID)
                    .hasFieldOrPropertyWithValue("authType", dimensionService.getAuthTypeIDForEID());
            });
    }

    @Test
    void shouldPersistFactAuthUsageRefreshAsync() {
        // Given
        var accessTokenID = UUID.randomUUID();
        var authUsageRefresh = new AuthUsageRefreshEvent(accessTokenID, Instant.now());
        // When
        eventPublisher.publishEvent(authUsageRefresh);
        // Then
        await()
            .atMost(Duration.ofSeconds(2))
            .untilAsserted(() -> {
                var list = factAuthUsageRepository.findAll().stream().filter(e -> e.getAccessTokenJti().equals(accessTokenID)).toList();
                assertThat(list).hasSize(1);
                assertThat(list.getFirst())
                    .hasFieldOrPropertyWithValue("accessTokenJti", accessTokenID)
                    .hasFieldOrPropertyWithValue("authType", dimensionService.getAuthTypeIDForRefresh());
            });
    }

    @Test
    void shouldPersistFactPidCredentialIssuedAsync() {
        // Given
        var accessTokenID = UUID.randomUUID();
        var factAuthUsageEntity = new FactAuthUsageEntity(Instant.now(), accessTokenID, 1, LocalDate.now());
        factAuthUsageRepository.saveAndFlush(factAuthUsageEntity);
        var count = 42;

        var pidCredentialIssuedEvent = new PidCredentialIssuedEvent(count,
            Instant.now(),
            accessTokenID.toString(),
            ClientIds.validClientIdForSelfSigned().toString(),
            CredentialConfigurationID.MSO_MDOC_V3);
        // When
        eventPublisher.publishEvent(pidCredentialIssuedEvent);
        // Then
        await()
            .atMost(Duration.ofSeconds(2))
            .untilAsserted(() -> {
                var list = factPidCredentialsIssuedRepository.findAll().stream().filter(e -> e.getAccessTokenJti().equals(accessTokenID)).toList();
                assertThat(list).hasSize(1);
                assertThat(list.getFirst())
                    .hasFieldOrPropertyWithValue("accessTokenJti", accessTokenID)
                    .hasFieldOrPropertyWithValue("credentialConfiguration", dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.MSO_MDOC_V3))
                    .hasFieldOrPropertyWithValue("walletSolution", ClientIds.validClientIdForSelfSigned())
                    .hasFieldOrPropertyWithValue("issuedCredentialsCount", count);
            });
    }
}
