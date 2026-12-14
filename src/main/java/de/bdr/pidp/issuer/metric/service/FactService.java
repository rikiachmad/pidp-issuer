/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.service;

import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageEIDEvent;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageRefreshEvent;
import de.bdr.pidp.issuer.base.logging.EventCode;
import de.bdr.pidp.issuer.issuance.core.PidCredentialIssuedEvent;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsageEntity;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsagePostgresAdapter;
import de.bdr.pidp.issuer.metric.persistence.FactPidCredentialsIssuedEntity;
import de.bdr.pidp.issuer.metric.persistence.FactPidCredentialsIssuedPostgresAdapter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.time.ZoneId;
import java.util.UUID;

@Service
@Slf4j
@RequiredArgsConstructor
public class FactService {
    private static final ZoneId BERLIN_ZONE = ZoneId.of("Europe/Berlin");

    private final DimensionService dimensionService;

    private final FactAuthUsagePostgresAdapter factAuthUsagePostgresAdapter;
    private final FactPidCredentialsIssuedPostgresAdapter factPidCredentialsIssuedPostgresAdapter;

    @Async
    @EventListener
    public void processAuthUsageEIDEvent(AuthUsageEIDEvent event) {
        try {
            int authTypeId = dimensionService.getAuthTypeIDForEID();
            var fact = new FactAuthUsageEntity(
                event.createdAt(),
                event.accessTokenID(),
                authTypeId,
                event.createdAt().atZone(BERLIN_ZONE).toLocalDate()
            );

            factAuthUsagePostgresAdapter.saveAuthUsage(fact);
        } catch (Exception ex) {
            log.atWarn()
                .addKeyValue(EventCode.KEY, EventCode.EVENT_SAVE_METRIC_FAILED)
                .setMessage("Error at save metric: AuthUsage for eID")
                .setCause(ex)
                .log();
        }
    }

    @Async
    @EventListener
    public void processAuthUsageRefreshEvent(AuthUsageRefreshEvent event) {
        try {
            int authTypeId = dimensionService.getAuthTypeIDForRefresh();
            var fact = new FactAuthUsageEntity(
                event.createdAt(),
                event.accessTokenID(),
                authTypeId,
                event.createdAt().atZone(BERLIN_ZONE).toLocalDate()
            );

            factAuthUsagePostgresAdapter.saveAuthUsage(fact);
        } catch (Exception ex) {
            log.atWarn()
                .addKeyValue(EventCode.KEY, EventCode.EVENT_SAVE_METRIC_FAILED)
                .setMessage("Error at save metric: AuthUsage for Refresh")
                .setCause(ex)
                .log();
        }
    }

    @Async
    @EventListener
    public void processPidCredentialIssuedEvent(PidCredentialIssuedEvent event) {
        try {
            int credentialConfigurationEntityID = dimensionService.getCredentialConfigurationEntityID(event.credentialConfigurationID());

            var fact = new FactPidCredentialsIssuedEntity(
                event.issuedCredentialsCount(),
                event.issuedAt(),
                UUID.fromString(event.accessTokenID()),
                UUID.fromString(event.clientID()),
                credentialConfigurationEntityID,
                event.issuedAt().atZone(BERLIN_ZONE).toLocalDate()
            );

            factPidCredentialsIssuedPostgresAdapter.savePidCredentialsIssued(fact);
        } catch (Exception ex) {
            log.atWarn()
                .addKeyValue(EventCode.KEY, EventCode.EVENT_SAVE_METRIC_FAILED)
                .setMessage("Error at save metric: PidCredentialsIssued")
                .setCause(ex)
                .log();
        }
    }
}
