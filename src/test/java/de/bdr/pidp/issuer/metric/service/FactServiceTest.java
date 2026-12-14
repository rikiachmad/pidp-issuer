/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageEIDEvent;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageRefreshEvent;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.core.PidCredentialIssuedEvent;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsageEntity;
import de.bdr.pidp.issuer.metric.persistence.FactAuthUsagePostgresAdapter;
import de.bdr.pidp.issuer.metric.persistence.FactPidCredentialsIssuedEntity;
import de.bdr.pidp.issuer.metric.persistence.FactPidCredentialsIssuedPostgresAdapter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.ZoneId;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@Isolated
class FactServiceTest {

    private static final ZoneId BERLIN_ZONE = ZoneId.of("Europe/Berlin");
    private static final String LOGGER_NAME = "de.bdr.pidp.issuer.metric.service.FactService";

    @Mock
    private DimensionService dimensionService;

    @Mock
    private FactAuthUsagePostgresAdapter factAuthUsagePostgresAdapter;

    @Mock
    private FactPidCredentialsIssuedPostgresAdapter factPidCredentialsIssuedPostgresAdapter;

    @InjectMocks
    private FactService factService;

    private Logger factServiceLogger;
    private ListAppender<ILoggingEvent> listAppender;

    @BeforeEach
    void setUpLogCapture() {
        factServiceLogger = (Logger) LoggerFactory.getLogger(FactService.class);
        listAppender = new ListAppender<>();
        listAppender.start();
        factServiceLogger.addAppender(listAppender);
    }

    @AfterEach
    void tearDownLogCapture() {
        factServiceLogger.detachAppender(listAppender);
        listAppender.stop();
    }

    // ─── Parallel-safe log helpers ──────────────────────────────────────────

    private void resetLogBuffer() {
        listAppender.list.clear();
    }

    private void assertWarnLogged(String messageFragment, Throwable expectedCause) {
        assertThat(listAppender.list)
            .anySatisfy(e -> {
                if (e.getLevel() == Level.WARN && LOGGER_NAME.equals(e.getLoggerName())) {
                    assertThat(e.getFormattedMessage()).contains(messageFragment);
                    var tp = e.getThrowableProxy();
                    assertThat(tp).isNotNull();
                    assertThat(tp.getClassName()).isEqualTo(expectedCause.getClass().getName());
                    assertThat(tp.getMessage()).isEqualTo(expectedCause.getMessage());
                }
            });
    }

    private void assertWarnLoggedWithThrowableType(String messageFragment, Class<? extends Throwable> throwableType) {
        assertThat(listAppender.list)
            .anySatisfy(e -> {
                if (e.getLevel() == Level.WARN && LOGGER_NAME.equals(e.getLoggerName())) {
                    assertThat(e.getFormattedMessage()).contains(messageFragment);
                    var tp = e.getThrowableProxy();
                    assertThat(tp).isNotNull();
                    assertThat(tp.getClassName()).isEqualTo(throwableType.getName());
                }
            });
    }
    private void assertNoWarnLogged() {
        assertThat(listAppender.list)
            .noneMatch(e -> e.getLevel() == Level.WARN && LOGGER_NAME.equals(e.getLoggerName()));
    }

    // ─── processAuthUsageEIDEvent ───────────────────────────────────────────

    @Nested
    @DisplayName("processAuthUsageEIDEvent")
    class ProcessAuthUsageEIDEvent {

        private AuthUsageEIDEvent event;
        private final UUID accessTokenId = UUID.randomUUID();
        private final Instant createdAt = Instant.parse("2025-06-15T10:30:00Z");
        private final int expectedAuthTypeId = 1;

        @BeforeEach
        void setUp() {
            event = new AuthUsageEIDEvent(accessTokenId, createdAt);
        }

        @Test
        @DisplayName("should save FactAuthUsageEntity with correct values")
        void shouldSaveAuthUsageWithCorrectValues() {
            when(dimensionService.getAuthTypeIDForEID()).thenReturn(expectedAuthTypeId);

            factService.processAuthUsageEIDEvent(event);

            ArgumentCaptor<FactAuthUsageEntity> captor = ArgumentCaptor.forClass(FactAuthUsageEntity.class);
            verify(factAuthUsagePostgresAdapter).saveAuthUsage(captor.capture());

            FactAuthUsageEntity saved = captor.getValue();
            assertThat(saved.getCreatedAt()).isEqualTo(createdAt);
            assertThat(saved.getAccessTokenJti()).isEqualTo(accessTokenId);
            assertThat(saved.getAuthType()).isEqualTo(expectedAuthTypeId);
            assertThat(saved.getDate()).isEqualTo(createdAt.atZone(BERLIN_ZONE).toLocalDate());
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when adapter fails")
        void shouldNotPropagateExceptionOnAdapterFailure() {
            when(dimensionService.getAuthTypeIDForEID()).thenReturn(expectedAuthTypeId);
            RuntimeException dbException = new RuntimeException("DB connection lost");
            doThrow(dbException)
                .when(factAuthUsagePostgresAdapter).saveAuthUsage(any());

            resetLogBuffer();

            assertThatCode(() -> factService.processAuthUsageEIDEvent(event))
                .doesNotThrowAnyException();
            assertWarnLogged("Error at save metric: AuthUsage for eID", dbException);
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when dimension service fails")
        void shouldLogWarnWhenDimensionServiceFails() {
            RuntimeException dimException = new RuntimeException("Dimension not found");
            when(dimensionService.getAuthTypeIDForEID())
                .thenThrow(dimException);

            resetLogBuffer();
            factService.processAuthUsageEIDEvent(event);

            verify(factAuthUsagePostgresAdapter, never()).saveAuthUsage(any());
            assertWarnLogged("Error at save metric: AuthUsage for eID", dimException);
        }

        @Test
        @DisplayName("should not log WARN on success")
        void shouldNotLogWarnOnSuccess() {
            when(dimensionService.getAuthTypeIDForEID()).thenReturn(expectedAuthTypeId);

            resetLogBuffer();
            factService.processAuthUsageEIDEvent(event);

            assertNoWarnLogged();
        }
    }

    // ─── processAuthUsageRefreshEvent ───────────────────────────────────────

    @Nested
    @DisplayName("processAuthUsageRefreshEvent")
    class ProcessAuthUsageRefreshEvent {

        private AuthUsageRefreshEvent event;
        private final UUID accessTokenId = UUID.randomUUID();
        private final Instant createdAt = Instant.parse("2025-07-20T14:45:00Z");
        private final int expectedAuthTypeId = 2;

        @BeforeEach
        void setUp() {
            event = new AuthUsageRefreshEvent(accessTokenId, createdAt);
        }

        @Test
        @DisplayName("should save FactAuthUsageEntity with refresh auth type")
        void shouldSaveAuthUsageWithRefreshAuthType() {
            when(dimensionService.getAuthTypeIDForRefresh()).thenReturn(expectedAuthTypeId);

            factService.processAuthUsageRefreshEvent(event);

            ArgumentCaptor<FactAuthUsageEntity> captor = ArgumentCaptor.forClass(FactAuthUsageEntity.class);
            verify(factAuthUsagePostgresAdapter).saveAuthUsage(captor.capture());

            FactAuthUsageEntity saved = captor.getValue();
            assertThat(saved.getCreatedAt()).isEqualTo(createdAt);
            assertThat(saved.getAccessTokenJti()).isEqualTo(accessTokenId);
            assertThat(saved.getAuthType()).isEqualTo(expectedAuthTypeId);
            assertThat(saved.getDate()).isEqualTo(createdAt.atZone(BERLIN_ZONE).toLocalDate());
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when adapter fails")
        void shouldLogWarnWhenAdapterFails() {
            when(dimensionService.getAuthTypeIDForRefresh()).thenReturn(expectedAuthTypeId);
            RuntimeException dbException = new RuntimeException("DB timeout");
            doThrow(dbException)
                .when(factAuthUsagePostgresAdapter).saveAuthUsage(any());

            resetLogBuffer();
            factService.processAuthUsageRefreshEvent(event);

            assertWarnLogged("Error at save metric: AuthUsage for Refresh", dbException);
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when dimension service fails")
        void shouldLogWarnWhenDimensionServiceFails() {
            RuntimeException dimException = new RuntimeException("Dimension not found");
            when(dimensionService.getAuthTypeIDForRefresh())
                .thenThrow(dimException);

            resetLogBuffer();
            factService.processAuthUsageRefreshEvent(event);

            verify(factAuthUsagePostgresAdapter, never()).saveAuthUsage(any());
            assertWarnLogged("Error at save metric: AuthUsage for Refresh", dimException);
        }

        @Test
        @DisplayName("should not log WARN on success")
        void shouldNotLogWarnOnSuccess() {
            when(dimensionService.getAuthTypeIDForRefresh()).thenReturn(expectedAuthTypeId);

            resetLogBuffer();
            factService.processAuthUsageRefreshEvent(event);

            assertNoWarnLogged();
        }
    }

    // ─── processPidCredentialIssuedEvent ────────────────────────────────────

    @Nested
    @DisplayName("processPidCredentialIssuedEvent")
    class ProcessPidCredentialIssuedEvent {

        private final String accessTokenId = UUID.randomUUID().toString();
        private final String clientId = UUID.randomUUID().toString();
        private final int issuedCount = 5;
        private final Instant issuedAt = Instant.parse("2025-08-01T09:00:00Z");
        private final int expectedEntityId = 42;

        @ParameterizedTest
        @EnumSource(CredentialConfigurationID.class)
        @DisplayName("should save FactPidCredentialsIssuedEntity for each CredentialConfigurationID")
        void shouldSavePidCredentialsIssuedForAllCredentialConfigurations(CredentialConfigurationID credentialConfigId) {
            PidCredentialIssuedEvent event = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, accessTokenId, clientId, credentialConfigId
            );
            when(dimensionService.getCredentialConfigurationEntityID(credentialConfigId))
                .thenReturn(expectedEntityId);

            factService.processPidCredentialIssuedEvent(event);

            ArgumentCaptor<FactPidCredentialsIssuedEntity> captor =
                ArgumentCaptor.forClass(FactPidCredentialsIssuedEntity.class);
            verify(factPidCredentialsIssuedPostgresAdapter).savePidCredentialsIssued(captor.capture());

            FactPidCredentialsIssuedEntity saved = captor.getValue();
            assertThat(saved.getIssuedCredentialsCount()).isEqualTo(issuedCount);
            assertThat(saved.getIssuedAt()).isEqualTo(issuedAt);
            assertThat(saved.getAccessTokenJti()).isEqualTo(UUID.fromString(accessTokenId));
            assertThat(saved.getWalletSolution()).isEqualTo(UUID.fromString(clientId));
            assertThat(saved.getCredentialConfiguration()).isEqualTo(expectedEntityId);
            assertThat(saved.getDate()).isEqualTo(issuedAt.atZone(BERLIN_ZONE).toLocalDate());
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when adapter fails")
        void shouldLogWarnWhenAdapterFails() {
            PidCredentialIssuedEvent event = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, accessTokenId, clientId, CredentialConfigurationID.SD_JWT_V1
            );
            when(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V1))
                .thenReturn(expectedEntityId);
            RuntimeException dbException = new RuntimeException("DB write failed");
            doThrow(dbException)
                .when(factPidCredentialsIssuedPostgresAdapter).savePidCredentialsIssued(any());

            resetLogBuffer();
            factService.processPidCredentialIssuedEvent(event);

            assertWarnLogged("Error at save metric: PidCredentialsIssued", dbException);
        }

        @Test
        @DisplayName("should log WARN with EventCode when accessTokenID is not a valid UUID")
        void shouldLogWarnWhenAccessTokenIdIsInvalidUUID() {
            PidCredentialIssuedEvent invalidEvent = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, "not-a-uuid", clientId, CredentialConfigurationID.SD_JWT_V3
            );
            when(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V3))
                .thenReturn(expectedEntityId);

            resetLogBuffer();

            assertThatCode(() -> factService.processPidCredentialIssuedEvent(invalidEvent))
                .doesNotThrowAnyException();
            verify(factPidCredentialsIssuedPostgresAdapter, never()).savePidCredentialsIssued(any());
            assertWarnLoggedWithThrowableType("Error at save metric: PidCredentialsIssued",
                IllegalArgumentException.class);
        }

        @Test
        @DisplayName("should log WARN with EventCode when clientID is not a valid UUID")
        void shouldLogWarnWhenClientIdIsInvalidUUID() {
            PidCredentialIssuedEvent invalidEvent = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, accessTokenId, "not-a-uuid", CredentialConfigurationID.MSO_MDOC_V3
            );
            when(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.MSO_MDOC_V3))
                .thenReturn(expectedEntityId);

            resetLogBuffer();

            assertThatCode(() -> factService.processPidCredentialIssuedEvent(invalidEvent))
                .doesNotThrowAnyException();
            verify(factPidCredentialsIssuedPostgresAdapter, never()).savePidCredentialsIssued(any());
            assertWarnLoggedWithThrowableType("Error at save metric: PidCredentialsIssued",
                IllegalArgumentException.class);
        }

        @Test
        @DisplayName("should log WARN with EventCode and cause when dimension service fails")
        void shouldLogWarnWhenDimensionServiceFails() {
            PidCredentialIssuedEvent event = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, accessTokenId, clientId, CredentialConfigurationID.MSO_MDOC_V1
            );
            RuntimeException dimException = new RuntimeException("Config not found");
            when(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.MSO_MDOC_V1))
                .thenThrow(dimException);

            resetLogBuffer();
            factService.processPidCredentialIssuedEvent(event);

            verify(factPidCredentialsIssuedPostgresAdapter, never()).savePidCredentialsIssued(any());
            assertWarnLogged("Error at save metric: PidCredentialsIssued", dimException);
        }

        @Test
        @DisplayName("should not log WARN on success")
        void shouldNotLogWarnOnSuccess() {
            PidCredentialIssuedEvent event = new PidCredentialIssuedEvent(
                issuedCount, issuedAt, accessTokenId, clientId, CredentialConfigurationID.SD_JWT_V2
            );
            when(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V2))
                .thenReturn(expectedEntityId);

            resetLogBuffer();
            factService.processPidCredentialIssuedEvent(event);

            assertNoWarnLogged();
        }
    }
}
