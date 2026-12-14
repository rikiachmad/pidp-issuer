/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core;

import com.nimbusds.jose.jwk.JWK;
import de.bdr.pidp.issuer.issuance.ConfigTestData;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.core.service.CredentialCreator;
import de.bdr.pidp.issuer.issuance.out.rs.PIDLifecycleAdapter;
import de.bdr.pidp.issuer.issuance.out.sls.StatusListAdapter;
import de.bdr.pidp.issuer.testdata.PidTestData;
import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.parallel.Isolated;
import org.mockito.MockitoAnnotations;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static de.bdr.pidp.issuer.issuance.core.CredentialCreationService.PID_ISSUED_MSG;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(OutputCaptureExtension.class)
@Isolated
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CredentialCreationServiceOutputTest {

    private static final String REFRESH_TOKEN_ID = UUID.randomUUID().toString();

    private static final CredentialConfigurationID supportedID = CredentialConfigurationID.MSO_MDOC_V3;
    private static final StatusListAdapter statusListAdapter = mock(StatusListAdapter.class);
    private static final CredentialCreator credentialCreator = mock(CredentialCreator.class);
    private static final PIDLifecycleAdapter pidLifecycleAdapter = mock(PIDLifecycleAdapter.class);

    private static CredentialCreationService subject;

    private AutoCloseable closeable;

    @BeforeAll
    void beforeAll() {
        closeable = MockitoAnnotations.openMocks(this);
        Map<CredentialConfigurationID, CredentialCreator> creators = Map.of(
            supportedID, credentialCreator
        );
        subject = new CredentialCreationService(statusListAdapter, creators, pidLifecycleAdapter, ConfigTestData.ISSUANCE_CONFIG);
    }

    @AfterAll
    void afterAll() throws Exception {
        closeable.close();
    }

    @Test
    void createMultipleCredentials(CapturedOutput output) {
        // Given
        int count = 3;
        var exp = Instant.now().plus(60, ChronoUnit.DAYS).truncatedTo(ChronoUnit.DAYS);
        var expectedCredentials = List.of("cred1", "cred2", "cred3");
        var statusReferences = List.of(new StatusReference("stat-uri", 0), new StatusReference("stat-uri", 1), new StatusReference("stat-uri", 2));

        when(statusListAdapter.acquireFreeIndices(count, exp)).thenReturn(statusReferences);
        when(credentialCreator.create(any(), any(), any()))
            .thenReturn(List.of(expectedCredentials.get(0), expectedCredentials.get(1), expectedCredentials.get(2)));

        var bindingKeys = List.of(mock(JWK.class), mock(JWK.class), mock(JWK.class));
        var identityData = PidTestData.TEST_IDENTITY_DATA;

        // When
        subject.buildCredentials(bindingKeys, identityData, supportedID, REFRESH_TOKEN_ID);

        // Then
        assertThat(StringUtils.countMatches(output.getOut(), PID_ISSUED_MSG)).isEqualTo(count);
    }
}
