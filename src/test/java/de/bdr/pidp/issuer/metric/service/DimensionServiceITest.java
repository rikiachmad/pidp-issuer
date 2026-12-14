/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.service;

import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

@SpringBootTest
class DimensionServiceITest {

    private static final int EID_AUTH_TYPE_ID = 1;
    private static final int REFRESH_AUTH_TYPE_ID = 2;

    @Autowired
    private DimensionService dimensionService;

    @Test
    void shouldInitializeAuthTypes() {
        assertThat(dimensionService.getAuthTypeIDForEID()).isEqualTo(EID_AUTH_TYPE_ID);
        assertThat(dimensionService.getAuthTypeIDForRefresh()).isEqualTo(REFRESH_AUTH_TYPE_ID);
    }


    @ParameterizedTest
    @EnumSource(CredentialConfigurationID.class)
    void shouldReturnEntityIdForEachCredentialConfiguration(CredentialConfigurationID credentialConfigurationID) {
        assertThatCode(() -> dimensionService.getCredentialConfigurationEntityID(credentialConfigurationID))
            .doesNotThrowAnyException();

        assertThat(dimensionService.getCredentialConfigurationEntityID(credentialConfigurationID))
            .isBetween(1, CredentialConfigurationID.getAllNames().size());
    }
}
