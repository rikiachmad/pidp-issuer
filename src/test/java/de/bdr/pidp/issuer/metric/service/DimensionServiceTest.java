/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.service;

import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.metric.persistence.DimAuthTypePostgresAdapter;
import de.bdr.pidp.issuer.metric.persistence.DimCredentialConfigurationEntity;
import de.bdr.pidp.issuer.metric.persistence.DimCredentialConfigurationPostgresAdapter;
import de.bdr.pidp.issuer.metric.persistence.DimWalletSolutionPostgresAdapter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DimensionServiceTest {

    private static final int EID_AUTH_TYPE_ID = 1;
    private static final int REFRESH_AUTH_TYPE_ID = 2;

    @Mock
    private ClientConfigurationService clientConfigurationService;

    @Mock
    private DimWalletSolutionPostgresAdapter dimWalletSolutionPostgresAdapter;

    @Mock
    private DimCredentialConfigurationPostgresAdapter dimCredentialConfigurationPostgresAdapter;

    @Mock
    private DimAuthTypePostgresAdapter dimAuthTypePostgresAdapter;

    private static DimCredentialConfigurationEntity entity(int id, String name) {
        DimCredentialConfigurationEntity entity = new DimCredentialConfigurationEntity(name);
        entity.setId(id);
        return entity;
    }

    @Test
    @DisplayName("constructor should initialize wallet solution dimension with client names")
    void shouldInitializeWalletSolutionDimensionOnConstruction() {
        Map<UUID, String> clientNames = Map.of(
            UUID.randomUUID(), "Wallet A",
            UUID.randomUUID(), "Wallet B"
        );
        when(clientConfigurationService.getClientNames()).thenReturn(clientNames);

        new DimensionService(
            clientConfigurationService,
            dimWalletSolutionPostgresAdapter,
            dimCredentialConfigurationPostgresAdapter,
            dimAuthTypePostgresAdapter
        );

        verify(dimWalletSolutionPostgresAdapter).initializeWalletSolutionDimension(clientNames);
        verify(dimCredentialConfigurationPostgresAdapter).initializeCredentialConfigurationDimension(CredentialConfigurationID.getAllNames());
    }

    @Test
    @DisplayName("constructor should load auth type IDs for eID and Refresh")
    void shouldLoadAuthTypeIDsOnConstruction() {
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForEID()).thenReturn(EID_AUTH_TYPE_ID);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForRefresh()).thenReturn(REFRESH_AUTH_TYPE_ID);

        DimensionService dimensionService = new DimensionService(
            clientConfigurationService,
            dimWalletSolutionPostgresAdapter,
            dimCredentialConfigurationPostgresAdapter,
            dimAuthTypePostgresAdapter
        );

        assertThat(dimensionService.getAuthTypeIDForEID()).isEqualTo(EID_AUTH_TYPE_ID);
        assertThat(dimensionService.getAuthTypeIDForRefresh()).isEqualTo(REFRESH_AUTH_TYPE_ID);
    }

    @ParameterizedTest
    @EnumSource(CredentialConfigurationID.class)
    @DisplayName("getCredentialConfigurationEntityID should return the entity ID for each CredentialConfigurationID")
    void shouldReturnEntityIdForEachCredentialConfiguration(CredentialConfigurationID credentialConfigurationID) {
        int entityId = 42;
        var entities = CredentialConfigurationID.getAllNames().stream()
            .map(name -> entity(entityId, name))
            .toList();
        when(dimCredentialConfigurationPostgresAdapter.getCredentialConfigurations()).thenReturn(entities);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForEID()).thenReturn(EID_AUTH_TYPE_ID);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForRefresh()).thenReturn(REFRESH_AUTH_TYPE_ID);

        DimensionService dimensionService = new DimensionService(
            clientConfigurationService,
            dimWalletSolutionPostgresAdapter,
            dimCredentialConfigurationPostgresAdapter,
            dimAuthTypePostgresAdapter
        );

        assertThat(dimensionService.getCredentialConfigurationEntityID(credentialConfigurationID)).isEqualTo(entityId);
    }

    @Test
    @DisplayName("should return distinct entity IDs when multiple credential configurations are present")
    void shouldReturnDistinctEntityIds() {
        int idV1 = 10;
        int idV2 = 20;
        List<DimCredentialConfigurationEntity> entities = List.of(
            entity(idV1, CredentialConfigurationID.SD_JWT_V1.getName()),
            entity(idV2, CredentialConfigurationID.SD_JWT_V2.getName())
        );
        when(dimCredentialConfigurationPostgresAdapter.getCredentialConfigurations()).thenReturn(entities);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForEID()).thenReturn(EID_AUTH_TYPE_ID);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForRefresh()).thenReturn(REFRESH_AUTH_TYPE_ID);

        DimensionService dimensionService = new DimensionService(
            clientConfigurationService,
            dimWalletSolutionPostgresAdapter,
            dimCredentialConfigurationPostgresAdapter,
            dimAuthTypePostgresAdapter
        );

        assertThat(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V1)).isEqualTo(idV1);
        assertThat(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V2)).isEqualTo(idV2);
    }

    @Test
    @DisplayName("constructor should ignore credential configuration entities with unknown names")
    void shouldIgnoreUnknownCredentialConfigurationNames() {
        List<DimCredentialConfigurationEntity> entities = List.of(
            entity(10, "unknown-name"),
            entity(20, CredentialConfigurationID.SD_JWT_V1.getName())
        );
        when(dimCredentialConfigurationPostgresAdapter.getCredentialConfigurations()).thenReturn(entities);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForEID()).thenReturn(EID_AUTH_TYPE_ID);
        when(dimAuthTypePostgresAdapter.getAuthTypeIDForRefresh()).thenReturn(REFRESH_AUTH_TYPE_ID);

        DimensionService dimensionService = new DimensionService(
            clientConfigurationService,
            dimWalletSolutionPostgresAdapter,
            dimCredentialConfigurationPostgresAdapter,
            dimAuthTypePostgresAdapter
        );

        assertThat(dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.SD_JWT_V1)).isEqualTo(20);
        assertThatThrownBy(() -> dimensionService.getCredentialConfigurationEntityID(CredentialConfigurationID.MSO_MDOC_V1))
            .isInstanceOf(NullPointerException.class);
    }
}
