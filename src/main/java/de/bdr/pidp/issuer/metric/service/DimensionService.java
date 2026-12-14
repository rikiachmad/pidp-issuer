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
import lombok.Getter;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
public class DimensionService {
    private final Map<CredentialConfigurationID, Integer> credentialConfigurationIDMap;
    @Getter
    private final int authTypeIDForEID;
    @Getter
    private final int authTypeIDForRefresh;

    public DimensionService(ClientConfigurationService clientConfigurationService,
                            DimWalletSolutionPostgresAdapter dimWalletSolutionPostgresAdapter,
                            DimCredentialConfigurationPostgresAdapter dimCredentialConfigurationPostgresAdapter,
                            DimAuthTypePostgresAdapter dimAuthTypePostgresAdapter) {
        // initialize dimensions
        dimWalletSolutionPostgresAdapter.initializeWalletSolutionDimension(clientConfigurationService.getClientNames());
        dimCredentialConfigurationPostgresAdapter.initializeCredentialConfigurationDimension(CredentialConfigurationID.getAllNames());

        // load dimensions data
        credentialConfigurationIDMap = createCredentialConfigurationMap(dimCredentialConfigurationPostgresAdapter.getCredentialConfigurations());
        authTypeIDForEID = dimAuthTypePostgresAdapter.getAuthTypeIDForEID();
        authTypeIDForRefresh = dimAuthTypePostgresAdapter.getAuthTypeIDForRefresh();
    }

    private Map<CredentialConfigurationID, Integer> createCredentialConfigurationMap(List<DimCredentialConfigurationEntity> credentialConfigurations) {
        return credentialConfigurations.stream()
            .filter(entity ->
                CredentialConfigurationID.getCredentialConfigurationID(entity.getCredentialConfigurationIdName()).isPresent())
            .collect(Collectors.toConcurrentMap(
                entity ->
                    CredentialConfigurationID.getCredentialConfigurationID(entity.getCredentialConfigurationIdName()).orElseThrow(),
                DimCredentialConfigurationEntity::getId
            ));
    }

    public int getCredentialConfigurationEntityID(CredentialConfigurationID credentialConfigurationID) {
        return credentialConfigurationIDMap.get(credentialConfigurationID);
    }
}
