/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;

@RequiredArgsConstructor
@Component
public class DimCredentialConfigurationPostgresAdapter {
    private final DimCredentialConfigurationRepository dimCredentialConfigurationRepository;

    @Transactional
    public void initializeCredentialConfigurationDimension(List<String> names) {
        List<String> sortedNames = new ArrayList<>(names);
        sortedNames.sort(null);
        for (String name : sortedNames) {
            dimCredentialConfigurationRepository.insertIfAbsent(name);
        }
    }

    public List<DimCredentialConfigurationEntity> getCredentialConfigurations() {
        return dimCredentialConfigurationRepository.findAll();
    }
}

