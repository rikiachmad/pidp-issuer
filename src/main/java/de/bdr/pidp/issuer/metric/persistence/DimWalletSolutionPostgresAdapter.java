/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

@RequiredArgsConstructor
@Component
public class DimWalletSolutionPostgresAdapter {
    private final DimWalletSolutionRepository dimWalletSolutionRepository;

    @Transactional
    public void initializeWalletSolutionDimension(Map<UUID, String> walletSolutions) {
        new TreeMap<>(walletSolutions).forEach(dimWalletSolutionRepository::insertIfAbsent);
    }
}
