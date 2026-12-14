/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.UUID;

/**
 * Dimension table for wallet solution identifiers.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "dim_wallet_solution")
public class DimWalletSolutionEntity {

    @Id
    @Column(name = "client_id", nullable = false, updatable = false)
    private UUID clientID;

    @Column(name = "wallet_solution_name", nullable = false, unique = true)
    private String walletSolutionName;
}
