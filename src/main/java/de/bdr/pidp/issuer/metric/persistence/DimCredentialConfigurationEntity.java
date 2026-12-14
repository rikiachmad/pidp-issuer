/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.metric.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Dimension table that stores credential‑configuration identifiers.
 */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "dim_credential_configuration")
public class DimCredentialConfigurationEntity {

    public DimCredentialConfigurationEntity(String credentialConfigurationIdName) {
        this.credentialConfigurationIdName = credentialConfigurationIdName;
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private int id;

    @Column(name = "credential_configuration_id_name", nullable = false, unique = true)
    private String credentialConfigurationIdName;
}
