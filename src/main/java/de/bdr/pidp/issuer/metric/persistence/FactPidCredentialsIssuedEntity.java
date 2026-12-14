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

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

/**
 * Fact table that stores how many PID credentials were issued per credential request.
 */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "fact_pid_credentials_issued")
public class FactPidCredentialsIssuedEntity {

    public FactPidCredentialsIssuedEntity(int issuedCredentialsCount, Instant issuedAt, UUID accessTokenJti,
                                          UUID walletSolution, int credentialConfiguration, LocalDate date) {
        this.issuedCredentialsCount = issuedCredentialsCount;
        this.issuedAt = issuedAt;
        this.accessTokenJti = accessTokenJti;
        this.walletSolution = walletSolution;
        this.credentialConfiguration = credentialConfiguration;
        this.date = date;
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private long id;

    @Column(name = "issued_credentials_count", nullable = false)
    private int issuedCredentialsCount;

    @Column(name = "issued_at", nullable = false)
    private Instant issuedAt;

    @Column(name = "access_token_jti", nullable = false)
    private UUID accessTokenJti;

    /** Foreign Key to {@link DimWalletSolutionEntity}. */
    @Column(name = "dim_wallet_solution_id", nullable = false)
    private UUID walletSolution;

    /** Foreign Key to {@link DimCredentialConfigurationEntity}. */
    @Column(name = "dim_credential_configuration_id", nullable = false)
    private int credentialConfiguration;

    /** Foreign Key to dim_date table. */
    @Column(name = "dim_date_id", nullable = false)
    private LocalDate date;
}
