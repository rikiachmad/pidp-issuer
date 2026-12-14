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
 * Fact table that records each authentication usage.
 */
@Getter
@Setter
@NoArgsConstructor
@Entity
@Table(name = "fact_auth_usage")
public class FactAuthUsageEntity {

    public FactAuthUsageEntity(Instant createdAt, UUID accessTokenJti, int authType, LocalDate date) {
        this.createdAt = createdAt;
        this.accessTokenJti = accessTokenJti;
        this.authType = authType;
        this.date = date;
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private long id;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "access_token_jti", nullable = false, unique = true)
    private UUID accessTokenJti;

    /** Foreign Key to {@link DimAuthTypeEntity}. */
    @Column(name = "dim_auth_type_id", nullable = false)
    private int authType;

    /** Foreign Key to dim_date table. */
    @Column(name = "dim_date_id", nullable = false)
    private LocalDate date;
}
