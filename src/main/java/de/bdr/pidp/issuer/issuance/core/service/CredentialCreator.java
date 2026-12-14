/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service;

import com.nimbusds.jose.jwk.JWK;
import de.bdr.pidp.issuer.issuance.core.PidBindingKeyAndStatusReference;
import de.bdr.pidp.issuer.issuance.core.StatusReference;
import jakarta.validation.constraints.NotNull;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

public interface CredentialCreator {
    ZoneId localZoneId = ZoneId.of("Europe/Berlin");
    String ISSUING_AUTHORITY = "Bundesministerium für Digitales und Staatsmodernisierung";

    String create(@NotNull PIDIdentityData data, @NotNull JWK holderBindingKey, @NotNull StatusReference status, @NotNull Validity validity);

    default List<String> create(@NotNull PIDIdentityData data, @NotNull List<PidBindingKeyAndStatusReference> bindingKeyAndStatusReferences, @NotNull Validity validity) {
        return bindingKeyAndStatusReferences.stream()
            .map(p -> create(data, p.holderBindingKey(), p.statusReference(), validity))
            .toList();
    }

    default LocalDate getExpirationDate(@NotNull PIDIdentityData data, @NotNull LocalDate maxExpirationDate) {
        var dataExpirationDate = LocalDate.parse(data.dateOfExpiry(), DateTimeFormatter.ISO_LOCAL_DATE);
        return maxExpirationDate.isAfter(dataExpirationDate) ? dataExpirationDate : maxExpirationDate;
    }

    record Validity(Instant validFrom, Instant validUntil) {}
}
