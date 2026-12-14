/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service;

import com.nimbusds.openid.connect.sdk.assurance.claims.ISO3166_1Alpha2CountryCode;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.time.LocalDate;

public class MdocPIDNamespaceBuilderV4 extends MdocPIDNamespaceBuilderV3 {

    private static final String ABSENT_VALUE_DEFAULT = "";

    public MdocPIDNamespaceBuilderV4(String namespace) {
        super(namespace);
    }

    @Override
    public MdocPIDNamespaceBuilderV4 personalData(PIDIdentityData data) {
        super.personalData(data);
        return this;
    }

    @Override
    public MdocPIDNamespaceBuilderV4 issuingCountry(ISO3166_1Alpha2CountryCode countryCode) {
        items.put("issuing_country", countryCode.toString());

        return this;
    }

    public MdocPIDNamespaceBuilderV4 issuingAuthority (String authority) {
        items.put("issuing_authority", authority);

        return this;
    }

    @Override
    public MdocPIDNamespaceBuilderV4 expiration(LocalDate expirationDate) {
        return this;
    }

    @Override
    public MdocPIDNamespaceBuilderV4 personalDataDe(PIDIdentityData data) {
        var ageInYears = data.dateOfBirth().getAgeInYears();

        items.put("age_over_12", ageInYears >= 12);
        items.put("age_over_13", ageInYears >= 13);
        items.put("age_over_14", ageInYears >= 14);
        items.put("age_over_16", ageInYears >= 16);
        items.put("age_over_18", ageInYears >= 18);
        items.put("age_over_21", ageInYears >= 21);
        items.put("age_over_65", ageInYears >= 65);

        items.put("birth_name", getOrDefault(data.birthName()));
        items.put("source_document_type", data.documentType());

        items.put("academic_title", getOrDefault(data.academicTitle()));

        items.put("raw_eid_birth_date", getOrDefault(data.dateOfBirth().toIsoDateString()));

        return this;
    }

    private static @NonNull String getOrDefault(@Nullable String value) {
        return value == null ? ABSENT_VALUE_DEFAULT : value;
    }
}
