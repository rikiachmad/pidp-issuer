/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.config;

import de.bdr.pidp.issuer.issuance.config.model.CredentialConfiguration;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.core.service.CredentialCreator;
import de.bdr.pidp.issuer.issuance.core.service.MdocCredentialCreatorV1;
import de.bdr.pidp.issuer.issuance.core.service.MdocCredentialCreatorV2;
import de.bdr.pidp.issuer.issuance.core.service.MdocCredentialCreatorV3;
import de.bdr.pidp.issuer.issuance.core.service.MdocCredentialCreatorV4;
import de.bdr.pidp.issuer.issuance.core.service.SdJwtCredentialCreatorV1;
import de.bdr.pidp.issuer.issuance.core.service.SdJwtCredentialCreatorV2;
import de.bdr.pidp.issuer.issuance.core.service.SdJwtCredentialCreatorV3;
import de.bdr.pidp.issuer.issuance.core.service.SdJwtCredentialCreatorV4;
import de.bdr.pidp.issuer.issuance.core.signer.CredentialSigner;
import org.jspecify.annotations.Nullable;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Period;
import java.util.EnumMap;
import java.util.Map;

@Configuration
public class PidDataBuilderConfig {

    private final String authority;
    private final Period maxValidity;

    private final CredentialIssuerMetadata metadata;

    public PidDataBuilderConfig(IssuanceConfiguration configuration, CredentialIssuerMetadata metadata) {
        authority = configuration.getBaseUrl().toString();
        maxValidity = configuration.getMaxValidity();
        this.metadata = metadata;
    }

    @Bean
    public SdJwtCredentialCreatorV1 sdJwtCreatorV1(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.SD_JWT_V1);
        if (credentialConfiguration instanceof CredentialConfiguration.SdJwt sdJwt) {
            return new SdJwtCredentialCreatorV1(authority, signer, sdJwt.vct(), sdJwt.format());
        }
        return null;
    }

    @Bean
    public SdJwtCredentialCreatorV2 sdJwtCreatorV2(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.SD_JWT_V2);
        if (credentialConfiguration instanceof CredentialConfiguration.SdJwt sdJwt) {
            return new SdJwtCredentialCreatorV2(authority, signer, maxValidity, sdJwt.vct(), sdJwt.format());
        }
        return null;
    }

    @Bean
    public SdJwtCredentialCreatorV3 sdJwtCreatorV3(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.SD_JWT_V3);
        if (credentialConfiguration instanceof CredentialConfiguration.SdJwt sdJwt) {
            return new SdJwtCredentialCreatorV3(authority, signer, sdJwt.vct(), sdJwt.format());
        }
        return null;
    }

    @Bean
    public SdJwtCredentialCreatorV4 sdJwtCreatorV4(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.SD_JWT_V4);
        if (credentialConfiguration instanceof CredentialConfiguration.SdJwt sdJwt) {
            return new SdJwtCredentialCreatorV4(authority, signer, sdJwt.vct(), sdJwt.format());
        }
        return null;
    }

    @Bean
    public MdocCredentialCreatorV1 mdocCreatorV1(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.MSO_MDOC_V1);
        if (credentialConfiguration instanceof CredentialConfiguration.Mdoc mdoc) {
            return new MdocCredentialCreatorV1(signer, mdoc.doctype());
        }
        return null;
    }

    @Bean
    public MdocCredentialCreatorV2 mdocCreatorV2(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.MSO_MDOC_V2);
        if (credentialConfiguration instanceof CredentialConfiguration.Mdoc mdoc) {
            return new MdocCredentialCreatorV2(signer, maxValidity, mdoc.doctype());
        }
        return null;
    }

    @Bean
    public MdocCredentialCreatorV3 mdocCreatorV3(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.MSO_MDOC_V3);
        if (credentialConfiguration instanceof CredentialConfiguration.Mdoc mdoc) {
            return new MdocCredentialCreatorV3(signer, mdoc.doctype());
        }
        return null;
    }

    @Bean
    public MdocCredentialCreatorV4 mdocCreatorV4(CredentialSigner signer) {
        var credentialConfiguration = metadata.credentialConfigurationsSupported().get(CredentialConfigurationID.MSO_MDOC_V4);
        if (credentialConfiguration instanceof CredentialConfiguration.Mdoc mdoc) {
            return new MdocCredentialCreatorV4(signer, mdoc.doctype());
        }
        return null;
    }

    @Bean
    public Map<CredentialConfigurationID, CredentialCreator> credentialCreators(
        @Nullable SdJwtCredentialCreatorV1 sdJwtCreatorV1,
        @Nullable SdJwtCredentialCreatorV2 sdJwtCreatorV2,
        @Nullable SdJwtCredentialCreatorV3 sdJwtCreatorV3,
        @Nullable SdJwtCredentialCreatorV4 sdJwtCreatorV4,
        @Nullable MdocCredentialCreatorV1 mdocCreatorV1,
        @Nullable MdocCredentialCreatorV2 mdocCreatorV2,
        @Nullable MdocCredentialCreatorV3 mdocCreatorV3,
        @Nullable MdocCredentialCreatorV4 mdocCreatorV4
    ) {

        EnumMap<CredentialConfigurationID, CredentialCreator> creators = new EnumMap<>(CredentialConfigurationID.class);

        if (sdJwtCreatorV1 != null) {
            creators.put(CredentialConfigurationID.SD_JWT_V1, sdJwtCreatorV1);
        }
        if (sdJwtCreatorV2 != null) {
            creators.put(CredentialConfigurationID.SD_JWT_V2, sdJwtCreatorV2);
        }
        if (sdJwtCreatorV3 != null) {
            creators.put(CredentialConfigurationID.SD_JWT_V3, sdJwtCreatorV3);
        }
        if (sdJwtCreatorV4 != null) {
            creators.put(CredentialConfigurationID.SD_JWT_V4, sdJwtCreatorV4);
        }
        if (mdocCreatorV1 != null) {
            creators.put(CredentialConfigurationID.MSO_MDOC_V1, mdocCreatorV1);
        }
        if (mdocCreatorV2 != null) {
            creators.put(CredentialConfigurationID.MSO_MDOC_V2, mdocCreatorV2);
        }
        if (mdocCreatorV3 != null) {
            creators.put(CredentialConfigurationID.MSO_MDOC_V3, mdocCreatorV3);
        }
        if (mdocCreatorV4 != null) {
            creators.put(CredentialConfigurationID.MSO_MDOC_V4, mdocCreatorV4);
        }

        return creators;
    }
}
