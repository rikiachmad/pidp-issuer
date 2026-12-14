/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service;

import COSE.AlgorithmID;
import COSE.CoseException;
import COSE.CoseUtilKt;
import COSE.OneKey;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.openid.connect.sdk.assurance.claims.ISO3166_1Alpha2CountryCode;
import com.upokecenter.cbor.CBORObject;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.jwk.JWKUtils;
import de.bdr.pidp.issuer.issuance.core.PidBindingKeyAndStatusReference;
import de.bdr.pidp.issuer.issuance.core.StatusReference;
import de.bdr.pidp.issuer.issuance.core.signer.CredentialSigner;
import de.bundesdruckerei.mdoc.kotlin.core.auth.DeviceKeyInfo;
import de.bundesdruckerei.mdoc.kotlin.core.auth.IssuerSigned;
import de.bundesdruckerei.mdoc.kotlin.core.auth.StatusClaim;
import de.bundesdruckerei.mdoc.kotlin.core.auth.X5Chain;
import de.bundesdruckerei.mdoc.kotlin.core.auth.dto.ValidityRange;
import jakarta.validation.constraints.NotNull;
import org.springframework.validation.annotation.Validated;

import java.time.LocalDate;
import java.time.Period;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

@Validated
public class MdocCredentialCreatorV2 implements CredentialCreator {
    private static final String EU_NAMESPACE = "eu.europa.ec.eudi.pid.1";
    private static final String DE_NAMESPACE = "eu.europa.ec.eudi.pid.de.1";

    private final CredentialSigner signer;
    private final Period maxValidity;
    private final String docType;
    private final X5Chain x5Chain;

    public MdocCredentialCreatorV2(@NotNull CredentialSigner signer, Period maxValidity, String docType) {
        this.signer = signer;
        this.maxValidity = maxValidity;
        this.docType = docType;

        var chain = signer.getCertificateChain();
        if (chain.isEmpty()) {
            throw new IllegalStateException("Empty certificates not allowed");
        }
        this.x5Chain = X5Chain.Companion.of(chain.getFirst());
    }

    @Override
    public String create(PIDIdentityData data, JWK holderBindingKey, StatusReference statusReference, Validity validity) {
        var validityRange = new ValidityRange(validity.validFrom(), validity.validUntil());

        var maxExpiration = LocalDate.ofInstant(validityRange.getValidFrom(), localZoneId).plus(maxValidity);
        var expiration = getExpirationDate(data, maxExpiration);

        var pidNamespace = new MdocPIDNamespaceBuilderV2(EU_NAMESPACE)
            .personalData(data)
            .expiration(expiration)
            .issuingCountry(ISO3166_1Alpha2CountryCode.DE)
            .build();
        var dePidNamespace = new MdocPIDNamespaceBuilderV2(DE_NAMESPACE)
            .personalDataDe(data)
            .build();

        var issuerSigned = getIssuer(holderBindingKey, statusReference, signer.getAlgorithm().getCoseAlgorithm(), validityRange, pidNamespace, dePidNamespace);
        CoseUtilKt.sign(issuerSigned.getIssuerAuth(), signer);

        var mdocBytes = issuerSigned.asCBOR().EncodeToBytes();

        return Base64.getUrlEncoder().withoutPadding().encodeToString(mdocBytes);
    }

    @Override
    public List<String> create(PIDIdentityData data, List<PidBindingKeyAndStatusReference> bindingKeyAndStatusReferences, Validity validity) {
        var validityRange = new ValidityRange(validity.validFrom(), validity.validUntil());

        var maxExpiration = LocalDate.ofInstant(validityRange.getValidFrom(), localZoneId).plus(maxValidity);
        var expiration = getExpirationDate(data, maxExpiration);

        var pidNamespace = new MdocPIDNamespaceBuilderV2(EU_NAMESPACE)
            .personalData(data)
            .expiration(expiration)
            .issuingCountry(ISO3166_1Alpha2CountryCode.DE)
            .build();
        var dePidNamespace = new MdocPIDNamespaceBuilderV2(DE_NAMESPACE)
            .personalDataDe(data)
            .build();

        AlgorithmID coseAlgorithm = signer.getAlgorithm().getCoseAlgorithm();

        List<IssuerSigned> issuerSigneds = new ArrayList<>();
        bindingKeyAndStatusReferences.forEach(p ->
            issuerSigneds.add(
                getIssuer(p.holderBindingKey(), p.statusReference(), coseAlgorithm, validityRange, pidNamespace, dePidNamespace)
            )
        );
        CoseUtilKt.bulkSign(issuerSigneds, signer);

        return issuerSigneds.stream().map(IssuerSigned::asCBOR).map(CBORObject::EncodeToBytes)
            .map(mdocBytes -> Base64.getUrlEncoder().withoutPadding().encodeToString(mdocBytes))
            .toList();
    }

    private IssuerSigned getIssuer(JWK holderBindingKey, StatusReference statusReference,
                                   AlgorithmID coseAlgorithm, ValidityRange validityRange,
                                   Map<String, Map<String, CBORObject>> pidNamespace, Map<String, Map<String, CBORObject>> dePidNamespace) {
        var statusClaim = new StatusClaim(statusReference.toStatusListInfo());

        var deviceKey = toPublicOneKey(holderBindingKey);

        return new IssuerSigned.Builder(docType, x5Chain, statusClaim)
            .setDeviceKeyInfo(new DeviceKeyInfo(deviceKey, null, null))
            .setSigningAlgorithm(coseAlgorithm)
            .setValidityRange(validityRange)
            .putNameSpaces(pidNamespace)
            .putNameSpaces(dePidNamespace)
            .setNowOverride$de_bundesdruckerei_mdoc_kotlin_mdoc_core(validityRange.getValidFrom())
            .build();
    }

    private static OneKey toPublicOneKey(JWK holderBindingKey) {
        try {
            var devicePub = JWKUtils.toPublicKey(holderBindingKey);
            return new OneKey(devicePub, null);
        } catch (CoseException | JOSEException e) {
            throw new PidServerException("Could not convert holder binding key", e);
        }
    }
}
