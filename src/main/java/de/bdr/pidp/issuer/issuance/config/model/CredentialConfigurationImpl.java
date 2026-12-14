/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.config.model;

import COSE.AlgorithmID;
import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.util.OrderedJSONObject;
import com.upokecenter.cbor.CBORObject;
import lombok.AccessLevel;
import lombok.Data;
import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Map;

@Data
@Accessors(fluent = true)
@NullMarked
public abstract class CredentialConfigurationImpl<T> implements CredentialConfiguration<T> {

    private final String format;

    @Nullable
    private Scope scope;

    @Setter(AccessLevel.PRIVATE)
    @Nullable
    private List<CryptographicBindingMethod> cryptographicBindingMethodsSupported;

    @Setter(AccessLevel.PRIVATE)
    @Nullable
    private Map<SupportedProofType, ProofType> proofTypesSupported;

    @Nullable
    private CredentialMetadata credentialMetadata;

    public abstract void credentialSigningAlgValuesSupported(@Nullable List<T> algs);

    protected abstract JSONObject getFormatSpecificJSONElements();

    protected abstract JSONObject getFormatSpecificCredentialSigningAlgValuesSupported();

    @Override
    public JSONObject toJSONObject() {
        JSONObject o = new OrderedJSONObject();

        o.put("format", format);

        o.merge(getFormatSpecificJSONElements());

        if (scope != null) {
            o.put("scope", scope.toString());
        }

        o.merge(getFormatSpecificCredentialSigningAlgValuesSupported());

        if (cryptographicBindingMethodsSupported != null && proofTypesSupported != null) {
            var bindingMethods = cryptographicBindingMethodsSupported.stream().map(CryptographicBindingMethod::getName).toList();
            o.put("cryptographic_binding_methods_supported", bindingMethods);

            var proofTypes = new OrderedJSONObject();
            proofTypesSupported.forEach((id, conf) -> proofTypes.put(id.getName(), conf.toJSONObject()));
            o.put("proof_types_supported", proofTypes);
        }

        if (credentialMetadata != null) {
            o.put("credential_metadata", credentialMetadata.toJSONObject());
        }

        return o;
    }

    /**
     * proof_types_supported MUST be present if cryptographic_binding_methods_supported is present, and omitted otherwise
     */
    public void cryptographicBinding(List<CryptographicBindingMethod> methodsSupported, Map<SupportedProofType, ProofType> proofTypesSupported) {
        this.cryptographicBindingMethodsSupported = methodsSupported;
        this.proofTypesSupported = proofTypesSupported;
    }

    @Getter
    public static class SdJwt extends CredentialConfigurationImpl<JWSAlgorithm> implements CredentialConfiguration.SdJwt {

        private final String vct;

        @Nullable
        private List<JWSAlgorithm> credentialSigningAlgValuesSupported;

        public SdJwt(String format, String vct) {
            super(format);
            this.vct = vct;
        }

        @Override
        public void credentialSigningAlgValuesSupported(@Nullable List<JWSAlgorithm> algs) {
            this.credentialSigningAlgValuesSupported = algs;
        }

        @Override
        protected JSONObject getFormatSpecificJSONElements() {
            return new JSONObject().appendField("vct", vct);
        }

        @Override
        protected JSONObject getFormatSpecificCredentialSigningAlgValuesSupported() {
            var o = new JSONObject();
            if (credentialSigningAlgValuesSupported != null) {
                var signingAlgs = credentialSigningAlgValuesSupported.stream().map(Algorithm::getName).toList();
                o.put("credential_signing_alg_values_supported", signingAlgs);
            }
            return o;
        }
    }

    @Getter
    public static class Mdoc extends CredentialConfigurationImpl<AlgorithmID> implements CredentialConfiguration.Mdoc {

        private final String doctype;

        @Nullable
        private List<AlgorithmID> credentialSigningAlgValuesSupported;

        public Mdoc(String format, String doctype) {
            super(format);
            this.doctype = doctype;
        }

        @Override
        public void credentialSigningAlgValuesSupported(@Nullable List<AlgorithmID> algs) {
            credentialSigningAlgValuesSupported = algs;
        }

        @Override
        protected JSONObject getFormatSpecificCredentialSigningAlgValuesSupported() {
            var o = new JSONObject();
            if (credentialSigningAlgValuesSupported != null) {
                var signingAlgs = credentialSigningAlgValuesSupported.stream().map(AlgorithmID::AsCBOR).map(CBORObject::AsInt32).toList();
                o.put("credential_signing_alg_values_supported", signingAlgs);
            }
            return o;
        }

        @Override
        protected JSONObject getFormatSpecificJSONElements() {
            return new JSONObject().appendField("doctype", doctype);
        }
    }
}
