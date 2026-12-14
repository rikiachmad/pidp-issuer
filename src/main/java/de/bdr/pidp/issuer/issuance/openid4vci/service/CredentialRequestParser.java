/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.crypto.factories.DefaultJWEDecrypterFactory;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.jwt.proc.JWTProcessor;
import de.bdr.pidp.issuer.base.jwk.LazyJWKSource;
import de.bdr.pidp.issuer.base.jwt.JWEDecryptionKeySelector;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidEncryptionParametersException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidProofException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.UnknownCredentialConfigurationException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest.CredentialRequestBody;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.Proof;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofParseException;
import org.springframework.stereotype.Service;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.exc.InvalidDefinitionException;
import tools.jackson.databind.json.JsonMapper;

import java.text.ParseException;
import java.util.Collections;
import java.util.List;

@Service
public class CredentialRequestParser {
    private final JsonMapper jsonMapper;
    private final JWTProcessor<?> encryptedCredentialRequestProcessor;

    public CredentialRequestParser(JsonMapper jsonMapper, RequestEncryptionService requestEncryptionService, CredentialIssuerMetadata metadata) {
        this.jsonMapper = jsonMapper;

        var requestEncryption = metadata.credentialRequestEncryption();
        List<EncryptionMethod> encryptionMethods = requestEncryption != null ? requestEncryption.encValuesSupported() : Collections.emptyList();

        var processor = new DefaultJWTProcessor<>();
        processor.setJWETypeVerifier(new DefaultJOSEObjectTypeVerifier<>());
        // KeyID gets string compared with aliases in JWKSet, so no sanitizing/validation is necessary here
        processor.setJWEKeySelector(new JWEDecryptionKeySelector<>(encryptionMethods,
            new LazyJWKSource<>(_ -> requestEncryptionService.getPrivateKeySet())));
        processor.setJWEDecrypterFactory(new DefaultJWEDecrypterFactory());
        this.encryptedCredentialRequestProcessor = processor;
    }

    public CredentialRequestBody parse(CredentialRequest request) {
        String decryptedBody = decrypt(request);
        return mapToJson(decryptedBody);
    }

    private String decrypt(CredentialRequest request) {
        if (!request.isEncrypted()) return request.getBody();

        try {
            var jwe = EncryptedJWT.parse(request.getBody());
            var claims = encryptedCredentialRequestProcessor.process(jwe, null);
            return claims.toString();
        } catch (KeySourceException e) {
            throw new InvalidEncryptionParametersException("Encrypted credential request invalid: " + e.getMessage(), e);
        } catch (BadJOSEException e) {
            throw new InvalidCredentialRequestException("Encrypted credential request invalid: " + e.getMessage(), e);
        } catch (ParseException | JOSEException e) {
            throw new InvalidCredentialRequestException("Encrypted credential request invalid", e);
        }
    }

    private CredentialRequestBody mapToJson(String body) {
        try {
            return jsonMapper.readValue(body, CredentialRequestBody.class);
        } catch (InvalidDefinitionException e) {
            if (e.getType().isTypeOrSubTypeOf(Proof.class)) {
                throw new InvalidProofException("Proof JWT could not be parsed", e);
            } else {
                throw new InvalidCredentialRequestException("Credential request could not be parsed", e.getOriginalMessage(), e);
            }
        } catch (JacksonException jpe) {
            switch (jpe.getCause()) {
                case ProofParseException ipe -> throw new InvalidProofException("Proof JWT could not be parsed", ipe);
                case IllegalArgumentException iae -> throw new InvalidCredentialRequestException(iae.getMessage(), iae);
                case UnknownCredentialConfigurationException ucce -> throw ucce;
                case null, default -> throw new InvalidCredentialRequestException(jpe.getMessage(), jpe);
            }
        } catch (IllegalArgumentException e) {
            throw new InvalidCredentialRequestException(e.getMessage(), e);
        }
    }
}
