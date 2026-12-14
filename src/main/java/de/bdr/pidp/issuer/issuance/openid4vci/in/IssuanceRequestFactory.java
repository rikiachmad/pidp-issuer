/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.in;

import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Service;
import org.springframework.util.MultiValueMap;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Slf4j
@Service
public class IssuanceRequestFactory {

    private final boolean requestEncryptionSupported;
    private final boolean requestEncryptionRequired;

    public IssuanceRequestFactory(CredentialIssuerMetadata metadata) {
        var requestEncryption = metadata.credentialRequestEncryption();
        requestEncryptionSupported = requestEncryption != null;
        requestEncryptionRequired = requestEncryptionSupported && requestEncryption.encryptionRequired();
    }

    public CredentialRequest getCredentialRequest(HttpMethod method, boolean isEncrypted, MultiValueMap<String, String> allHeaders, @Nullable String body) throws InvalidCredentialRequestException {
        if (body == null || body.isEmpty()) {
            throw new InvalidCredentialRequestException("Request body is missing");
        }
        if (!requestEncryptionSupported && isEncrypted) {
            throw new InvalidCredentialRequestException("Credential request encryption not supported");
        }
        if (requestEncryptionRequired && !isEncrypted) {
            throw new InvalidCredentialRequestException("Credential request encryption required");
        }
        return new CredentialRequest(method.name(), readHeaders(allHeaders), body, isEncrypted);
    }

    private static Map<String, List<String>> readHeaders(MultiValueMap<String, String> allHeaders) {
        Map<String, List<String>> headers = new HashMap<>();
        allHeaders.forEach((k, v) -> headers.put(k.toLowerCase(), v));
        return headers;
    }
}
