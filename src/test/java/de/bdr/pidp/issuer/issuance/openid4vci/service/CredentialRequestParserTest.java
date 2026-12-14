/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.jwk.JWKSet;
import de.bdr.pidp.issuer.issuance.RequestUtil;
import de.bdr.pidp.issuer.issuance.config.IssuanceTestMetadata;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidEncryptionParametersException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidProofException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.UnknownCredentialConfigurationException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.requests.ProofType;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpMethod;
import org.springframework.util.MultiValueMap;
import tools.jackson.databind.json.JsonMapper;

import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

@ExtendWith(MockitoExtension.class)
class CredentialRequestParserTest {
    private static final String HTTP_METHOD_POST = HttpMethod.POST.name();
    private static final MultiValueMap<String, String> HTTP_HEADERS = MultiValueMap.fromMultiValue(RequestUtil.HTTP_HEADER);

    private final JsonMapper jsonMapper = JsonMapper.builder().build();

    @SuppressWarnings("java:S9015") // Use "@Mock" annotation instead of "mock()" for field declaration.
    private final RequestEncryptionService reqEncMock = mock(RequestEncryptionService.class);

    private final CredentialRequestParser parser = new CredentialRequestParser(jsonMapper, reqEncMock, IssuanceTestMetadata.ISSUANCE_METADATA);

    @DisplayName("credential request encrypted with unknown KAK")
    @Test
    void test001() {
        doReturn(new JWKSet(TestUtils.REQUEST_ENCRYPTION_KAK)).when(reqEncMock).getPrivateKeySet();

        String requestBody = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList());
        var body = TestUtils.generateEncryptedJWT(TestUtils.generateECDHEncryptionKey(), requestBody).serialize();
        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, true);

        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidEncryptionParametersException.class);
    }

    @DisplayName("decrypt encrypted credential request")
    @Test
    void test002() {
        doReturn(new JWKSet(TestUtils.REQUEST_ENCRYPTION_KAK)).when(reqEncMock).getPrivateKeySet();

        var resJwk = TestUtils.generateECDHEncryptionKey();
        var resEnc = EncryptionMethod.A256GCM;
        String requestBody = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList(), resJwk, resEnc);
        var body = TestUtils.generateEncryptedJWT(TestUtils.REQUEST_ENCRYPTION_PUB.toECKey(), requestBody).serialize();

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, true);

        assertThat(parser.parse(request).getCredentialConfigurationID().getName())
            .isEqualTo(jsonMapper.readTree(requestBody).get("credential_configuration_id").asString());
    }

    @DisplayName("encrypted credential request could not be decrypted")
    @Test
    void test003() {
        var body = "this..is.no.jwe";

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, true);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("invalid json body")
    @Test
    void test004() {
        var body = """
                { {
                    "credential_configuration_id": "%s",
                    "proofs": {
                       \s
                    }
                }\s
                """.formatted(CredentialConfigurationID.SD_JWT_V3.getName());

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("invalid proofs in json body")
    @Test
    void test005() {
        var body = """
                {
                    "credential_configuration_id": "%s",
                    "proofs": {
                       \s
                    }
                }\s
                """.formatted(CredentialConfigurationID.SD_JWT_V3.getName());

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidProofException.class);
    }

    @DisplayName("illegal proofs in json body")
    @Test
    void test006() {
        var body = """
                {
                    "credential_configuration_id": "%s",
                    "proofs": {
                       "attestation": ["illegal"]
                    }
                }""".formatted(CredentialConfigurationID.SD_JWT_V1.getName());

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidProofException.class);
    }

    @DisplayName("illegal proof type in json body")
    @Test
    void test007() {
        var body = """
                {
                    "credential_configuration_id": "%s",
                    "proofs": {
                       "illegal": ["eyJ0eXAiOiJvcGVuaWQ0dmNpLXByb29mK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwidXNlIjoic2lnIiwiY3J2IjoiUC0yNTYiLCJraWQiOiJjb1Rzd1Z5YVlpajBiQW5lbFVKZVhwdnk0bzBuTGpJaVJnMGRzVkM2ZHcybyIsIngiOiJpWnVpMGZMTUFLUGFpZUxUdkc3aEI1UTVDZW9IQWRETzBhdjU0ZjVyMjRJIiwieSI6ImNVaTRxdVBMT0JpZWRrMUlEUnEzQWFlNmg4MjdBNW9EWS1XRG1GRDRtZmsiLCJhbGciOiJFUzI1NiJ9fQ.eyJpc3MiOiIxNTJlNzU2Ni1iMzM2LTExZjAtOWU5MS0wMDE1NWQ1MGQyYTgiLCJhdWQiOiJodHRwOi8vbG9jYWxob3N0OjgwODQiLCJpYXQiOjE3ODExODc4NTMsIm5vbmNlIjoiUHdiMUxaREFFMzRON3VuRjNENThDejBBa2xtcElaYkZsOWxnUlljWEdtYzkifQ.2j0wI3WrVPPOOJDZDWKHf07jvrjJHbDVmm9ZMzMxORc0B-q5lSnhAQ98p8EerDbcNqZABBxcy1qEEjYackducQ"]
                    }
                }""".formatted(CredentialConfigurationID.SD_JWT_V1.getName());

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidProofException.class);
    }

    @DisplayName("missing CredentialConfigurationID in json body")
    @Test
    void test008() {
        var body = """
                {
                    "proofs": {
                       "attestation": ["eyJ0eXAiOiJvcGVuaWQ0dmNpLXByb29mK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwidXNlIjoic2lnIiwiY3J2IjoiUC0yNTYiLCJraWQiOiJjb1Rzd1Z5YVlpajBiQW5lbFVKZVhwdnk0bzBuTGpJaVJnMGRzVkM2ZHcybyIsIngiOiJpWnVpMGZMTUFLUGFpZUxUdkc3aEI1UTVDZW9IQWRETzBhdjU0ZjVyMjRJIiwieSI6ImNVaTRxdVBMT0JpZWRrMUlEUnEzQWFlNmg4MjdBNW9EWS1XRG1GRDRtZmsiLCJhbGciOiJFUzI1NiJ9fQ.eyJpc3MiOiIxNTJlNzU2Ni1iMzM2LTExZjAtOWU5MS0wMDE1NWQ1MGQyYTgiLCJhdWQiOiJodHRwOi8vbG9jYWxob3N0OjgwODQiLCJpYXQiOjE3ODExODc4NTMsIm5vbmNlIjoiUHdiMUxaREFFMzRON3VuRjNENThDejBBa2xtcElaYkZsOWxnUlljWEdtYzkifQ.2j0wI3WrVPPOOJDZDWKHf07jvrjJHbDVmm9ZMzMxORc0B-q5lSnhAQ98p8EerDbcNqZABBxcy1qEEjYackducQ"]
                    }
                }""";

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidCredentialRequestException.class);
    }

    @DisplayName("unknown CredentialConfigurationID in json body")
    @Test
    void test009() {
        var body = """
                {
                    "credential_configuration_id": "unknown",
                    "proofs": {
                       "attestation": ["eyJ0eXAiOiJvcGVuaWQ0dmNpLXByb29mK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwidXNlIjoic2lnIiwiY3J2IjoiUC0yNTYiLCJraWQiOiJjb1Rzd1Z5YVlpajBiQW5lbFVKZVhwdnk0bzBuTGpJaVJnMGRzVkM2ZHcybyIsIngiOiJpWnVpMGZMTUFLUGFpZUxUdkc3aEI1UTVDZW9IQWRETzBhdjU0ZjVyMjRJIiwieSI6ImNVaTRxdVBMT0JpZWRrMUlEUnEzQWFlNmg4MjdBNW9EWS1XRG1GRDRtZmsiLCJhbGciOiJFUzI1NiJ9fQ.eyJpc3MiOiIxNTJlNzU2Ni1iMzM2LTExZjAtOWU5MS0wMDE1NWQ1MGQyYTgiLCJhdWQiOiJodHRwOi8vbG9jYWxob3N0OjgwODQiLCJpYXQiOjE3ODExODc4NTMsIm5vbmNlIjoiUHdiMUxaREFFMzRON3VuRjNENThDejBBa2xtcElaYkZsOWxnUlljWEdtYzkifQ.2j0wI3WrVPPOOJDZDWKHf07jvrjJHbDVmm9ZMzMxORc0B-q5lSnhAQ98p8EerDbcNqZABBxcy1qEEjYackducQ"]
                    }
                }""";

        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);
        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(UnknownCredentialConfigurationException.class);
    }

    @DisplayName("encrypted request with invalid encryption parameters")
    @Test
    void test010() {
        String requestBody = RequestUtil.getCredentialRequestBody(CredentialConfigurationID.SD_JWT_V1.getName(), ProofType.ATTESTATION, Collections.emptyList());
        var body = TestUtils.generateEncryptedJWT(TestUtils.generateECDHEncryptionKey(), requestBody).serialize();
        var request = new CredentialRequest(HTTP_METHOD_POST, HTTP_HEADERS, body, false);

        assertThatThrownBy(() -> parser.parse(request))
            .isInstanceOf(InvalidCredentialRequestException.class)
            .hasMessageStartingWith("Unrecognized token")
        ;
    }
}
