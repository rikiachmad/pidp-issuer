/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.end2end.restdoc;

import de.bdr.pidp.issuer.end2end.requests.CredentialRequestBuilder;
import de.bdr.pidp.issuer.end2end.requests.Documentation;
import de.bdr.pidp.issuer.end2end.requests.HealthRequestBuilder;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;

import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.core.Is.is;

class ExampleTests extends RestDocTest {

    @Test
    @DisplayName("Credential request enc happy path with SdJwt and key attestation")
    void test024() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt-enc-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt-enc-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt-enc-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt-enc-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt-enc-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt-enc-key-attestation/nonce"));
        var metadataResponse = steps.doCredentialIssuerMetadataRequest(new Documentation("sdjwt-enc-key-attestation/issuer-metadata"));
        CredentialRequestBuilder
            .validSdJwt(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withRequestEncryption(metadataResponse.requestEncryptionJWK())
            .withDocumentation(new Documentation("sdjwt-enc-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request response enc happy path with SdJwt and key attestation")
    void test025() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt-full-enc-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt-full-enc-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt-full-enc-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt-full-enc-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt-full-enc-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt-full-enc-key-attestation/nonce"));
        var metadataResponse = steps.doCredentialIssuerMetadataRequest(new Documentation("sdjwt-full-enc-key-attestation/issuer-metadata"));
        var jwk = TestUtils.generateECDHEncryptionKey();
        CredentialRequestBuilder
            .validSdJwt(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withResponseEncryption(jwk.toPublicJWK())
            .withRequestEncryption(metadataResponse.requestEncryptionJWK())
            .withDocumentation(new Documentation("sdjwt-full-enc-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .header(HttpHeaders.CONTENT_TYPE, is("application/jwt"));
    }

    @Test
    @DisplayName("Credential request happy path with SdJwt and key attestation")
    void test017() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwt(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("sdjwt-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with SdJwt v2 and key attestation")
    void test017_2() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt2-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt2-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt2-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt2-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt2-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt2-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV2(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("sdjwt2-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with SdJwt v3 and key attestation")
    void test017_3() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt3-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt3-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt3-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt3-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt3-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt3-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV3(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("sdjwt3-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with SdJwt v4 and key attestation")
    void test017_4() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt4-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt4-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt4-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt4-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt4-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt4-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV4(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("sdjwt4-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential batch request happy path with SdJwt and key attestation")
    void test018() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("sdjwt-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt-batch-key-attestation/finish-authorization"));
       var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwt(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("sdjwt-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()))
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with SdJwt v2 and key attestation")
    void test018_2() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("sdjwt2-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt2-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt2-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt2-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt2-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt2-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV2(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("sdjwt2-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()))
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with SdJwt v3 and key attestation")
    void test018_3() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("sdjwt3-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt3-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt3-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt3-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt3-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt3-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV3(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("sdjwt3-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()))
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with SdJwt v4 and key attestation")
    void test018_4() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("sdjwt4-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt4-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt4-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt4-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt4-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt4-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwtV4(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("sdjwt4-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()))
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential request via refresh token happy path with sdjwt and key attestation")
    void test019() {
        var clResponse = steps.doChallenge(new Documentation("sdjwt-refresh-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("sdjwt-refresh-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("sdjwt-refresh-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("sdjwt-refresh-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("sdjwt-refresh-key-attestation/token"));
        var cl2Response = steps.doChallenge(new Documentation("sdjwt-refresh-key-attestation/challenge3"));
        var refreshInitResponse = steps.doRefreshTokenInitRequest(tokenResponse.refreshToken(), cl2Response.attestationChallenge(), new Documentation("sdjwt-refresh-key-attestation/token-refresh-init"));
        var refreshResponse = steps.doRefreshTokenRequest(tokenResponse.refreshToken(), refreshInitResponse.dpopNonce(), refreshInitResponse.attestationChallenge(), new Documentation("sdjwt-refresh-key-attestation/token-refresh"));
        var nonceResponse = steps.doNonceRequest(new Documentation("sdjwt-refresh-key-attestation/nonce"));
        CredentialRequestBuilder
            .validSdJwt(refreshResponse.dpopNonce(), refreshResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("sdjwt-refresh-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with mdoc and key attestation")
    void test020() {
        var clResponse = steps.doChallenge(new Documentation("mdoc-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdoc(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("mdoc-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with mdoc v2 and key attestation")
    void test020_2() {
        var clResponse = steps.doChallenge(new Documentation("mdoc2-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc2-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc2-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc2-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc2-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc2-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV2(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("mdoc2-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with mdoc v3 and key attestation")
    void test020_3() {
        var clResponse = steps.doChallenge(new Documentation("mdoc3-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc3-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc3-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc3-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc3-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc3-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV3(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("mdoc3-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential request happy path with mdoc v4 and key attestation")
    void test020_4() {
        var clResponse = steps.doChallenge(new Documentation("mdoc4-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc4-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc4-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc4-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc4-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc4-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV4(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("mdoc4-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Credential batch request happy path with mdoc and key attestation")
    void test021() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("mdoc-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdoc(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("mdoc-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with mdoc v2 and key attestation")
    void test021_2() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("mdoc2-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc2-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc2-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc2-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc2-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc2-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV2(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("mdoc2-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with mdoc v3 and key attestation")
    void test021_3() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("mdoc3-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc3-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc3-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc3-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc3-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc3-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV3(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("mdoc3-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential batch request happy path with mdoc v4 and key attestation")
    void test021_4() {
        int nrKeys = 10;
        var clResponse = steps.doChallenge(new Documentation("mdoc4-batch-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc4-batch-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc4-batch-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc4-batch-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc4-batch-key-attestation/token"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc4-batch-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdocV4(tokenResponse.dpopNonce(), tokenResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), nrKeys)
            .withDocumentation(new Documentation("mdoc4-batch-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", hasSize(nrKeys));
    }

    @Test
    @DisplayName("Credential request via refresh token happy path with mdoc and key attestation")
    void test022() {
        var clResponse = steps.doChallenge(new Documentation("mdoc-refresh-key-attestation/challenge"));
        var parResponse = steps.doPAR(clResponse.attestationChallenge(), new Documentation("mdoc-refresh-key-attestation/par"));
        var authResponse = steps.doAuthorize(parResponse.requestUri(), new Documentation("mdoc-refresh-key-attestation/authorize"));
        var faResponse = steps.doFinishAuthorization(authResponse.issuerState(), new Documentation("mdoc-refresh-key-attestation/finish-authorization"));
        var tokenResponse = steps.doTokenRequest(faResponse.code(), faResponse.dpopNonce(), parResponse.challenge(), new Documentation("mdoc-refresh-key-attestation/token"));
        var cl2Response = steps.doChallenge(new Documentation("mdoc-refresh-key-attestation/challenge3"));
        var refreshInitResponse = steps.doRefreshTokenInitRequest(tokenResponse.refreshToken(), cl2Response.attestationChallenge(), new Documentation("mdoc-refresh-key-attestation/token-refresh-init"));
        var refreshResponse = steps.doRefreshTokenRequest(tokenResponse.refreshToken(), refreshInitResponse.dpopNonce(), refreshInitResponse.attestationChallenge(), new Documentation("mdoc-refresh-key-attestation/token-refresh"));
        var nonceResponse = steps.doNonceRequest(new Documentation("mdoc-refresh-key-attestation/nonce"));
        CredentialRequestBuilder
            .validMdoc(refreshResponse.dpopNonce(), refreshResponse.accessToken())
            .withKeyAttestationProofs(nonceResponse.cNonce(), 1)
            .withDocumentation(new Documentation("mdoc-refresh-key-attestation/credential"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body("credentials", is(notNullValue()));
    }

    @Test
    @DisplayName("Health request")
    void test023() {
        HealthRequestBuilder
            .valid()
            .withDocumentation(new Documentation("health"))
            .doRequest()
            .then()
            .assertThat()
            .status(HttpStatus.OK)
            .body(equalTo("UP"));
    }
}
