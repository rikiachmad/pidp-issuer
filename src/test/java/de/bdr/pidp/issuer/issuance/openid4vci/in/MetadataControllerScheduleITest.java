/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.in;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import de.bdr.pidp.issuer.issuance.openid4vci.service.RequestEncryptionService;
import de.bdr.pidp.issuer.testdata.TestUtils;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import tools.jackson.databind.ObjectMapper;

import java.text.ParseException;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

@SpringBootTest
@TestPropertySource(properties = "pidi.metadata.cache-refresh-cron=*/5 * * * * *")
class MetadataControllerScheduleITest {

    @MockitoSpyBean
    MetadataController metadataController;

    @Autowired
    RequestEncryptionService requestEncryptionService;

    private final JWK rotatedKey = TestUtils.generateEcKey();

    @BeforeEach
    void setUp() {
        doReturn(new JWKSet(TestConfig.initialKey)).when(requestEncryptionService).jwks();

        Awaitility.await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            var initKid = getCReqEncKid();
            assertThat(initKid).isEqualTo(TestConfig.initialKey.getKeyID());
        });
        Mockito.clearInvocations(requestEncryptionService);
    }

    @Test
    void shouldRotateRequestEncryptionKey() {
        doReturn(new JWKSet(rotatedKey)).when(requestEncryptionService).jwks();

        Awaitility.await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            verify(metadataController, Mockito.atLeastOnce()).refreshIssuerMetadata();

            var currentKid = getCReqEncKid();
            assertThat(currentKid).isEqualTo(rotatedKey.getKeyID());
        });
    }

    @Test
    void shouldUpdateJWT() throws ParseException {
        var initIAT = SignedJWT.parse(metadataController.getCredentialIssuerMetadataJWT())
            .getJWTClaimsSet().getIssueTime().toInstant();


        Awaitility.await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            verify(metadataController, Mockito.atLeastOnce()).refreshIssuerMetadata();

            var currentIAT = SignedJWT.parse(metadataController.getCredentialIssuerMetadataJWT())
                .getJWTClaimsSet().getIssueTime().toInstant();
            assertThat(currentIAT).isAfter(initIAT);
        });
    }

    @Test
    void shouldRecoverAfterRetry() {
        doThrow(new RuntimeException("Transient network error"))
            .doReturn(new JWKSet(rotatedKey))
            .when(requestEncryptionService).jwks();

        Awaitility.await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            verify(metadataController, Mockito.atLeastOnce()).refreshIssuerMetadata();

            var currentKid = getCReqEncKid();
            assertThat(currentKid).isEqualTo(rotatedKey.getKeyID());

            verify(requestEncryptionService, Mockito.atLeast(2)).jwks();
        });
    }

    @Test
    void shouldExhaustRetriesWhenFailurePersists() {
        doThrow(new RuntimeException("Permanent network error"))
            .when(requestEncryptionService).jwks();

        var lastKnownKid = getCReqEncKid();

        Awaitility.await().atMost(10, TimeUnit.SECONDS).untilAsserted(() -> {
            verify(metadataController, Mockito.atLeastOnce()).refreshIssuerMetadata();

            assertThat(getCReqEncKid()).isEqualTo(lastKnownKid);

            verify(requestEncryptionService, Mockito.atLeast(3)).jwks();
        });
    }

    private String getCReqEncKid() {
        var om = new ObjectMapper();
        var node = om.readTree(metadataController.getCredentialIssuerMetadataJSON().getBody());

        return node.get("credential_request_encryption").get("jwks").get("keys").get(0).get("kid").asString();
    }

    @TestConfiguration
    static class TestConfig {

        private static final JWK initialKey = TestUtils.generateEcKey();

        @Primary
        @Bean
        RequestEncryptionService requestEncryptionService() {
            var mock = mock(RequestEncryptionService.class);
            doReturn(new JWKSet(initialKey)).when(mock).jwks();
            return mock;
        }
    }
}
