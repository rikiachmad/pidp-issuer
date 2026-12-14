/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.config;

import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.vault.core.VaultTemplate;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

@SpringBootTest(classes = {VaultConfig.class})
class VaultConfigITest {

    @RegisterExtension
    static WireMockExtension wireMockServer = WireMockExtension.newInstance()
        .options(com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig().dynamicPort())
        .build();

    @Autowired
    private VaultTemplate vaultTemplate;

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("vault.uri", wireMockServer::baseUrl);
        registry.add("vault.token", () -> "test-token");
        registry.add("vault.namespace", () -> "my-namespace");
    }

    @Test
    @DisplayName("Should include vault token and namespace header in requests to vault server")
    void shouldHandleNamespaceInRequests() {
        wireMockServer.stubFor(get(urlPathEqualTo("/v1/secret/test"))
            .willReturn(aResponse()
                .withStatus(200)
                .withHeader("Content-Type", "application/json")
                .withBody("{\"data\": {\"a\": \"b\"}}")));

        assertDoesNotThrow(() -> {
            vaultTemplate.read("secret/test");
        });

        wireMockServer.verify(getRequestedFor(urlPathEqualTo("/v1/secret/test"))
            .withHeader("X-Vault-Token", equalTo("test-token"))
            .withHeader("X-Vault-Namespace", equalTo("my-namespace"))
        );
    }
}
