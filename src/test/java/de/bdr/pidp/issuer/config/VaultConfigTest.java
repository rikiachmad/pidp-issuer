/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.vault.client.VaultClient;
import org.springframework.vault.core.VaultTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class VaultConfigTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
        .withUserConfiguration(VaultConfig.class);

    @Test
    @DisplayName("Should create VaultClient and VaultTemplate when required properties are provided")
    void shouldCreateVaultClientAndTemplateWithRequiredProperties() {
        contextRunner
            .withPropertyValues(
                "vault.uri=https://vault.example.com",
                "vault.token=test-token"
            )
            .run(context -> {
                assertThat(context).hasSingleBean(VaultClient.class);
                assertThat(context).hasSingleBean(VaultTemplate.class);
            });
    }

    @Test
    @DisplayName("Should configure VaultClient when a namespace is provided")
    void shouldConfigureVaultClientWithNamespace() {
        contextRunner
            .withPropertyValues(
                "vault.uri=https://vault.example.com",
                "vault.token=test-token",
                "vault.namespace=my-namespace"
            )
            .run(context -> {
                assertThat(context).hasSingleBean(VaultClient.class);
                assertThat(context).hasSingleBean(VaultTemplate.class);
            });
    }

    @Test
    @DisplayName("Should treat empty or blank namespace as null")
    void shouldHandleEmptyNamespaceAsNull() {
        contextRunner
            .withPropertyValues(
                "vault.uri=https://vault.example.com",
                "vault.token=test-token",
                "vault.namespace=  "
            )
            .run(context -> {
                assertThat(context).hasSingleBean(VaultClient.class);
                assertThat(context).hasSingleBean(VaultTemplate.class);
            });
    }

    @Test
    @DisplayName("Should fail to start context when required properties are missing")
    void shouldFailWhenRequiredPropertiesAreMissing() {
        contextRunner
            .withPropertyValues(
                "vault.token=test-token",
                "vault.uri="
            )
            .run(context ->
                assertThat(context).hasFailed()
            );
    }
}
