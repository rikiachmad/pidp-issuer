/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.vault.authentication.ClientAuthentication;
import org.springframework.vault.authentication.TokenAuthentication;
import org.springframework.vault.client.VaultClient;
import org.springframework.vault.client.VaultEndpoint;
import org.springframework.vault.core.VaultTemplate;

import java.net.URI;

@Configuration
public class VaultConfig {

    @Value("${vault.uri}")
    private String vaultUri;

    @Value("${vault.token}")
    private String vaultToken;

    @Value("${vault.namespace:#{null}}")
    private String vaultNamespace;

    /**
     * Creates the VaultClient.
     * Sets a namespace to the client instance if configured in the "vault.namespace" property.
     */
    @Bean
    public VaultClient vaultClient() {
        VaultEndpoint endpoint = VaultEndpoint.from(URI.create(vaultUri));
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();

        VaultClient.Builder builder = VaultClient.builder()
            .endpoint(endpoint)
            .requestFactory(requestFactory);

        if (vaultNamespace != null && !vaultNamespace.trim().isEmpty()) {
            builder.defaultNamespace(vaultNamespace);
        }

        return builder.build();
    }

    /**
     * Creates the VaultTemplate using the VaultClient.
     */
    @Bean
    public VaultTemplate vaultTemplate(VaultClient vaultClient) {
        ClientAuthentication authentication = new TokenAuthentication(vaultToken);
        return new VaultTemplate(vaultClient, authentication);
    }
}
