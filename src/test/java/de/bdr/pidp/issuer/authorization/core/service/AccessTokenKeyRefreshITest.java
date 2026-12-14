/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.service;

import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.authorization.core.domain.AccessTokenKeyRefreshEvent;
import de.bdr.pidp.issuer.authorization.in.DiscoveryPortIn;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.vault.core.VaultTemplate;

import java.util.Objects;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = "hsm.enabled=false")
class AccessTokenKeyRefreshITest {

    @Autowired
    private DiscoveryPortIn discoveryService;

    @Autowired
    private AuthorizationConfiguration configuration;

    @Autowired
    private VaultTemplate vaultTemplate;

    @Autowired
    private ApplicationEventPublisher applicationEventPublisher;

    @Test
    void discoveryJwkSetContainsNewKeyVersionAfterRefreshEvent() {
        var transit = vaultTemplate.opsForTransit(configuration.getKms().getTransitPath());
        var atSigAlias = configuration.getAtSigAlias();
        var keyID = new KeyID(atSigAlias);

        // given
        var before = discoveryService.provideAccessTokenPublicKeys();
        var latestVersionBefore = Objects.requireNonNull(transit.getKey(atSigAlias)).getLatestVersion();
        transit.rotate(atSigAlias);
        var newVersion = Objects.requireNonNull(transit.getKey(atSigAlias)).getLatestVersion();
        var newKid = atSigAlias + "/" + newVersion;

        assertThat(newVersion).isGreaterThan(latestVersionBefore);
        assertThat(before.getKeyByKeyId(newKid)).isNull();

        // when
        applicationEventPublisher.publishEvent(new AccessTokenKeyRefreshEvent(keyID));

        // then
        Awaitility.await()
            .atMost(10, TimeUnit.SECONDS)
            .untilAsserted(() -> {
                var after = discoveryService.provideAccessTokenPublicKeys();
                assertThat(after.getKeyByKeyId(newKid)).isNotNull();
                before.getKeys().forEach(jwk ->
                    assertThat(after.getKeyByKeyId(jwk.getKeyID()))
                        .describedAs("previously-served key %s must still be present", jwk.getKeyID())
                        .isNotNull());
            });
    }
}
