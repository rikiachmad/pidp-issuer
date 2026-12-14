/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HSMConfigurationTest {
    @Test
    void test_HSMGroupConfiguration_EqualsAndHashCode() {
        var user1 = new HSMConfiguration.CryptoUser("user1", "pass1", "slot1");
        var user2 = new HSMConfiguration.CryptoUser("user1", "pass1", "slot1");
        var user3 = new HSMConfiguration.CryptoUser("user2", "pass2", "slot2");

        var devices1 = new String[]{"1.1.1.1", "1.1.1.2"};
        var devices2 = new String[]{"1.1.1.1", "1.1.1.2"};
        var devices3 = new String[]{"1.1.1.3"};

        var timeout1 = Duration.ofMillis(1000);
        var timeout2 = Duration.ofMillis(1000);
        var timeout3 = Duration.ofMillis(2000);

        var config1 = new HSMConfiguration.HSMGroupConfiguration(devices1, timeout1, timeout1, false, user1);
        var config2 = new HSMConfiguration.HSMGroupConfiguration(devices2, timeout2, timeout2, false, user2);
        var config3 = new HSMConfiguration.HSMGroupConfiguration(devices3, timeout3, timeout3, false, user3);

        assertEquals(config1, config2);
        assertEquals(config1.hashCode(), config2.hashCode());
        assertNotEquals(config1, config3);
        assertNotEquals(config1.hashCode(), config3.hashCode());
    }

    @Test
    void test_HSMGroupConfiguration_Inequality() {
        var user = new HSMConfiguration.CryptoUser("user", "pass", "slot");
        var devices = new String[]{"1.1.1.1"};
        var timeout = Duration.ofMillis(1000);

        var config1 = new HSMConfiguration.HSMGroupConfiguration(devices, timeout, timeout, false, user);

        // Different devices
        var configDiffDevices = new HSMConfiguration.HSMGroupConfiguration(new String[]{"1.1.1.2"}, timeout, timeout, false, user);
        assertNotEquals(config1, configDiffDevices);

        // Different timeout
        var configDiffTimeout = new HSMConfiguration.HSMGroupConfiguration(devices, Duration.ofMillis(2000), timeout, false, user);
        assertNotEquals(config1, configDiffTimeout);

        // Different user
        var configDiffUser = new HSMConfiguration.HSMGroupConfiguration(devices, timeout, timeout, false, new HSMConfiguration.CryptoUser("u2", "p2", "s2"));
        assertNotEquals(config1, configDiffUser);
    }

    @Test
    void test_HSMGroupConfiguration_ToString() {
        var user = new HSMConfiguration.CryptoUser("user", "pass", "slot");
        var devices = new String[]{"1.1.1.1"};
        var timeout = Duration.ofMillis(1000);
        var config = new HSMConfiguration.HSMGroupConfiguration(devices, timeout, timeout, false, user);

        String toString = config.toString();
        assertTrue(toString.contains("HSMGroupConfiguration"));
        assertTrue(toString.contains("1.1.1.1"));
        assertTrue(toString.contains("user"));
    }

    @Test
    void test_HSMGroupConfiguration_Nulls() {
        var config = new HSMConfiguration.HSMGroupConfiguration(null, null, null, false, null);
        assertDoesNotThrow(() -> {
            config.hashCode();
            config.toString();
        });

        assertNotEquals(null, config);
    }
}
