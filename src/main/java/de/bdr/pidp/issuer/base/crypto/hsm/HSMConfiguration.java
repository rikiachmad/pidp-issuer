/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerCXI.CryptoServerCXI;
import io.micrometer.core.instrument.binder.commonspool2.CommonsObjectPool2Metrics;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.apache.commons.pool2.impl.GenericObjectPoolConfig;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

@Setter
@Getter
@Validated
@Configuration
@ConfigurationProperties(prefix = "hsm")
class HSMConfiguration {

    private ConnectionPool connectionPool = new ConnectionPool();

    /**
     * IP or hostnames of the CXI devices.
     */
    private String[] cxiDevices;
    /**
     * Timeout used when opening the CXI connection.
     * Spring will automatically convert the textual value (e.g. “3000ms”) to a {@link Duration}.
     */
    private Duration cxiConnectionTimeout;
    /**
     * Timeout used for execution of commands on CXI.
     */
    private Duration cxiCommandTimeout;

    private boolean cxiEnsureAuthenticationPerCall;
    /**
     * All crypto‑user definitions (ident, issuance, auth).  The map key is the logical name
     * that appears in the property path (e.g. {@code ident}, {@code issuance}, {@code auth}).
     *
     * <p>Using a map makes the bean extensible – you can add new users later without touching
     * Java code, only the properties file.
     */
    private Map<String, CryptoUser> cryptoUser;

    @Getter
    @Setter
    public static class ConnectionPool {
        private boolean enabled = false;
        @NestedConfigurationProperty
        private ExtendedGenericObjectPoolConfig<CryptoServerCXI> config = new ExtendedGenericObjectPoolConfig<>();

        @NoArgsConstructor
        public static class ExtendedGenericObjectPoolConfig<T> extends GenericObjectPoolConfig<T> {
            /**
             * For visibility in the application properties because getter and setter must match name suffix to be recognised by ConfigurationProperties
             * @see GenericObjectPoolConfig#setMaxWait(Duration)
             */
            public void setMaxWaitDuration(final Duration maxWaitDuration) {
                setMaxWait(maxWaitDuration);
            }
        }
    }

    @Getter
    @Setter
    @ToString
    @EqualsAndHashCode
    @AllArgsConstructor
    static class CryptoUser {
        private String name;
        private String password;
        /** Logical slot/group on the HSM (e.g. {@code SLOT_0002}). */
        private String group;
    }

    record HSMGroupConfiguration(String[] cxiDevices, Duration cxiConnectionTimeout, Duration cxiCommandTimeout, boolean cxiEnsureAuthenticationPerCall, CryptoUser cryptoUser) {
        @Override
        public boolean equals(@Nullable Object o) {
            if (o == null || getClass() != o.getClass()) return false;
            HSMGroupConfiguration that = (HSMGroupConfiguration) o;
            return Objects.deepEquals(cxiDevices(), that.cxiDevices()) &&
                   Objects.equals(cryptoUser(), that.cryptoUser()) &&
                   Objects.equals(cxiCommandTimeout(), that.cxiCommandTimeout()) &&
                   Objects.equals(cxiConnectionTimeout(), that.cxiConnectionTimeout());
        }

        @Override
        public int hashCode() {
            return Objects.hash(Arrays.hashCode(cxiDevices()), cxiConnectionTimeout(), cxiCommandTimeout(), cryptoUser());
        }

        @Override
        public String toString() {
            return "HSMGroupConfiguration{" +
                "cxiDevices=" + Arrays.toString(cxiDevices) +
                ", cxiConnectionTimeout=" + cxiConnectionTimeout +
                ", cxiCommandTimeout=" + cxiCommandTimeout +
                ", cryptoUser=" + cryptoUser +
                '}';
        }
    }

    /**
     * Binds Apache Commons Pool 2 metrics for the HSM connection pools to the
     * application's {@code MeterRegistry} (exposed at {@code /actuator/prometheus}).
     * The pools register themselves in the {@code hsm} JMX domain (see
     * {@link HSMPoolConnectionProvider}), which this binder discovers.
     */
    @Bean
    @ConditionalOnProperty(name = {"hsm.enabled", "hsm.connection-pool.enabled"}, havingValue = "true")
    public CommonsObjectPool2Metrics hsmConnectionPoolMetrics() {
        return new CommonsObjectPool2Metrics();
    }

    @Bean(name = "hsmAuthenticationIssuance", destroyMethod = "close")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMConnectionProvider hsmAuthenticationIssuance() {
        var config = new HSMGroupConfiguration(cxiDevices, cxiConnectionTimeout, cxiCommandTimeout, cxiEnsureAuthenticationPerCall, cryptoUser.get("issuance"));

        if (connectionPool.isEnabled()) {
            return new HSMPoolConnectionProvider(config, connectionPool);
        } else {
            return new HSMSingleConnectionProvider(config);
        }
    }

    @Bean(name = "hsmSigningIssuance")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMSigningService hsmSigningIssuance(HSMConnectionProvider hsmAuthenticationIssuance) {
        return new HSMSigningService(hsmAuthenticationIssuance);
    }

    @Bean(name = "hsmAuthenticationAuthorization", destroyMethod = "close")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMConnectionProvider hsmAuthenticationAuthorization() {
        var config = new HSMGroupConfiguration(cxiDevices, cxiConnectionTimeout, cxiCommandTimeout, cxiEnsureAuthenticationPerCall, cryptoUser.get("authorization"));
        if (connectionPool.isEnabled()) {
            return new HSMPoolConnectionProvider(config, connectionPool);
        } else {
            return new HSMSingleConnectionProvider(config);
        }
    }

    @Bean(name = "hsmSigningAuthorization")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMSigningService hsmSigningAuthorization(HSMConnectionProvider hsmAuthenticationAuthorization) {
        return new HSMSigningService(hsmAuthenticationAuthorization);
    }

    @Bean(name = "hsmAuthenticationIdentification", destroyMethod = "close")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMConnectionProvider hsmAuthenticationIdentification() {
        var config = new HSMGroupConfiguration(cxiDevices, cxiConnectionTimeout, cxiCommandTimeout, cxiEnsureAuthenticationPerCall, cryptoUser.get("identification"));
        if (connectionPool.isEnabled()) {
            return new HSMPoolConnectionProvider(config, connectionPool);
        } else {
            return new HSMSingleConnectionProvider(config);
        }
    }

    @Bean(name = "hsmSigningIdentification")
    @ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
    public HSMSigningService hsmSigningIdentification(HSMConnectionProvider hsmAuthenticationIdentification) {
        return new HSMSigningService(hsmAuthenticationIdentification);
    }
}
