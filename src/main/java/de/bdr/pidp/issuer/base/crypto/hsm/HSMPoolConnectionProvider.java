/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerException;
import CryptoServerCXI.CryptoServerCXI;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMConfiguration.HSMGroupConfiguration;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.pool2.ObjectPool;
import org.apache.commons.pool2.impl.BaseObjectPoolConfig;
import org.apache.commons.pool2.impl.GenericObjectPool;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

@Slf4j
class HSMPoolConnectionProvider implements HSMConnectionProvider {

    private final HSMGroupConfiguration hsmConfiguration;
    private final ObjectPool<CryptoServerCXI> pool;

    public HSMPoolConnectionProvider(HSMGroupConfiguration hsmConfiguration, HSMConfiguration.ConnectionPool poolConfiguration) {
        this.hsmConfiguration = hsmConfiguration;

        var poolConfig = poolConfiguration.getConfig().clone();
        if (poolConfig.getMaxTotal() != poolConfig.getMaxIdle()) {
            log.warn("HSM connection pool for group {} has max-idle ({}) != max-total ({}), which may lead to high connection churn under heavy load",
                getGroup(), poolConfig.getMaxIdle(), poolConfig.getMaxTotal());
        }
        if (poolConfig.getJmxNamePrefix().equals(BaseObjectPoolConfig.DEFAULT_JMX_NAME_PREFIX)) {
            poolConfig.setJmxNamePrefix(getGroup());
        }
        this.pool = new GenericObjectPool<>(new HSMPoolConnectionFactory(hsmConfiguration), poolConfig);
        log.info("HSM connection pool enabled for group {} (max-total: {}, max-wait: {} ms)",
            getGroup(), poolConfig.getMaxTotal(), poolConfig.getMaxWaitDuration().toMillis());
    }

    @Override
    public <T> @Nullable T executeNullable(HSMFunction<T> action) throws CryptoServerException, IOException {
        CryptoServerCXI borrowed;
        try {
            borrowed = pool.borrowObject();
        } catch (Exception e) {
            log.error("Failed to borrow HSM connection from pool for group {}", getGroup(), e);
            throw new PidServerException("HSM connection pool threw unexpected exception while borrowing pool item", e);
        }
        try {
            ensureLoginOn(borrowed);
            return action.executeWithConnection(borrowed);
        } finally {
            try {
                pool.returnObject(borrowed);
            } catch (Exception e) {
                log.error("Failed to return HSM connection to pool for group {}", getGroup(), e);
                try {
                    pool.invalidateObject(borrowed);
                } catch (Exception ex) {
                    log.error("Failed to invalidate HSM connection in pool for group {}", getGroup(), ex);
                }
            }
        }
    }

    @Override
    public String getGroup() {
        return hsmConfiguration.cryptoUser().getGroup();
    }

    private void ensureLoginOn(CryptoServerCXI cxi) throws CryptoServerException, IOException {
        if (hsmConfiguration.cxiEnsureAuthenticationPerCall() && cxi.getAuthState() == 0) {
            log.info("Re-authenticating HSM pooled connection for group {}", getGroup());
            logon(cxi);
        }
    }

    private void logon(CryptoServerCXI cxi) throws CryptoServerException, IOException {
        HSMConfiguration.CryptoUser cryptoUser = hsmConfiguration.cryptoUser();
        cxi.logon(cryptoUser.getName(), null, cryptoUser.getPassword().getBytes(StandardCharsets.UTF_8));
        cxi.setKeepSessionAlive(true);
    }

    @Override
    public void close() {
        log.info("Closing HSM connection pool for group {}", getGroup());
        pool.close();
    }
}
