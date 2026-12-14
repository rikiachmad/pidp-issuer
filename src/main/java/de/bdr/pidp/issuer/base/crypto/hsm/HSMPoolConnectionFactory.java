/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerException;
import CryptoServerCXI.CryptoServerCXI;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMConfiguration.HSMGroupConfiguration;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.pool2.BasePooledObjectFactory;
import org.apache.commons.pool2.PooledObject;
import org.apache.commons.pool2.impl.DefaultPooledObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Factory for pooled {@link CryptoServerCXI} HSM connections.
 *
 * <p>Each created connection is authenticated (logged on) and kept alive.
 * Pooled connections are validated by their authentication state and logged
 * off when destroyed.
 */
@Slf4j
class HSMPoolConnectionFactory extends BasePooledObjectFactory<CryptoServerCXI> {

    private final HSMGroupConfiguration hsmConfiguration;

    HSMPoolConnectionFactory(HSMGroupConfiguration hsmConfiguration) {
        this.hsmConfiguration = hsmConfiguration;
    }

    @Override
    public synchronized CryptoServerCXI create() throws CryptoServerException, IOException {
        var cxi = new CryptoServerCXI(hsmConfiguration.cxiDevices(),
            (int) hsmConfiguration.cxiConnectionTimeout().toMillis());
        cxi.setTimeout((int) hsmConfiguration.cxiCommandTimeout().toMillis());
        cxi.setEventHandler(new HSMClusterEventHandler());
        logon(cxi);
        log.info("HSM connection created for group {}", getGroup());
        return cxi;
    }

    @Override
    public PooledObject<CryptoServerCXI> wrap(CryptoServerCXI cxi) {
        log.info("wraps {}", cxi);
        return new DefaultPooledObject<>(cxi);
    }

    @Override
    public boolean validateObject(PooledObject<CryptoServerCXI> pooledObject) {
        try {
            return pooledObject.getObject().getAuthState() != 0;
        } catch (CryptoServerException | IOException e) {
            log.warn("HSM connection validation failed for group {}: {}", getGroup(), e.getMessage());
            return false;
        }
    }

    @Override
    public void destroyObject(PooledObject<CryptoServerCXI> pooledObject) {
        log.info("HSM connection destroyed for group {} (created: {}, lastUsed: {})",
            getGroup(), pooledObject.getCreateInstant(), pooledObject.getLastUsedInstant());
        logoff(pooledObject.getObject());
    }

    void logon(CryptoServerCXI cxi) throws CryptoServerException, IOException {
        var cryptoUser = hsmConfiguration.cryptoUser();
        cxi.logon(cryptoUser.getName(), null, cryptoUser.getPassword().getBytes(StandardCharsets.UTF_8));
        cxi.setKeepSessionAlive(true);
    }

    void logoff(CryptoServerCXI cxi) {
        try {
            cxi.logoff();
        } catch (IOException | CryptoServerException e) {
            log.warn("Could not log off HSM connection for group {}: {}", getGroup(), e.getMessage());
        }
    }

    private String getGroup() {
        return hsmConfiguration.cryptoUser().getGroup();
    }
}
