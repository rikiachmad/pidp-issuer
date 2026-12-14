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
import org.jspecify.annotations.Nullable;

import java.io.IOException;

@Slf4j
class HSMSingleConnectionProvider implements HSMConnectionProvider {

    private final HSMGroupConfiguration hsmConfiguration;
    private final HSMPoolConnectionFactory hsmConnectionFactory;
    private CryptoServerCXI cxi;

    public HSMSingleConnectionProvider(HSMGroupConfiguration hsmConfiguration) {
        this.hsmConfiguration = hsmConfiguration;
        this.hsmConnectionFactory = new HSMPoolConnectionFactory(hsmConfiguration);
        try {
            this.cxi = hsmConnectionFactory.create();
        } catch (IOException | CryptoServerException e) {
            throw new PidServerException("Could not init HSM connection", e);
        }
        log.info("HSM single connection enabled for group {}", getGroup());
    }

    @Override
    public <T> @Nullable T executeNullable(HSMFunction<T> action) throws CryptoServerException, IOException {
        ensureAuthenticated();
        return action.executeWithConnection(cxi);
    }

    protected void ensureAuthenticated() throws CryptoServerException, IOException {
        if (hsmConfiguration.cxiEnsureAuthenticationPerCall()) {
            ensureLogin();
        }
    }

    private synchronized void ensureLogin() throws CryptoServerException, IOException {
        boolean notAuthenticated;
        try {
            notAuthenticated = (cxi.getAuthState() == 0);
            if (notAuthenticated) {
                log.info("HSM AuthState not authenticated for group {}", getGroup());
            }
        } catch (CryptoServerException e) {
            log.warn("Could not get HSM AuthState for group {}, re-establishing connection: {}", getGroup(), e.getMessage());
            hsmConnectionFactory.logoff(cxi);
            notAuthenticated = true;
            cxi = hsmConnectionFactory.create();
        }

        if (notAuthenticated) {
            hsmConnectionFactory.logon(cxi);
        }
    }

    @Override
    public String getGroup() {
        return hsmConfiguration.cryptoUser().getGroup();
    }

    @Override
    public void close() {
        log.info("Closing HSM single connection for group {}", getGroup());
        hsmConnectionFactory.logoff(cxi);
    }
}
