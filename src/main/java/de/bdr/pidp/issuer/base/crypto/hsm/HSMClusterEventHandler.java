/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerCluster;
import lombok.extern.slf4j.Slf4j;

@Slf4j
public class HSMClusterEventHandler implements CryptoServerCluster.EventHandler {
    /**
     * Called when the status of an HSM in the cluster changes.
     *
     * @param device The HSM device address (e.g. "TCP:288@127.0.0.1")
     * @param state  The new status code of the device (e.g. 0 for Closed, 1 for Open and 2 for Active)
     */
    @Override
    public void stateChanged(String device, int state) {
        log.info("HSM device {} state changed to {}", device, state);

        if (state == CryptoServerCluster.DeviceState.Closed.intValue()) {
            log.warn("HSM device {} is offline!", device);
        }
    }

    /**
     * Called when a connection or operational error occurs on an HSM.
     *
     * @param device    The affected HSM device
     * @param errorCode The numerical Utimaco error code
     * @param errorMsg  The error message as text
     * @param details   Additional details or stack trace information regarding the error
     */
    @Override
    public void errorOccurred(String device, int errorCode, String errorMsg, String details) {
        log.error(
            "HSM device {} error ({}) occurred: {} (details: {})",
            device,
            Integer.toHexString(errorCode),
            errorMsg,
            details
        );
    }
}
