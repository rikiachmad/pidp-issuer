/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerCluster;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.slf4j.LoggerFactory;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

@Isolated
class HSMClusterEventHandlerTest {

    private HSMClusterEventHandler eventHandler;
    private ListAppender<ILoggingEvent> listAppender;
    private Logger logger;

    @BeforeEach
    void setUp() {
        eventHandler = new HSMClusterEventHandler();
        logger = (Logger) LoggerFactory.getLogger(HSMClusterEventHandler.class);
        listAppender = new ListAppender<>();
        listAppender.start();
        logger.addAppender(listAppender);
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(listAppender);
    }

    @Test
    void stateChanged_ShouldLogInfo_WhenStateChanges() {
        String device = "TCP:288@127.0.0.1";
        int activeState = CryptoServerCluster.DeviceState.Active.intValue();

        eventHandler.stateChanged(device, activeState);

        List<ILoggingEvent> logs = listAppender.list;
        assertTrue(logs.stream().anyMatch(event ->
            event.getLevel() == Level.INFO &&
            event.getFormattedMessage().contains("HSM device " + device + " state changed to " + activeState)
        ));
    }

    @Test
    void stateChanged_ShouldLogWarn_WhenStateIsClosed() {
        String device = "TCP:288@127.0.0.1";
        int closedState = CryptoServerCluster.DeviceState.Closed.intValue();

        eventHandler.stateChanged(device, closedState);

        List<ILoggingEvent> logs = listAppender.list;
        assertTrue(logs.stream().anyMatch(event ->
            event.getLevel() == Level.INFO &&
            event.getFormattedMessage().contains("HSM device " + device + " state changed to " + closedState)
        ));
        assertTrue(logs.stream().anyMatch(event ->
            event.getLevel() == Level.WARN &&
            event.getFormattedMessage().contains("HSM device " + device + " is offline!")
        ));
    }

    @Test
    void errorOccurred_ShouldLogError() {
        String device = "TCP:288@127.0.0.1";
        int errorCode = 0x1234;
        String errorMsg = "Connection lost";
        String details = "Network timeout";

        eventHandler.errorOccurred(device, errorCode, errorMsg, details);

        List<ILoggingEvent> logs = listAppender.list;
        assertTrue(logs.stream().anyMatch(event ->
            event.getLevel() == Level.ERROR &&
            event.getFormattedMessage().contains("HSM device " + device + " error (1234) occurred: " + errorMsg + " (details: " + details + ")")
        ));
    }
}
