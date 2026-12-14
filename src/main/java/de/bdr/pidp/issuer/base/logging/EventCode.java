/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.logging;

public enum EventCode {
    EVENT_SAVE_METRIC_FAILED,
    EVENT_AUTH_CODE_BURNED_ISSUANCE_FAILED;

    /** JSON key under which the event code is written into structured log entries. */
    public static final String KEY = "event_code";
}
