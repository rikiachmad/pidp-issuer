/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core;

import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import org.springframework.modulith.NamedInterface;

import java.time.Instant;

@NamedInterface
public record PidCredentialIssuedEvent(int issuedCredentialsCount, Instant issuedAt, String accessTokenID, String clientID, CredentialConfigurationID credentialConfigurationID) {
}
