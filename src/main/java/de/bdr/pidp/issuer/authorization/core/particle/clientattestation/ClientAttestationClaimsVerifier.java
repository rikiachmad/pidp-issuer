/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle.clientattestation;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.validators.BadJWTExceptions;
import de.bdr.pidp.issuer.base.jwt.ClientStatusRef;
import de.bdr.pidp.issuer.base.jwt.JWTClaimsVerifier;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;

@NullMarked
class ClientAttestationClaimsVerifier extends JWTClaimsVerifier<ClientAttestationSecurityContext> {

    private final Duration minClientStatusLifetime;

    ClientAttestationClaimsVerifier(int maxClockSkew, Duration minClientStatusLifetime) {
        this.minClientStatusLifetime = minClientStatusLifetime;
        setMaxClockSkew(maxClockSkew);
    }

    @Override
    public void verify(JWTClaimsSet claimsSet, ClientAttestationSecurityContext context) throws BadJWTException {
        verifyTimeClaims(claimsSet);

        verifySubjectClaim(claimsSet, context);

        final JWK jwk = verifyConfirmationClaim(claimsSet);

        context.setKey(jwk);

        final ClientStatusRef statusRef = verifyStatusListRef(claimsSet);

        context.setClientStatusRef(statusRef);
    }

    private void verifyTimeClaims(JWTClaimsSet claimsSet) throws BadJWTException {
        final Date nowRef = new Date();

        verifyExpirationClaim(claimsSet, nowRef);

        verifyIssuedAtClaimIfPresent(claimsSet, nowRef);

        verifyNotBeforeClaimIfPresent(claimsSet, nowRef);
    }

    private void verifySubjectClaim(JWTClaimsSet claimsSet, ClientAttestationSecurityContext context) throws BadJWTException {
        final String sub = claimsSet.getSubject();

        if (sub == null) {
            throw BadJWTExceptions.MISSING_SUB_CLAIM_EXCEPTION;
        }

        if (!sub.equals(context.getClientId())) {
            throw new BadJWTException("JWT subject does not match client_id");
        }
    }

    private JWK verifyConfirmationClaim(JWTClaimsSet claimsSet) throws BadJWTException {
        final ClientAttestationConfirmation cnf;

        try {
            cnf = ClientAttestationConfirmation.parse(claimsSet);
        } catch (ParseException e) {
            throw new BadJWTException("Invalid JWT confirmation key: " + e.getMessage());
        }

        if (cnf == null) {
            throw new BadJWTException("Missing JWT confirmation key (cnf.jwk) claim");
        }

        return cnf.getJwk();
    }

    /**
     * presence of the status list reference is optional for now
     */
    private @Nullable ClientStatusRef verifyStatusListRef(JWTClaimsSet claimsSet) throws BadJWTException {
        final ClientStatusRef ref;

        try {
            ref = ClientStatusRef.parse(claimsSet);
        } catch (java.text.ParseException e) {
            throw new BadJWTException("Invalid client status reference: could not be parsed", e);
        }

        if (ref != null && Instant.now().until(ref.exp()).compareTo(minClientStatusLifetime) < 0) {
            throw new BadJWTException("Invalid client status reference: exp is less than " + minClientStatusLifetime.toDays() + " days in the future");
        }

        return ref;
    }
}
