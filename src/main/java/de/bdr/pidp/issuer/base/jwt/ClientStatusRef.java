/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.jwt;

import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.util.DateUtils;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.text.ParseException;
import java.time.Instant;
import java.util.AbstractMap;
import java.util.Date;
import java.util.Map;
import java.util.Objects;

/// Class to handle JOSE status list reference according to Standard ETSI 119 476-3
/// ```
/// {
///   "client_status": {
///     "status": {
///       "status_list": {
///         "idx": 0,
///         "uri": "https://example.com/statuslists/1"
///       }
///     },
///     "exp": 1756099308
///   }
/// }
/// ```
public record ClientStatusRef(StatusListRef statusListRef, Instant exp) {
    private static final String CLIENT_STATUS_CLAIM = "client_status";
    private static final String EXPIRATION_CLAIM = "exp";

    public URI uri() {
        return statusListRef.uri();
    }

    public int index() {
        return statusListRef.index();
    }

    public static @Nullable ClientStatusRef parse(final JWTClaimsSet jwtClaimsSet) throws ParseException {
        var clientStatus = jwtClaimsSet.getJSONObjectClaim(CLIENT_STATUS_CLAIM);
        if (clientStatus == null) {
            return null;
        }
        var exp = JSONObjectUtils.getEpochSecondAsDate(clientStatus, EXPIRATION_CLAIM); // can be updated to getEpochSecondsAsInstant with nimbus-jose-jwt 11.0

        var statusRef = StatusListRef.parse(clientStatus);

        if (statusRef == null || exp == null) {
            throw new ParseException("client_status expected to contain status & exp claim", 0);
        }

        return new ClientStatusRef(statusRef, exp.toInstant());
    }

    public Map.Entry<String, JSONObject> toJWTClaim() {
        var status = statusListRef.toJWTClaim();

        JSONObject clientStatus = new JSONObject();
        clientStatus.put(status.getKey(), status.getValue());
        clientStatus.put(EXPIRATION_CLAIM, DateUtils.toSecondsSinceEpoch(Date.from(exp)));

        return new AbstractMap.SimpleImmutableEntry<>(CLIENT_STATUS_CLAIM, clientStatus);
    }

    @Override
    public boolean equals(@Nullable Object o) {
        if (o == null || getClass() != o.getClass()) return false;
        ClientStatusRef that = (ClientStatusRef) o;
        return Objects.equals(exp, that.exp) && Objects.equals(statusListRef, that.statusListRef);
    }

    @Override
    public int hashCode() {
        return Objects.hash(statusListRef, exp);
    }
}
