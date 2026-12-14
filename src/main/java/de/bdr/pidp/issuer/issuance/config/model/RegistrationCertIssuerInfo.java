/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.config.model;

import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.util.OrderedJSONObject;
import lombok.Getter;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NullMarked;

@Getter
@NullMarked
public class RegistrationCertIssuerInfo implements IssuerInfo {

    private static final String FORMAT = "registration_cert";
    private final SignedJWT registrationCert;

    public RegistrationCertIssuerInfo(SignedJWT registrationCert) {
        this.registrationCert = registrationCert;
    }

    @Override
    public String format() {
        return FORMAT;
    }

    @Override
    public String data() {
        return registrationCert.serialize();
    }

    @Override
    public JSONObject toJSONObject() {
        JSONObject o = new OrderedJSONObject();

        o.put("format", format());
        o.put("data", data());

        return o;
    }
}
