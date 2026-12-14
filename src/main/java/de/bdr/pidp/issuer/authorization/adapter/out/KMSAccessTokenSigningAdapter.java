/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.adapter.out;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.authorization.port.out.AccessTokenSigningPortOut;
import de.bdr.pidp.issuer.authorization.port.out.KMSKeyException;
import de.bdr.pidp.issuer.authorization.port.out.KeyNotFoundException;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import de.bdr.pidp.issuer.base.jwk.JWKUtils;
import org.springframework.stereotype.Service;
import org.springframework.vault.client.VaultClientResponseException;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.support.VaultResponse;
import org.springframework.vault.support.VaultTransitKey;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

@Service
public class KMSAccessTokenSigningAdapter implements AccessTokenSigningPortOut {
    // uses new signing key version only after it is at least poll interval + 2 * poll interval (as grace period) old
    private static final int POLLING_INTERVAL_MULTIPLIER = 3;
    private static final String KEY_PROPERTY_CREATION_TIME = "creation_time";
    private static final String KEY_PROPERTY_PUBLIC_KEY = "public_key";

    private final Duration minSigningKeyAge;
    private final VaultTemplate vaultTemplate;
    private final String transitPath;
    private final JsonMapper jsonMapper = new JsonMapper();

    public KMSAccessTokenSigningAdapter(VaultTemplate vaultTemplate, AuthorizationConfiguration config) {
        this.vaultTemplate = vaultTemplate;
        this.transitPath = config.getKms().getTransitPath();
        this.minSigningKeyAge = config.getAtSigKeyRefreshInterval().multipliedBy(POLLING_INTERVAL_MULTIPLIER);
    }

    @Override
    public KeyAttributes getSigningKeyAttributes(KeyID kid) {
        VaultTransitKey key = vaultTemplate.opsForTransit(transitPath).getKey(kid.value());
        if (key == null) {
            throw new KeyNotFoundException("Key by the given keyID not found");
        }
        var keyVersion = selectSigningKeyVersion(key);
        var vKid = new VersionedKeyID(kid, keyVersion);
        var alg = matchJWSAlgorithm(key);

        return new KeyAttributes(vKid, alg);
    }

    private int selectSigningKeyVersion(VaultTransitKey key) {
        var acceptableKeyCreationTime = Instant.now().minus(minSigningKeyAge);
        int oldestFound = key.getLatestVersion();
        int minVersion = Math.max(key.getMinEncryptionVersion(), key.getMinDecryptionVersion());
        for (int i = key.getLatestVersion(); i >= minVersion; i--) {
            var current = key.getKeys().get(Integer.toString(i));
            if (current == null) {
                continue;
            }
            if (extractKeyCreationTime(current).isBefore(acceptableKeyCreationTime)) {
                return i;
            }
            oldestFound = i;
        }
        return oldestFound;
    }

    @Override
    public Base64URL sign(VersionedKeyID keyID, byte[] hash) {
        var path = "%s/sign/%s".formatted(transitPath, keyID.keyID().value());
        VaultResponse response;
        try {
            response = vaultTemplate.write(path, Map.of(
                "input", Base64.encode(hash).toString(),
                "marshaling_algorithm", "jws",
                "key_version", keyID.version()
            ));
        } catch (VaultClientResponseException e) {
            throw new KMSKeyException("Signature creation failed, KMS returned error", e);
        }
        if (response == null || response.getData() == null || !(response.getData().get("signature") instanceof String signature)) {
            throw new KMSKeyException("Signature creation failed, empty response");
        }

        // signature is of format vault:v1:MFkwEwYHKoZIzj0... where the last part is already base64url encoded
        var parts = signature.split(":");
        var last = parts[parts.length - 1];

        return new Base64URL(last);
    }

    @Override
    public List<JWK> getPublicKeys(KeyID keyID) {
        var key = vaultTemplate.opsForTransit(transitPath).getKey(keyID.value());
        if (key == null) {
            throw new KeyNotFoundException("Key by the given keyID not found");
        }
        return key.getKeys().entrySet().stream().map(entry -> {
            var pub = extractKeyProperty(entry.getValue(), KEY_PROPERTY_PUBLIC_KEY);
            try {
                var jwk = JWK.parseFromPEMEncodedObjects(pub);
                var kid = new VersionedKeyID(keyID, Integer.parseInt(entry.getKey())).toString();
                return JWKUtils.extendWithKeyID(jwk, kid);
            } catch (JOSEException e) {
                throw new KMSKeyException("Could not get public key", e);
            }
        }).toList();
    }

    private String extractKeyProperty(Object key, String field) {
        return jsonMapper.valueToTree(key).get(field).asString();
    }

    private Instant extractKeyCreationTime(Object key) {
        return OffsetDateTime.parse(extractKeyProperty(key, KEY_PROPERTY_CREATION_TIME)).toInstant();
    }

    private JWSAlgorithm matchJWSAlgorithm(VaultTransitKey key) {
        return switch (key.getType()) {
            case "ecdsa-p256" -> JWSAlgorithm.ES256;
            case "ecdsa-p384" -> JWSAlgorithm.ES384;
            case "ecdsa-p521" -> JWSAlgorithm.ES512;
            default -> throw new KMSKeyException("Unsupported KMS key");
        };
    }

}
