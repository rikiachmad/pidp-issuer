/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerException;
import CryptoServerCXI.CryptoServerCXI;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.util.X509CertUtils;
import de.bdr.pidp.issuer.base.KeyNotFoundException;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class HSMSigningService {
    private static final int SIGN_MECHANISM_PARAMETER = 0;
    private static final byte[][] BYTE_ARRAY = new byte[0][];
    private static final int MAX_HASHES_PER_BULK_SIGN = 16;

    private final HSMConnectionProvider connection;
    private final Map<VersionedKeyID, CryptoServerCXI.Key> keyCache = new ConcurrentHashMap<>();

    HSMSigningService(HSMConnectionProvider connection) {
        this.connection = connection;
    }

    public HSMKeyAttributes getLatestVersionKeyAttributes(KeyID keyID) {
        var attributes = getKeyAttributes(keyID).stream()
            .reduce((k1, k2) -> k1.getSpecifier() > k2.getSpecifier() ? k1 : k2)
            .orElseThrow(() -> new KeyNotFoundException("Key by the given keyID not found"));
        return new HSMKeyAttributes(new VersionedKeyID(keyID, attributes.getSpecifier()), getJWSAlgorithm(attributes));
    }

    public List<HSMKeyAttributes> getAllKeyAttributes() {
        return getKeyAttributes(null).stream()
            .map(k -> {
                try {
                    return new HSMKeyAttributes(new VersionedKeyID(new KeyID(k.getName()), k.getSpecifier()), getJWSAlgorithm(k));
                } catch (CryptoServerException e) {
                    throw new HSMKeyException(e);
                }
            }).toList();
    }

    protected byte[] getCertificate(VersionedKeyID keyID) {
        try {
            var key = findKey(keyID);
            var attributes = connection.execute(cxi -> cxi.getKeyAttributes(key, true));
            var cert = attributes.getCertificate();
            if (cert == null || cert.length == 0) {
                throw new HSMKeyException("Key does not contain certificate");
            }
            return cert;
        } catch (CryptoServerException | IOException e) {
            throw new HSMKeyException(e);
        }
    }

    public X509Certificate getX509Certificate(VersionedKeyID versionedKeyID) {
        var rawCert = getCertificate(versionedKeyID);
        try {
            return X509CertUtils.parseWithException(rawCert);
        } catch (CertificateException e) {
            throw new PidServerException("Certificate could not be parsed", e);
        }
    }

    public byte[] sign(VersionedKeyID keyID, byte[] hash) {
        try {
            var key = findKey(keyID);
            return connection.execute(cxi -> cxi.sign(key, SIGN_MECHANISM_PARAMETER, hash));
        } catch (CryptoServerException | IOException e) {
            throw new HSMKeyException(e);
        }
    }

    public List<byte[]> bulkSign(VersionedKeyID keyID, List<byte[]> hashes) {
        try {
            CryptoServerCXI.Key key = findKey(keyID);

            var signatures = connection.execute(cxi -> {
                List<byte[]> results = new ArrayList<>(hashes.size());
                for (int i = 0; i < hashes.size(); i += MAX_HASHES_PER_BULK_SIGN) {
                    int end = Math.min(i + MAX_HASHES_PER_BULK_SIGN, hashes.size());
                    byte[][] data = hashes.subList(i, end).toArray(BYTE_ARRAY);
                    byte[][] bytes = cxi.bulkSign(key, SIGN_MECHANISM_PARAMETER, data);

                    results.addAll(Arrays.asList(bytes));
                }
                return results;
            });
            return Collections.unmodifiableList(signatures);
        } catch (CryptoServerException | IOException e) {
            throw new HSMKeyException(e);
        }
    }

    private List<CryptoServerCXI.KeyAttributes> getKeyAttributes(@Nullable KeyID kid) {
        try {
            var searchAttributes = constructKeyAttributes(kid);
            var attributes = connection.execute(cxi -> cxi.listKeys(searchAttributes));

            return Arrays.stream(attributes).toList();
        } catch (CryptoServerException | IOException e) {
            throw new HSMKeyException(e);
        }
    }

    private CryptoServerCXI.KeyAttributes constructKeyAttributes(VersionedKeyID keyID) throws CryptoServerException {
        var keyAttributes = constructKeyAttributes(keyID.keyID());
        keyAttributes.setSpecifier(keyID.version());

        return keyAttributes;
    }

    private CryptoServerCXI.KeyAttributes constructKeyAttributes(@Nullable KeyID kid) throws CryptoServerException {
        var keyAttributes = new CryptoServerCXI.KeyAttributes();
        if (kid != null) {
            keyAttributes.setName(kid.value());
        }
        keyAttributes.setGroup(connection.getGroup());

        return keyAttributes;
    }

    private JWSAlgorithm getJWSAlgorithm(CryptoServerCXI.KeyAttributes keyAttributes) {
        if (keyAttributes.getAlgo() != CryptoServerCXI.KEY_ALGO_ECDSA) {
            throw new HSMKeyException("Unsupported HSM key");
        }
        return switch (keyAttributes.getSize()) {
            case 256 -> JWSAlgorithm.ES256;
            case 384 -> JWSAlgorithm.ES384;
            case 512 -> JWSAlgorithm.ES512;
            default -> throw new HSMKeyException("Unsupported HSM key size");
        };
    }

    private CryptoServerCXI.Key findKey(VersionedKeyID keyID) {
        return keyCache.computeIfAbsent(keyID, id -> {
            CryptoServerCXI.KeyAttributes keyAttributes;
            try {
                keyAttributes = constructKeyAttributes(id);
            } catch (CryptoServerException e) {
                throw new HSMKeyException(e);
            }

            CryptoServerCXI.Key key;
            try {
                key = connection.executeNullable(cxi -> cxi.findKey(keyAttributes));
            } catch (CryptoServerException e) {
                // thrown when CryptoServerCXI is configured as cluster (hsm.cxi-devices property with more than one device)
                throw new KeyNotFoundException("Key by the given keyID not found: " + e.getMessage());
            } catch (IOException e) {
                throw new HSMKeyException(e);
            }
            if (key == null) {
                throw new KeyNotFoundException("Key by the given keyID not found");
            }
            return key;
        });
    }
}
