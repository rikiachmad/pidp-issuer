/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import de.bdr.pidp.issuer.base.KeyNotFoundException;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

public abstract class AbstractHSMSignerAdapter {
    private final Logger log = LoggerFactory.getLogger(getClass());
    private final Map<VersionedKeyID, X509Certificate> certificates = new ConcurrentHashMap<>();

    protected HSMKeyAttributes configureKeys(Function<VersionedKeyID, X509Certificate> certificateProvider, List<HSMKeyAttributes> allKeyAttributes, Set<String> patterns, VersionedKeyID currentKeyID) {
        List<HSMKeyAttributes> allValidKeyAttributes = filterConfiguredKeys(allKeyAttributes, patterns);
        HSMKeyAttributes currentKey = allValidKeyAttributes.stream()
            .filter(attr -> attr.keyID().equals(currentKeyID)).findFirst()
            .orElseThrow(() -> new IllegalStateException("No key for signing configured!"));
        allValidKeyAttributes.forEach(
            hsmKeyAttributes -> loadCertificate(certificateProvider, hsmKeyAttributes.keyID(), currentKey.keyID()));
        return currentKey;
    }

    private List<HSMKeyAttributes> filterConfiguredKeys(List<HSMKeyAttributes> allKeyAttributes, Set<String> patterns) {
        return allKeyAttributes.stream()
            .filter(attr -> patterns.stream().anyMatch(pattern -> attr.getKeyName().startsWith(pattern)))
            .toList();
    }

    public void loadCertificate(Function<VersionedKeyID, X509Certificate> certificateProvider, VersionedKeyID keyID, VersionedKeyID currentKeyID) {
        try {
            var certificate = certificateProvider.apply(keyID);
            checkAndLoadCertificate(certificate, keyID, currentKeyID);
        } catch (HSMKeyException e) {
            log.info("Certificate for key {} not exists", keyID);
            if (keyID.equals(currentKeyID)) {
                throw new IllegalStateException("No certificate for signing key found", e);
            }
        }
    }

    private void checkAndLoadCertificate(X509Certificate certificate, VersionedKeyID keyID, VersionedKeyID currentKeyID) {
        boolean loadCert = true;
        try {
            certificate.checkValidity();
        } catch (CertificateExpiredException e) {
            loadCert = false;
            log.info("Certificate for key {} is expired", keyID);
            if (keyID.equals(currentKeyID)) {
                throw new IllegalStateException("Certificate for signing key is expired", e);
            }
        } catch (CertificateNotYetValidException _) {
            log.info("Certificate for key {} is not yet valid", keyID);
        }
        if (loadCert) {
            certificates.put(keyID, certificate);
            log.info("Key with kid {} loaded.", keyID);
        }
    }

    public X509Certificate findCertificate(VersionedKeyID versionedKeyID) {
        X509Certificate certificate = certificates.get(versionedKeyID);
        if (certificate == null) {
            log.warn("Certificate for {} does not exist", versionedKeyID);
            throw new KeyNotFoundException("Certificate not exists");
        }
        Instant exp = certificate.getNotAfter().toInstant();
        if (exp.isBefore(Instant.now())) {
            log.warn("Certificate for {} is expired", versionedKeyID);
            certificates.remove(versionedKeyID);
            throw new KeyNotFoundException("Certificate is expired");
        }
        return certificate;
    }

    @Nullable
    public X509Certificate getCertificate(VersionedKeyID keyID) {
        return certificates.get(keyID);
    }
}
