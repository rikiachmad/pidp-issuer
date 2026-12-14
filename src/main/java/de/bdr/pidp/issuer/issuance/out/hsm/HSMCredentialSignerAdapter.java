/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.out.hsm;

import com.nimbusds.jose.JWSAlgorithm;
import de.bdr.pidp.issuer.base.FileResourceHelper;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMKeyAttributes;
import de.bdr.pidp.issuer.base.crypto.hsm.HSMSigningService;
import de.bdr.pidp.issuer.issuance.config.IssuanceConfiguration;
import de.bdr.pidp.issuer.issuance.core.signer.Algorithm;
import de.bdr.pidp.issuer.issuance.core.signer.CredentialSigner;
import org.jspecify.annotations.NullMarked;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

@NullMarked
@Component
@ConditionalOnProperty(name = "hsm.enabled", havingValue = "true")
class HSMCredentialSignerAdapter implements CredentialSigner {

    private final HSMSigningService hsmSigningService;
    private final HSMKeyAttributes attributes;
    private final X509Certificate rootCertificate;
    private final X509Certificate cert;

    HSMCredentialSignerAdapter(HSMSigningService hsmSigningIssuance, FileResourceHelper fileResourceHelper, IssuanceConfiguration config) {
        this.hsmSigningService = hsmSigningIssuance;
        var keyID = new KeyID(config.getPidSigAliasHsm());
        this.attributes = hsmSigningService.getLatestVersionKeyAttributes(keyID);
        rootCertificate = fileResourceHelper.readCertificate(config.getCaCertPath());
        cert = hsmSigningService.getX509Certificate(attributes.keyID());
    }

    @Override
    public Algorithm getAlgorithm() {
        return Arrays.stream(Algorithm.values())
            .filter(a -> a.getJwsAlgorithm().equals(attributes.algorithm()))
            .findFirst().orElseThrow(() -> new IllegalStateException("No matching alg found"));
    }

    @Override
    public List<X509Certificate> getCertificateChain() {
        return List.of(cert, rootCertificate);
    }

    @Override
    public byte[] sign(byte[] data) {
        var hashed = hash(data, attributes.algorithm());
        return hsmSigningService.sign(attributes.keyID(), hashed);
    }

    @Override
    public List<byte[]> bulkSign(List<byte[]> data) {
        var hashes = data.stream().map(d -> hash(d, attributes.algorithm())).toList();
        return hsmSigningService.bulkSign(attributes.keyID(), hashes);
    }

    private byte[] hash(byte[] bytes, JWSAlgorithm alg) {
        String hashAlg;
        if (alg == JWSAlgorithm.ES256) {
            hashAlg = "SHA-256";
        } else if (alg == JWSAlgorithm.ES384) {
            hashAlg = "SHA-384";
        } else if (alg == JWSAlgorithm.ES512) {
            hashAlg = "SHA-512";
        } else {
            throw new IllegalStateException("Unsupported JWS algorithm");
        }

        MessageDigest md;
        try {
            md = MessageDigest.getInstance(hashAlg);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Unsupported hash algorithm: " + e.getMessage(), e);
        }

        return md.digest(bytes);
    }
}
