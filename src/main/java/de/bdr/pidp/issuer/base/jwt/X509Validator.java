/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.jwt;

import de.bdr.pidp.issuer.base.logging.LogType;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jcajce.PKIXExtendedParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXReason;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
public class X509Validator {
    static {
        /*
        * When loading the CRL via an HTTP connection, BC sets a timeout of 15 seconds.
        * See org.bouncycastle.jce.provider.CrlCache
         */
        System.setProperty("org.bouncycastle.x509.crl_cache_ttl", "3600"); // Set max. CRL cache time to 1 hour (3600 seconds) nach app.properties verschieben
        System.setProperty("org.bouncycastle.x509.enableCRLDP", "true"); // Enable fetching via CRL distribution points automatically
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final CertPathValidator cpv;
    private final CertificateFactory cf;
    private final boolean allowSelfSigned;
    private final Set<String> noCrlCheck;

    public X509Validator(boolean allowSelfSigned, Set<String> noCrlCheck) {
        this.allowSelfSigned = allowSelfSigned;
        this.noCrlCheck = noCrlCheck;
        try {
            cpv = CertPathValidator.getInstance("PKIX", BouncyCastleProvider.PROVIDER_NAME);
            cf = CertificateFactory.getInstance("X.509");
        } catch (NoSuchAlgorithmException | CertificateException | NoSuchProviderException e) {
            throw new IllegalStateException(e);
        }
    }

    public void validate(Set<X509Certificate> anchorCerts, List<X509Certificate> certChain, String clientId) throws CertificateException, CertPathValidatorException {
        try {
            Set<TrustAnchor> trustAnchors = anchorCerts.stream().map(anchorCert -> new TrustAnchor(anchorCert, null)).collect(Collectors.toSet());
            var params = new PKIXParameters(trustAnchors);

            /*
            Default checkers are:
             UntrustedChecker (check whether a specified certificate is distrusted),
             AlgorithmChecker (checks required algorithm constraints),
             KeyChecker (keyCertSign bit is set in CA's),
             ConstraintsChecker (basic constraints = path length and name constraints),
             PolicyChecker (certificate policies, policy mappings, policy constraints and policy qualifiers),
             BasicChecker (signature, validity, and subject/issuer name chaining).
            Add additional checkers.
             */
            params.addCertPathChecker(new X509VersionChecker());
            params.addCertPathChecker(new X509CriticalExtensionsChecker());

            var certPath = cf.generateCertPath(certChain);
            var selfSigned = isSelfSigned(certChain.getFirst());
            if (!allowSelfSigned && selfSigned) {
                throw new CertPathValidatorException("Self signed certificates are not allowed", null, certPath, 0, ValidationExceptionReason.SELF_SIGNED);
            }

            var checkRevocationStatus = !noCrlCheck.contains(clientId);
            params.setRevocationEnabled(checkRevocationStatus && !selfSigned);
            if (checkRevocationStatus && !selfSigned) {
                var rc = (PKIXRevocationChecker)cpv.getRevocationChecker();
                if (rc != null) {
                    rc.setOptions(Set.of(PKIXRevocationChecker.Option.PREFER_CRLS));
                }
            }
            var bcParams = new PKIXExtendedParameters.Builder(params).build();

            var valRes = (PKIXCertPathValidatorResult) cpv.validate(certPath, bcParams);
            var trustAnchorCert = valRes.getTrustAnchor().getTrustedCert();
            if (certChain.size() > 1 && trustAnchorCert.equals(certChain.getLast())) {
                throw new CertPathValidatorException("The certificate chain must not contain the trust anchor", null, certPath, certChain.size() - 1, ValidationExceptionReason.CHAIN_CONTAINS_TRUST_ANCHOR);
            }
        } catch (InvalidAlgorithmParameterException e) {
            throw new IllegalStateException(e);
        } catch (CertPathValidatorException e) {
            log.error("CertPath validation error", e);
            switch (e.getCause()) {
                case CertPathValidatorException cpve -> {
                    logCertErrorState(cpve.getReason());
                    throw cpve;
                }
                case CertificateExpiredException cee -> {
                    logCertErrorState(CertPathValidatorException.BasicReason.EXPIRED);
                    throw new CertPathValidatorException(e.getMessage(), cee, e.getCertPath(), e.getIndex(), CertPathValidatorException.BasicReason.EXPIRED);
                }
                case SignatureException se -> {
                    logCertErrorState(CertPathValidatorException.BasicReason.INVALID_SIGNATURE);
                    throw new CertPathValidatorException(e.getMessage(), se, e.getCertPath(), e.getIndex(), CertPathValidatorException.BasicReason.INVALID_SIGNATURE);
                }
                case null, default -> {
                    logCertErrorState(e.getReason());
                    throw e;
                }
            }
        }
    }

    private void logCertErrorState(CertPathValidatorException.Reason reason) {
        var message = switch (reason) {
            case CertPathValidatorException.BasicReason.EXPIRED -> "expired certificate";
            case PKIXReason.PATH_TOO_LONG,
                 ValidationExceptionReason.CHAIN_CONTAINS_TRUST_ANCHOR,
                 ValidationExceptionReason.INVALID_VERSION,
                 ValidationExceptionReason.MISSING_KEY_USAGE,
                 ValidationExceptionReason.NOT_ALLOWED_CRITICAL_EXTENSION -> "invalid certificate";
            default -> "untrusted certificate";
        };
        try (var _ = LogType.mdcContext(LogType.Value.SECURITY)) {
            log.warn("{}, reason: {}", message, reason);
        }
    }

    private boolean isSelfSigned(X509Certificate cert) {
        try {
            cert.verify(cert.getPublicKey());
            return true;
        } catch (CertificateException | NoSuchAlgorithmException | InvalidKeyException |
                 NoSuchProviderException | SignatureException _) {
            return false;
        }
    }

    public enum ValidationExceptionReason implements CertPathValidatorException.Reason {
        CHAIN_CONTAINS_TRUST_ANCHOR,
        SELF_SIGNED,
        INVALID_VERSION,
        NOT_ALLOWED_CRITICAL_EXTENSION,
        MISSING_KEY_USAGE
    }

    protected static class X509ValidationException extends CertPathValidatorException {
        public X509ValidationException(String message, CertPathValidatorException.Reason reason) {
            super(message, new CertPathValidatorException(message, null, null, -1, reason));
        }
    }
}
