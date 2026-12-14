/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.signer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.KeyType;
import de.bdr.pidp.issuer.base.FileResourceHelper;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.issuance.config.MetadataSignerConfiguration;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.config.model.RegistrationCertIssuerInfo;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.springframework.stereotype.Component;

import java.security.KeyStoreException;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.util.Collections;
import java.util.Objects;

@Component
@Getter
@Slf4j
public class MetadataSigner {
    private final ECKey signerKey;
    private final ECDSASigner signer;
    private final X509Certificate accessCertificate;

    public MetadataSigner(FileResourceHelper fileResourceHelper, MetadataSignerConfiguration metadataSignerConfiguration, CredentialIssuerMetadata metadata) {
        try {
            var keystore = fileResourceHelper.readKeyStore(metadataSignerConfiguration.getSignerPath(), metadataSignerConfiguration.getSignerPassword());
            signerKey = ECKey.load(keystore, metadataSignerConfiguration.getSignerAlias(), metadataSignerConfiguration.getSignerPassword().toCharArray());
            if (signerKey == null) {
                throw new PidServerException("Metadata keystore could not be loaded: Key not found in keystore.");
            }
            if (!isEC256Key(signerKey)) {
                throw new PidServerException("Metadata keystore could not be loaded: Key is not EC256 key.");
            }
            signer = new ECDSASigner(signerKey);

            accessCertificate = (X509Certificate) keystore.getCertificate(metadataSignerConfiguration.getAccessCertificateAlias());
            if (accessCertificate == null) {
                throw new PidServerException("Metadata keystore could not be loaded: Access certificate not found in keystore");
            }

        } catch (JOSEException | KeyStoreException e) {
            throw new PidServerException("Metadata keystore could not be loaded.", e);
        }

        verifyRegistrationCertificate(metadata, accessCertificate);
    }

    private static void verifyRegistrationCertificate(CredentialIssuerMetadata metadata, X509Certificate accessCertificate) {
        var regCertInfo = Objects.requireNonNullElse(metadata.issuerInfo(), Collections.emptyList()).stream()
            .filter(RegistrationCertIssuerInfo.class::isInstance)
            .map(RegistrationCertIssuerInfo.class::cast)
            .findFirst()
            .orElse(null);

        if (regCertInfo == null) {
            log.warn("Registration certificate is not configured for metadata");
            return;
        }

        try {
            var claims = regCertInfo.getRegistrationCert().getJWTClaimsSet();
            var subLn = claims.getStringClaim("sub_ln");
            var orgIdentifier = getOrgIdentifier(accessCertificate);

            if (subLn == null || !subLn.equals(orgIdentifier)) {
                log.warn("Registration certificate 'sub_ln' claim ({}) does not match Access Certificate subject org identifier ({})", subLn, orgIdentifier);
            }
        } catch (ParseException e) {
            throw new PidServerException("Could not parse registration cert 'sub_ln' claim", e);
        }
    }

    private static String getOrgIdentifier(X509Certificate cert) {
        var x500Name = new X500Name(cert.getSubjectX500Principal().getName());
        var orgName = x500Name.getRDNs(BCStyle.O);
        return orgName.length > 0 ? IETFUtils.valueToString(orgName[0].getFirst().getValue()) : null;
    }

    private boolean isEC256Key(ECKey key) {
        return KeyType.EC.equals(key.getKeyType()) && Curve.P_256.equals(key.getCurve());
    }
}
