/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.particle.keyattestation;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.as.ReadOnlyAuthorizationServerMetadata;
import de.bdr.pidp.issuer.authorization.core.AuthorizationConfiguration;
import de.bdr.pidp.issuer.authorization.core.exception.DPoPValidationException;
import de.bdr.pidp.issuer.base.KeyAttestationSecurityContext;
import de.bdr.pidp.issuer.base.KeyAttestationVerifier;
import de.bdr.pidp.issuer.clientconfiguration.ClientConfigurationService;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Set;

@NullMarked
@Slf4j
@Component
public class DPoPKeyAttestationVerifier extends KeyAttestationVerifier {

    public DPoPKeyAttestationVerifier(Set<JWSAlgorithm> signingAlgValuesSupported, List<String> supportedKeyStorage,
                                      List<String> supportedUserAuthentication, boolean allowSelfSigned,
                                      Duration proofTimeTolerance, Set<String> crlCheckDisabledClients) {
        super(signingAlgValuesSupported, supportedKeyStorage, supportedUserAuthentication, allowSelfSigned, proofTimeTolerance, crlCheckDisabledClients);
    }

    @Autowired
    public DPoPKeyAttestationVerifier(AuthorizationConfiguration config, ReadOnlyAuthorizationServerMetadata metadata,
                                      ClientConfigurationService clientConfigurationService) {
        this(Set.copyOf(metadata.getDPoPJWSAlgs()),
            Arrays.asList(config.getKeyStorageTypes()),
            Arrays.asList(config.getUserAuthenticationTypes()),
            config.allowSelfSignedAttestationCert(),
            config.getProofTimeTolerance(),
            clientConfigurationService.getDisabledClientsForCrlCheck());
    }

    public List<JWK> verify(SignedJWT jwt, Set<X509Certificate> certs, String clientId) {
        return verify(jwt, certs, null, clientId);
    }

    @Override
    public List<JWK> verify(SignedJWT jwt, Set<X509Certificate> certs, @Nullable Collection<String> validatedNonces, String clientId) {
        var ctx = new KeyAttestationSecurityContext(certs, clientId, null);
        try {
            jwtProcessor.process(jwt, ctx);
        } catch (BadJOSEException | KeySourceException e) {
            log.debug(e.getMessage(), e);
            throw DPoPValidationException.invalidDPoPProof(signingAlgValuesSupported, "Key attestation JWT invalid: " + e.getMessage());
        } catch (JOSEException e) {
            log.debug(e.getMessage(), e);
            throw DPoPValidationException.invalidDPoPProof(signingAlgValuesSupported, "Key attestation JWT invalid");
        }

        return ctx.getKeys();
    }
}
