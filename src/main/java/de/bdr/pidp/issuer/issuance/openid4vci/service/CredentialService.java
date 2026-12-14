/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.openid4vci.service;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import de.bdr.pidp.issuer.base.Nonce;
import de.bdr.pidp.issuer.base.constants.AccessTokenClaims;
import de.bdr.pidp.issuer.base.identitydata.DocumentType;
import de.bdr.pidp.issuer.base.identitydata.IdentityData;
import de.bdr.pidp.issuer.issuance.config.model.CredentialConfigurationID;
import de.bdr.pidp.issuer.issuance.config.model.CredentialIssuerMetadata;
import de.bdr.pidp.issuer.issuance.core.CredentialCreationService;
import de.bdr.pidp.issuer.issuance.core.PidCredentialIssuedEvent;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidAccessTokenException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidCredentialRequestException;
import de.bdr.pidp.issuer.issuance.openid4vci.exception.InvalidIdentityDataException;
import de.bdr.pidp.issuer.issuance.openid4vci.out.authorization.AuthorizationAdapter;
import de.bdr.pidp.issuer.issuance.openid4vci.out.identification.IdentificationAdapter;
import de.bdr.pidp.issuer.issuance.openid4vci.out.identification.InvalidSeedCredentialException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest.CredentialEncryption;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialRequest.CredentialRequestBody;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.CredentialResult;
import de.bdr.pidp.issuer.issuance.openid4vci.service.domain.EncryptionParams;
import de.bdr.pidp.issuer.issuance.openid4vci.service.dpop.CredentialRequestDPoPValidator;
import de.bdr.pidp.issuer.issuance.openid4vci.service.dpop.MissingDPoPNonceException;
import de.bdr.pidp.issuer.issuance.openid4vci.service.keyproof.AttestationProofHandler;
import de.bdr.pidp.issuer.issuance.policy.InvalidIssuanceDecision;
import de.bdr.pidp.issuer.issuance.policy.PidIdentityDataValidator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import lombok.val;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static de.bdr.pidp.issuer.issuance.openid4vci.service.dpop.IssuanceDPoPValidationException.useDPoPNonce;

@Service
@RequiredArgsConstructor
@Slf4j
public class CredentialService {
    private static final String GERMAN_ID_DEFAULT_NATIONALITY = "D";

    private final AuthorizationAdapter authorizationAdapter;
    private final IdentificationAdapter identificationAdapter;
    private final AccessTokenValidator accessTokenValidator;
    private final AttestationProofHandler attestationProofHandler;
    private final CredentialConfigurationIDValidator credentialConfigurationIDValidator;
    private final ResponseEncryptionParameterValidator responseEncryptionParameterValidator;
    private final CredentialRequestDPoPValidator credentialRequestDPoPValidator;
    private final CredentialCreationService credentialCreationService;
    private final ApplicationEventPublisher applicationEventPublisher;
    private final CredentialIssuerMetadata metadata;
    private final CredentialRequestParser credentialRequestParser;

    public CredentialResult processCredentialRequest(CredentialRequest request) {
        var atClaims = accessTokenValidator.validate(request.getAccessToken());
        var atInfo = extractAccessTokenInfo(atClaims);

        validateDPoP(request, atClaims, atInfo);

        var requestBody = credentialRequestParser.parse(request);
        final var encryptionParams = resolveEncryptionParams(request.isEncrypted(), requestBody);

        var credentialConfigurationID = requestBody.getCredentialConfigurationID();
        credentialConfigurationIDValidator.validate(credentialConfigurationID);

        validateScope(atInfo.scope, credentialConfigurationID);

        IdentityData identityData = resolveAndValidateIdentity(atInfo.seedCredentialRef());

        List<JWK> jwks = new ArrayList<>(attestationProofHandler.resolveHolderBindingKeys(requestBody, atInfo.clientID));

        List<String> credentials = credentialCreationService.buildCredentials(jwks, identityData, credentialConfigurationID, atInfo.refreshTokenRef);
        applicationEventPublisher.publishEvent(new PidCredentialIssuedEvent(credentials.size(), Instant.now(), atInfo.accessTokenID, atInfo.clientID, requestBody.getCredentialConfigurationID()));

        return  new CredentialResult(credentials, encryptionParams);
    }

    private AccessTokenInfo extractAccessTokenInfo(JWTClaimsSet accessTokenClaims) {
        try {
            return new AccessTokenInfo(accessTokenClaims);
        } catch (ParseException e) {
            throw new IllegalStateException("Could not get claim from validated access token", e);
        }
    }

    private void validateDPoP(CredentialRequest request, JWTClaimsSet atClaims, AccessTokenInfo atInfo) {
        JWKThumbprintConfirmation jwkThumbprintConfirmation = JWKThumbprintConfirmation.parse(atClaims);
        Nonce expectedDPoPNonce = authorizationAdapter.getDPoPNonce(atInfo.accessTokenID);
        try {
            credentialRequestDPoPValidator.validateResourceRequestDPoPProof(request.getAccessToken(), request.getDpopHeaders(), request.getHttpMethod(), expectedDPoPNonce, jwkThumbprintConfirmation);
        } catch (MissingDPoPNonceException e) {
            Nonce nonce = authorizationAdapter.provideAndStore(atInfo.accessTokenID);
            throw useDPoPNonce(e.getAcceptedAlgs(), nonce.nonce());
        }
    }

    private Optional<EncryptionParams> resolveEncryptionParams(boolean isEncrypted, CredentialRequestBody requestBody) {
        return Optional.ofNullable(validateResponseEncryption(isEncrypted, requestBody))
            .map(resEnc -> {
                var resEncAlg = responseEncryptionParameterValidator.validate(resEnc.jwk(), resEnc.enc());
                return new EncryptionParams(resEnc.jwk(), resEncAlg, resEnc.enc());
            });
    }

    private void validateScope(String scope, CredentialConfigurationID credentialConfigurationID) {
        var scopeFromRequest = Scope.parse(scope);
        var scopeExpected = new Scope(metadata.credentialConfigurationsSupported().get(credentialConfigurationID).scope());
        if (scopeFromRequest == null || !scopeFromRequest.containsAll(scopeExpected)) {
            throw new InvalidAccessTokenException(InvalidAccessTokenException.Reason.INSUFFICIENT_SCOPE, "JWT scope is insufficient");
        }
    }

    private CredentialEncryption validateResponseEncryption(boolean isEncrypted, CredentialRequestBody requestBody) {
        var responseEncryption = metadata.credentialResponseEncryption();
        boolean responseEncryptionSupported = responseEncryption != null;
        boolean responseEncryptionRequired = responseEncryptionSupported && responseEncryption.encryptionRequired();

        CredentialEncryption credentialEncryption = requestBody.getCredentialEncryption();
        if (!responseEncryptionSupported && credentialEncryption != null) {
            throw new InvalidCredentialRequestException("Credential response encryption not supported");
        }
        if (responseEncryptionRequired && credentialEncryption == null) {
            throw new InvalidCredentialRequestException("Credential response encryption required");
        }
        if (credentialEncryption != null && !isEncrypted) {
            throw new InvalidCredentialRequestException("Credential response encryption requires request to also be encrypted");
        }
        return credentialEncryption;
    }

    private static IdentityData handleDefaultNationality(IdentityData identityData) {
        val nationality = identityData.nationality();
        if (!StringUtils.hasText(nationality) && Objects.equals(identityData.documentType(), DocumentType.ID.name())) {
            return new IdentityData(
                identityData.documentType(),
                identityData.issuingState(),
                identityData.dateOfExpiry(),
                identityData.givenNames(),
                identityData.familyNames(),
                identityData.artisticName(),
                identityData.academicTitle(),
                identityData.dateOfBirth(),
                identityData.placeOfBirth(),
                GERMAN_ID_DEFAULT_NATIONALITY,
                identityData.birthName(),
                identityData.placeOfResidence(),
                identityData.restrictedId());
        } else  {
            return identityData;
        }
    }

    private IdentityData resolveAndValidateIdentity(String seedCredentialRef) {
        var seedCredential = authorizationAdapter.retrieveSeedCredential(seedCredentialRef);
        IdentityData originalData;
        try {
            originalData = identificationAdapter.verifySeedCredentialAndGetIdentityData(seedCredential);
        } catch (InvalidSeedCredentialException e) {
            log.warn("Seed Credential verification failed. {}", e.getMessage());
            throw new InvalidIdentityDataException("Seed Credential verification failed.");
        }

        if (PidIdentityDataValidator.validatePidIdentityData(originalData) instanceof InvalidIssuanceDecision(Set<String> reasons)) {
            log.warn("Identity data invalid; reasons: {}", reasons);
            throw new InvalidIdentityDataException("Identity data validation failed.");
        }

        return handleDefaultNationality(originalData);
    }

    private record AccessTokenInfo(
        String clientID,
        String accessTokenID,
        String seedCredentialRef,
        String refreshTokenRef,
        String scope) {
        public AccessTokenInfo(JWTClaimsSet claimsSet) throws ParseException {
            this(
                claimsSet.getStringClaim(AccessTokenClaims.CLIENT_ID),
                claimsSet.getJWTID(),
                claimsSet.getStringClaim(AccessTokenClaims.SEED_CREDENTIAL_REFERENCE),
                claimsSet.getStringClaim(AccessTokenClaims.REFRESH_TOKEN_REFERENCE),
                claimsSet.getStringClaim(AccessTokenClaims.SCOPE)
            );
        }
    }
}
