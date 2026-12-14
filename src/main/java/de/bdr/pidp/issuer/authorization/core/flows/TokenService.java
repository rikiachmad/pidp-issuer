/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.core.flows;

import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation;
import de.bdr.pidp.issuer.authorization.core.domain.AccessTokenData;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageEIDEvent;
import de.bdr.pidp.issuer.authorization.core.domain.AuthUsageRefreshEvent;
import de.bdr.pidp.issuer.authorization.core.domain.RefreshTokenData;
import de.bdr.pidp.issuer.authorization.core.domain.RefreshTokenRequest;
import de.bdr.pidp.issuer.authorization.core.domain.RefreshTokenResult;
import de.bdr.pidp.issuer.authorization.core.domain.Requests;
import de.bdr.pidp.issuer.authorization.core.domain.SeedCredential;
import de.bdr.pidp.issuer.authorization.core.domain.TokenRequest;
import de.bdr.pidp.issuer.authorization.core.domain.TokenResult;
import de.bdr.pidp.issuer.authorization.core.domain.data.AuthSessionDPoPView;
import de.bdr.pidp.issuer.authorization.core.domain.data.RefreshTokenAuthSession;
import de.bdr.pidp.issuer.authorization.core.domain.data.TokenAuthSession;
import de.bdr.pidp.issuer.authorization.core.exception.DPoPValidationException;
import de.bdr.pidp.issuer.authorization.core.exception.InvalidGrantException;
import de.bdr.pidp.issuer.authorization.core.exception.SessionNotFoundException;
import de.bdr.pidp.issuer.authorization.core.particle.AdmissionControlValidator;
import de.bdr.pidp.issuer.authorization.core.particle.ClientAttestationValidator;
import de.bdr.pidp.issuer.authorization.core.particle.ClientIdValidator;
import de.bdr.pidp.issuer.authorization.core.particle.PKCEValidator;
import de.bdr.pidp.issuer.authorization.core.particle.RedirectUriValidator;
import de.bdr.pidp.issuer.authorization.core.particle.RefreshTokenIssuanceHandler;
import de.bdr.pidp.issuer.authorization.core.particle.RefreshTokenValidationHandler;
import de.bdr.pidp.issuer.authorization.core.particle.RequestOrderValidator;
import de.bdr.pidp.issuer.authorization.core.particle.ScopeValidator;
import de.bdr.pidp.issuer.authorization.core.particle.TokenHandler;
import de.bdr.pidp.issuer.authorization.core.particle.dpop.DPoPValidator;
import de.bdr.pidp.issuer.authorization.core.service.DPoPNonceService;
import de.bdr.pidp.issuer.authorization.port.out.IdentificationDataPortOut;
import de.bdr.pidp.issuer.authorization.port.out.RefreshTokenDataPortOut;
import de.bdr.pidp.issuer.authorization.port.out.TokenDataPortOut;
import de.bdr.pidp.issuer.base.Nonce;
import de.bdr.pidp.issuer.base.PidServerException;
import de.bdr.pidp.issuer.base.jwt.ClientStatusRef;
import de.bdr.pidp.issuer.base.logging.EventCode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.Nullable;
import org.slf4j.MDC;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import java.text.ParseException;
import java.time.Instant;

import static de.bdr.pidp.issuer.authorization.config.MdcKeys.MDC_CLIENT_ID;
import static de.bdr.pidp.issuer.base.PidDataConst.DPOP_NONCE_HEADER;

@RequiredArgsConstructor
@Service
@Slf4j
public class TokenService {
    private static final Requests CURRENT_REQUEST = Requests.TOKEN_REQUEST;

    private final PKCEValidator pkceValidator;
    private final ClientIdValidator clientIdValidator;
    private final RedirectUriValidator redirectUriValidator;
    private final ScopeValidator scopeValidator;
    private final ClientAttestationValidator clientAttestationValidator;
    private final TokenDataPortOut tokenDataPortOut;
    private final RefreshTokenDataPortOut refreshTokenDataPortOut;
    private final DPoPValidator dPoPValidator;
    private final IdentificationDataPortOut identificationProvider;
    private final DPoPNonceService dPoPNonceService;
    private final TokenHandler tokenHandler;
    private final RefreshTokenIssuanceHandler refreshTokenIssuanceHandler;
    private final RefreshTokenValidationHandler refreshTokenValidationHandler;
    private final ApplicationEventPublisher applicationEventPublisher;
    private final AdmissionControlValidator admissionControlValidator;

    public TokenResult processTokenRequest(TokenRequest request) {
        var authCode = request.getAuthCode();

        TokenAuthSession session = tokenDataPortOut.loadByAuthorizationCode(authCode);
        if (session.getAuthorizationCodeExpirationTime().isBefore(Instant.now())) {
            throw new InvalidGrantException("Session is expired");
        }

        pkceValidator.validateCodeVerifier(request.getCodeVerifier(), session.getCodeChallenge(), session.getCodeChallengeMethod());
        redirectUriValidator.validateRedirectUri(request.getRedirectUri(), session.getRedirectUri());
        var attValues = clientAttestationValidator.validateClientAttestation(request.getAttestation(), request.getAttestationPoP(), session.getClientId());
        RequestOrderValidator.validateRequest(session, CURRENT_REQUEST);

        TokenResult tokenResult;
        try {
            JWKThumbprintConfirmation dpopJwkThumbprint = dPoPValidator.validateDPoPProof(request.getDpopHeaders(), session, true, session.getClientId());
            Nonce nonce = dPoPNonceService.provideAndSave(session);
            // Atomically mark the authorization code as consumed (single-use, OAuth 2.0).
            // Only reached after all validations passed.
            //
            // NOTE: This commits in its own transaction *before* token issuance. If a subsequent
            // step (identification / token issuance) fails with an internal error, the authorization
            // code is permanently consumed and the client receives no token — it must restart the
            // authorization flow to obtain a fresh code. This is the intended trade-off to keep the
            // redemption atomic; a failed redemption must not leave the code reusable.
            if (!tokenDataPortOut.markAuthorizationCodeAsConsumed(authCode)) {
                throw new InvalidGrantException(
                    "Authorization code already redeemed. Per OAuth 2.0, authorization codes are single-use.");
            }

            tokenResult = issueTokens(session, dpopJwkThumbprint, attValues.clientStatusRef(), nonce);
            session.setNextExpectedRequest(CURRENT_REQUEST.getNext());
        } catch (DPoPValidationException e) {
            attachFreshNonce(e, session);
            throw e;
        } finally {
            tokenDataPortOut.save(session);
        }
        return tokenResult;
    }

    private TokenResult issueTokens(TokenAuthSession session, JWKThumbprintConfirmation dpopJwkThumbprint, @Nullable ClientStatusRef statusRef, Nonce nonce) {
        try {
            SeedCredential seedCredential = identificationProvider.collectEncryptedIdentification(session.getIssuerState());
            RefreshTokenData refreshTokenData = refreshTokenIssuanceHandler.processTokenRequest(session.getClientId(),
                session.getScope(), dpopJwkThumbprint, seedCredential, statusRef);
            String refreshTokenId = getRefreshTokenId(refreshTokenData.refreshToken());
            AccessTokenData accessTokenData =
                tokenHandler.processTokenRequest(session, seedCredential, dpopJwkThumbprint, refreshTokenId);
            applicationEventPublisher.publishEvent(new AuthUsageEIDEvent(accessTokenData.accessTokenID(), Instant.now()));

            return new TokenResult(accessTokenData, refreshTokenData, nonce);
        } catch (RuntimeException e) {
            // An internal error occurred after the authorization code had already been committed
            // as consumed. The code is now burned: the client gets no token and must restart the
            // authorization flow. This should be a rare event, so log it loudly for the operators.
            log.atWarn()
                .addKeyValue(EventCode.KEY, EventCode.EVENT_AUTH_CODE_BURNED_ISSUANCE_FAILED)
                .setMessage("Authorization code consumed but token issuance failed; "
                    + "code is burned and the client must restart the authorization flow.")
                .setCause(e)
                .log();
            throw e;
        }
    }

    public RefreshTokenResult processRefreshTokenRequest(RefreshTokenRequest request) {
        String clientId = request.getClientId();
        MDC.put(MDC_CLIENT_ID, clientId);

        clientIdValidator.validateClientId(clientId);

        var scope = request.getScope();
        if (scope != null) {
            scopeValidator.validateScope(scope);
        }

        var attValues = clientAttestationValidator.validateClientAttestation(request.getAttestation(), request.getAttestationPoP(), clientId);

        var refreshToken = request.getRefreshToken();

        RefreshTokenAuthSession session;
        try {
            session = refreshTokenDataPortOut.loadByRefreshToken(refreshToken);
        } catch (SessionNotFoundException _) {
            session = refreshTokenDataPortOut.initByRefreshToken(refreshToken);
        }

        RefreshTokenResult refreshTokenResult;
        try {
            JWKThumbprintConfirmation dpopJwkThumbprint = dPoPValidator.validateDPoPProof(request.getDpopHeaders(), session, false, clientId);
            var nonce = dPoPNonceService.provideAndSave(session);
            SeedCredential seedCredential = refreshTokenValidationHandler.processRefreshTokenRequest(request, session, clientId, dpopJwkThumbprint);

            admissionControlValidator.validateAdmission();

            String refreshTokenId = getRefreshTokenId(refreshToken);
            AccessTokenData accessTokenData =
                tokenHandler.processRefreshTokenRequest(session, seedCredential, clientId, dpopJwkThumbprint, refreshTokenId);
            refreshTokenIssuanceHandler.processRefreshTokenRequest(refreshTokenId, attValues.clientStatusRef());

            applicationEventPublisher.publishEvent(new AuthUsageRefreshEvent(accessTokenData.accessTokenID(), Instant.now()));

            refreshTokenResult = new RefreshTokenResult(accessTokenData, nonce);
            session.setNextExpectedRequest(CURRENT_REQUEST.getNext());
        } catch (DPoPValidationException e) {
            attachFreshNonce(e, session);
            throw e;
        } finally {
            refreshTokenDataPortOut.save(session);
        }
        return refreshTokenResult;
    }

    private void attachFreshNonce(DPoPValidationException e, AuthSessionDPoPView session) {
        e.addHeader(DPOP_NONCE_HEADER, dPoPNonceService.provideAndSave(session).nonce());
    }

    private String getRefreshTokenId(SignedJWT refreshToken) {
        try {
            return refreshToken.getJWTClaimsSet().getJWTID();
        } catch (ParseException e) {
            // will not be parsed, since it was just created, this exception shall not occur
            throw new PidServerException("Could not access claims set of generated refresh_token", e);
        }
    }
}
