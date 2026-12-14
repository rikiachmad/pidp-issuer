/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.in;

import de.bdr.pidp.issuer.authorization.config.MetaTestData;
import de.bdr.pidp.issuer.authorization.config.ReadOnlyAuthMetadata;
import de.bdr.pidp.issuer.authorization.core.exception.DPoPValidationException;
import de.bdr.pidp.issuer.authorization.core.service.AuthChallengeService;
import de.bdr.pidp.issuer.base.Nonce;
import de.bdr.pidp.issuer.base.PidServerException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.time.Duration;
import java.util.HashSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class ChallengeAspectTest {
    private final AuthChallengeService authChallengeMock = mock(AuthChallengeService.class);
    private final ChallengeAspect aspect = new ChallengeAspect(authChallengeMock, MetaTestData.AUTH_METADATA);

    @Test
    void shouldAddChallengeHeaderOnOAuthException() {
        // given
        var ex = DPoPValidationException.useDPoPNonce(new HashSet<>(MetaTestData.AUTH_METADATA.getDPoPJWSAlgs()), "hier gibt's nonce zu sehen");
        var challenge = new Nonce("challenging", Duration.ofSeconds(30));
        doReturn(challenge).when(authChallengeMock).provide();

        // when
        aspect.onException(ex);

        // then
        assertThat(ex.getHeader()).containsEntry("OAuth-Client-Attestation-Challenge", "challenging");
    }

    @Test
    void shouldNotAddChallengeOnRegularException() {
        // given
        var ex = new PidServerException("So endet’s");

        // when
        aspect.onException(ex);

        // then
        verify(authChallengeMock, never()).provide();
    }

    @Test
    void shouldAddChallengeHeaderOnSuccessfulPar() {
        // given
        var challenge = new Nonce("challenging", Duration.ofSeconds(30));
        doReturn(challenge).when(authChallengeMock).provide();
        var response = ResponseEntity.status(HttpStatus.CREATED).build();

        // when
        aspect.onParSuccess(response);

        // then
        assertThat(response.getHeaders().getFirst("OAuth-Client-Attestation-Challenge")).isEqualTo("challenging");
    }

    @Test
    void shouldNotAddChallengeOnParWhenChallengeIsNotSupported() {
        // given
        var metadata = mock(ReadOnlyAuthMetadata.class);
        doReturn(false).when(metadata).isChallengeSupported();
        var localAspect = new ChallengeAspect(authChallengeMock, metadata);
        var response = ResponseEntity.status(HttpStatus.CREATED).build();

        // when
        localAspect.onParSuccess(response);

        // then
        assertThat(response.getHeaders().getFirst("OAuth-Client-Attestation-Challenge")).isNull();
        verify(authChallengeMock, never()).provide();
    }

    @Test
    void shouldNotAddChallengeOnParWhenResponseIsNotEntity() {
        // given
        var response = new Object();

        // when
        aspect.onParSuccess(response);

        // then
        verify(authChallengeMock, never()).provide();
    }

    @Test
    void shouldNotAddChallengeWhenChallengeIsNotSupported() {
        // given
        var ex = DPoPValidationException.useDPoPNonce(new HashSet<>(MetaTestData.AUTH_METADATA.getDPoPJWSAlgs()), "hier gibt's nonce zu sehen");
        var metadata = mock(ReadOnlyAuthMetadata.class);
        doReturn(false).when(metadata).isChallengeSupported();
        var localAspect = new ChallengeAspect(authChallengeMock, metadata);

        // when
        localAspect.onException(ex);

        // then
        assertThat(ex.getHeader()).doesNotContainKey("OAuth-Client-Attestation-Challenge");
        verify(authChallengeMock, never()).provide();
    }
}
