/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.crypto.hsm;

import CryptoServerAPI.CryptoServerException;
import CryptoServerCXI.CryptoServerCXI;
import de.bdr.pidp.issuer.base.KeyNotFoundException;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.anyInt;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class HSMSigningServiceTest {

    @Mock
    private HSMConnectionProvider authService;

    @Mock
    private CryptoServerCXI cxi;

    @Mock
    private CryptoServerCXI.Key mockKey;

    private HSMSigningService signingService;

    @BeforeEach
    void setUp() throws CryptoServerException, IOException {
        signingService = new HSMSigningService(authService);
        when(authService.executeNullable(any(HSMConnectionProvider.HSMFunction.class))).thenAnswer(invocation ->
            invocation.getArgument(0, HSMConnectionProvider.HSMFunction.class).executeWithConnection(cxi));
        lenient().when(authService.execute(any(HSMConnectionProvider.HSMFunction.class))).thenAnswer(invocation ->
            invocation.getArgument(0, HSMConnectionProvider.HSMFunction.class).executeWithConnection(cxi));
    }

    @Test
    void findKey_ShouldCacheKey_WhenCalledMultipleTimes() throws CryptoServerException, IOException {
        // Given
        VersionedKeyID versionedKeyID = new VersionedKeyID(new KeyID("test-key"), 1);
        when(cxi.findKey(any(CryptoServerCXI.KeyAttributes.class))).thenReturn(mockKey);

        // When - first call should contact the HSM, second call should be retrieved from cache
        signingService.sign(versionedKeyID, new byte[]{1, 2, 3});
        signingService.sign(versionedKeyID, new byte[]{4, 5, 6});

        // Then
        verify(cxi, times(1)).findKey(any(CryptoServerCXI.KeyAttributes.class));
        verify(cxi, times(2)).sign(eq(mockKey), anyInt(), any());
    }

    @Test
    void findKey_ShouldNotCache_WhenDifferentKeysAreUsed() throws CryptoServerException, IOException {
        // Given
        VersionedKeyID key1 = new VersionedKeyID(new KeyID("test-key-1"), 1);
        VersionedKeyID key2 = new VersionedKeyID(new KeyID("test-key-2"), 1);
        when(cxi.findKey(any(CryptoServerCXI.KeyAttributes.class))).thenReturn(mockKey);

        // When
        signingService.sign(key1, new byte[]{1});
        signingService.sign(key2, new byte[]{2});

        // Then
        verify(cxi, times(2)).findKey(any(CryptoServerCXI.KeyAttributes.class));
    }

    @Test
    void findKey_ShouldHandleException_AndNotCacheFailure() throws CryptoServerException, IOException {
        // Given
        VersionedKeyID versionedKeyID = new VersionedKeyID(new KeyID("fail-key"), 1);

        // First call throws CryptoServerException, second call returns a valid key
        when(cxi.findKey(any(CryptoServerCXI.KeyAttributes.class)))
            .thenThrow(new CryptoServerException(0xA0000001, "hsm error"))
            .thenReturn(mockKey);

        // When & Then - expect KeyNotFoundException for the first attempt
        assertThrows(KeyNotFoundException.class,
            () -> signingService.sign(versionedKeyID, new byte[]{1}));

        // Second call should succeed
        assertDoesNotThrow(() -> signingService.sign(versionedKeyID, new byte[]{2}));

        verify(cxi, times(2)).findKey(any(CryptoServerCXI.KeyAttributes.class));
    }

    @Test
    void findKey_ShouldNotCacheNullResult() throws CryptoServerException, IOException {
        // Given
        VersionedKeyID versionedKeyID = new VersionedKeyID(new KeyID("missing-key"), 1);

        // Mock returns null first time, then a valid key second time
        when(cxi.findKey(any(CryptoServerCXI.KeyAttributes.class)))
            .thenReturn(null)
            .thenReturn(mockKey);

        // When & Then - first attempt should fail with KeyNotFoundException
        assertThrows(KeyNotFoundException.class,
            () -> signingService.sign(versionedKeyID, new byte[]{1}));

        // Second attempt should try to find the key again and succeed
        assertDoesNotThrow(() -> signingService.sign(versionedKeyID, new byte[]{2}));

        verify(cxi, times(2)).findKey(any(CryptoServerCXI.KeyAttributes.class));
    }

    @Test
    void bulkSign_ShouldUseCache_WhenKeyWasAlreadyResolved() throws CryptoServerException, IOException {
        // Given
        VersionedKeyID versionedKeyID = new VersionedKeyID(new KeyID("test-key"), 1);
        when(cxi.findKey(any(CryptoServerCXI.KeyAttributes.class))).thenReturn(mockKey);
        when(cxi.bulkSign(eq(mockKey), anyInt(), any())).thenReturn(new byte[][]{new byte[]{(byte)0xAA}, new byte[]{(byte)0xBB}});

        // Populate cache via sign()
        signingService.sign(versionedKeyID, new byte[]{1});

        // When
        signingService.bulkSign(versionedKeyID, List.of(new byte[]{2}, new byte[]{3}));

        // Then
        verify(cxi, times(1)).findKey(any(CryptoServerCXI.KeyAttributes.class));
    }
}
