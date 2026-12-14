/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.authorization.adapter.out;

import com.nimbusds.jose.JWSAlgorithm;
import de.bdr.pidp.issuer.authorization.ConfigTestData;
import de.bdr.pidp.issuer.authorization.port.out.KMSKeyException;
import de.bdr.pidp.issuer.base.crypto.KeyID;
import de.bdr.pidp.issuer.base.crypto.VersionedKeyID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.vault.client.VaultClientResponseException;
import org.springframework.vault.core.VaultTemplate;
import org.springframework.vault.core.VaultTransitOperations;
import org.springframework.vault.support.VaultResponse;
import org.springframework.vault.support.VaultTransitKey;

import java.time.OffsetDateTime;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class KMSAccessTokenSigningAdapterTest {

    private static final KeyID KEY_ID = new KeyID("at-sig");
    private static final VersionedKeyID KEY_ID_V1 = new VersionedKeyID(KEY_ID, 1);
    private static final VersionedKeyID KEY_ID_V2 = new VersionedKeyID(KEY_ID, 2);
    private static final String TRANSIT_PATH = ConfigTestData.AUTH_CONFIG.getKms().getTransitPath();
    private static final String EC_PEM = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0ZqnrJ3BVZNEK6m9a7mU\n-----END PUBLIC KEY-----\n";
    public static final byte[] HASH_BYTES = "hash".getBytes();

    @Mock
    private VaultTemplate vaultTemplate;

    private KMSAccessTokenSigningAdapter adapter;

    @BeforeEach
    void setUp() {
        adapter = new KMSAccessTokenSigningAdapter(vaultTemplate, ConfigTestData.AUTH_CONFIG);
    }

    private void givenTransitKey(VaultTransitKey key) {
        var ops = mock(VaultTransitOperations.class);
        when(vaultTemplate.opsForTransit(TRANSIT_PATH)).thenReturn(ops);
        when(ops.getKey(KEY_ID.value())).thenReturn(key);
    }

    private Map<String, String> keyVersion(String creationTime) {
        return Map.of("creation_time", creationTime, "public_key", EC_PEM);
    }

    private String ageMinutes(long minutes) {
        return OffsetDateTime.now().minusMinutes(minutes).toString();
    }

    private void givenTransitKeyVersioned(VaultTransitKey key, int latestVersion, int minVersion) {
        when(key.getLatestVersion()).thenReturn(latestVersion);
        lenient().when(key.getMinEncryptionVersion()).thenReturn(minVersion);
        lenient().when(key.getMinDecryptionVersion()).thenReturn(minVersion);
    }

    // -------------------------------- getSigningKeyAttributes --------------------------------------------------------

    @Test
    void getSigningKeyAttributes_shouldSelectYoungestKeyOlderThanGracePeriod() {
        var key = mock(VaultTransitKey.class);
        givenTransitKeyVersioned(key, 3, 1);
        when(key.getKeys()).thenReturn(Map.of(
            "3", keyVersion(ageMinutes(5)),   // too young (5m < 30m grace)
            "2", keyVersion(ageMinutes(20)),  // too young (20m < 30m grace)
            "1", keyVersion(ageMinutes(60))   // old enough
        ));
        when(key.getType()).thenReturn("ecdsa-p256");
        givenTransitKey(key);

        var result = adapter.getSigningKeyAttributes(KEY_ID);

        assertThat(result.keyID()).isEqualTo(KEY_ID_V1);
        assertThat(result.algorithm()).isEqualTo(JWSAlgorithm.ES256);
    }

    @Test
    void getSigningKeyAttributes_shouldFallBackToOldestAvailableKeyWhenAllTooYoung() {
        var key = mock(VaultTransitKey.class);
        givenTransitKeyVersioned(key, 3, 1);
        when(key.getKeys()).thenReturn(Map.of(
            "3", keyVersion(ageMinutes(5)),
            "2", keyVersion(ageMinutes(10)),
            "1", keyVersion(ageMinutes(25))
        ));
        when(key.getType()).thenReturn("ecdsa-p256");
        givenTransitKey(key);

        var result = adapter.getSigningKeyAttributes(KEY_ID);

        // no key is old enough, take the oldest available one
        assertThat(result.keyID()).isEqualTo(new VersionedKeyID(KEY_ID, 1));
    }

    @Test
    void getSigningKeyAttributes_shouldSkipShreddedKeyVersions() {
        var key = mock(VaultTransitKey.class);
        givenTransitKeyVersioned(key, 3, 2);
        when(key.getKeys()).thenReturn(Map.of(
            "3", keyVersion(ageMinutes(5)),
            "2", keyVersion(ageMinutes(60))
        ));
        when(key.getType()).thenReturn("ecdsa-p256");
        givenTransitKey(key);

        var result = adapter.getSigningKeyAttributes(KEY_ID);

        assertThat(result.keyID()).isEqualTo(KEY_ID_V2);
    }

    @Test
    void getSigningKeyAttributes_shouldThrowForUnsupportedKeyType() {
        var key = mock(VaultTransitKey.class);
        givenTransitKeyVersioned(key, 1, 1);
        when(key.getKeys()).thenReturn(Map.of("1", keyVersion(ageMinutes(60))));
        when(key.getType()).thenReturn("rsa-2048");
        givenTransitKey(key);

        assertThatThrownBy(() -> adapter.getSigningKeyAttributes(KEY_ID))
            .isInstanceOf(KMSKeyException.class)
            .hasMessage("Unsupported KMS key");
    }

    // -------------------------------- sign ---------------------------------------------------------------------------

    @Test
    void sign_shouldSendConfiguredKeyVersionToKms() {
        var response = mock(VaultResponse.class);
        when(response.getData()).thenReturn(Map.of("signature", "vault:v1:eyJhbGciOiJFUzI1NiJ9.c2ln"));
        when(vaultTemplate.write(eq(TRANSIT_PATH + "/sign/" + KEY_ID.value()), anyMap())).thenReturn(response);

        var signature = adapter.sign(KEY_ID_V1, HASH_BYTES);

        var captor = ArgumentCaptor.forClass(Map.class);
        verify(vaultTemplate).write(eq(TRANSIT_PATH + "/sign/" + KEY_ID.value()), captor.capture());
        assertThat(captor.getValue())
            .containsEntry("key_version", 1)
            .containsEntry("marshaling_algorithm", "jws")
            .containsKey("input");

        assertThat(signature).hasToString("eyJhbGciOiJFUzI1NiJ9.c2ln");
    }

    @Test
    void sign_shouldThrowKMSKeyExceptionWhenKmsReturnsError() {
        var exception = mock(VaultClientResponseException.class);
        when(vaultTemplate.write(anyString(), anyMap()))
            .thenThrow(exception);

        assertThatThrownBy(() -> adapter.sign(KEY_ID_V1, HASH_BYTES))
            .isInstanceOf(KMSKeyException.class)
            .hasMessage("Signature creation failed, KMS returned error");
    }

    @Test
    void sign_shouldThrowKMSKeyExceptionWhenResponseHasNoSignature() {
        var response = mock(VaultResponse.class);
        when(response.getData()).thenReturn(Map.of());
        when(vaultTemplate.write(anyString(), anyMap())).thenReturn(response);

        assertThatThrownBy(() -> adapter.sign(KEY_ID_V1, HASH_BYTES))
            .isInstanceOf(KMSKeyException.class)
            .hasMessage("Signature creation failed, empty response");
    }
}
