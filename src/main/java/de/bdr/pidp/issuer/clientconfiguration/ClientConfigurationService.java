/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.clientconfiguration;

import de.bdr.pidp.issuer.clientconfiguration.config.ClientConfiguration;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@Slf4j
public class ClientConfigurationService {

    private static final int CLIENT_NAME_ID_PREFIX_LENGTH = 8;
    private static final String UNKNOWN_CLIENT_NAME_PREFIX = "unknown-name-";

    private final Map<UUID, Set<X509Certificate>> clientAttestationCertsMap;
    private final Map<UUID, Set<X509Certificate>> keyAttestationCertsMap;
    @Getter
    private final Map<UUID, String> clientNames;
    private final Set<String> walletStatusListReferenceDisabledClients;
    private final Set<String> keyAttestationAtTokenRequestDisabledClients;
    private final Set<String> crlCheckDisabledClients;

    public ClientConfigurationService(ClientConfiguration configuration) throws CertificateException {
        if (configuration.isProcessRealData()) {
            log.warn("Loading client configuration locally");
        }
        clientAttestationCertsMap = loadLocallyConfiguredTrustAnchors(configuration.getClientAttestationCert());
        keyAttestationCertsMap = loadLocallyConfiguredTrustAnchors(configuration.getKeyAttestationCert());
        keyAttestationAtTokenRequestDisabledClients = configuration.getKeyAttestationAtTokenRequestDisabledClients().stream().map(UUID::toString).collect(Collectors.toSet());
        walletStatusListReferenceDisabledClients = configuration.getWalletStatusListReferenceDisabledClients().stream().map(UUID::toString).collect(Collectors.toSet());
        crlCheckDisabledClients = configuration.getCrlCheckDisabledClients().stream().map(UUID::toString).collect(Collectors.toSet());
        clientNames = setClientNames(configuration.getWalletSolution(), configuration.getClientAttestationCert());
    }

    private Map<UUID, Set<X509Certificate>> loadLocallyConfiguredTrustAnchors(Map<UUID, List<String>> configuration) throws CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X509");
        return configuration.entrySet().stream().collect(Collectors.toMap(Map.Entry::getKey,
            entry ->
                entry.getValue().stream().map(certString -> {
                        try {
                            var is = getClass().getClassLoader().getResourceAsStream(certString);
                            return (X509Certificate) cf.generateCertificate(is);
                        } catch (CertificateException e) {
                            throw new ClientConfigurationInitException("Failed initializing ClientConfigurationService, error at certificate for clientId " + entry.getKey(), e);
                        }
                    }
                ).collect(Collectors.toUnmodifiableSet())
        ));
    }

    private Map<UUID, String> setClientNames(Map<UUID, String> clientName, Map<UUID, List<String>> clientAttestationCerts) {
        var completedClientNames = new HashMap<>(clientName);
        clientAttestationCerts.keySet().forEach(clientId ->
            completedClientNames.computeIfAbsent(clientId, ClientConfigurationService::generateDefaultClientName));
        return Map.copyOf(completedClientNames);
    }

    private static String generateDefaultClientName(UUID clientId) {
        return UNKNOWN_CLIENT_NAME_PREFIX + clientId.toString().substring(0, CLIENT_NAME_ID_PREFIX_LENGTH);
    }

    public boolean isValidClientId(UUID clientId) {
        return clientAttestationCertsMap.containsKey(clientId);
    }

    public Set<X509Certificate> getClientAttestationCerts(UUID clientId) {
        return clientAttestationCertsMap.get(clientId);
    }

    public Set<X509Certificate> getKeyAttestationCerts(UUID clientId) {
        return keyAttestationCertsMap.get(clientId);
    }

    public Set<String> getDisabledKeyAttestationClientsForTokenRequest() {
        return keyAttestationAtTokenRequestDisabledClients;
    }

    public Set<String> getDisabledClientsForWalletStatusListReference() {
        return walletStatusListReferenceDisabledClients;
    }

    public Set<String> getDisabledClientsForCrlCheck() {
        return crlCheckDisabledClients;
    }
}
