/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.base.jwt;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import de.bdr.pidp.issuer.base.FileResourceHelper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatNoException;

@Isolated
class X509ValidatorWithProxyTest {
    private final String clientNoCrlCheck = UUID.randomUUID().toString();
    private final Set<String> noCrlCheck = Set.of(clientNoCrlCheck);
    private final X509Validator validatorNoSelfSigned = new X509Validator(false, noCrlCheck);

    @Test
    void testBdrCertificatesWithProxy() {
        var envNonProxyHosts = System.getProperty("http.nonProxyHosts");
        var envProxyHost = System.getProperty("http.proxyHost");
        var envProxyPort = System.getProperty("http.proxyPort");
        var proxyHost = "127.0.0.1";

        var fileResourceHelper = new FileResourceHelper();
        var bdrAnchorCert = fileResourceHelper.readCertificate("docker/ca-certificates/Bundesdruckerei-Root-CA-2022.crt");
        var bdrSubCert = fileResourceHelper.readCertificate("docker/ca-certificates/Bundesdruckerei-Sub-CA-2023-EXT.crt");

        // Attention: valid until 2027-07-07!
        var bdrRootCrl = """
                    -----BEGIN X509 CRL-----
                    MIIC9jCB3wIBATANBgkqhkiG9w0BAQwFADBTMQswCQYDVQQGEwJERTEdMBsGA1UE
                    CgwUQnVuZGVzZHJ1Y2tlcmVpIEdtYkgxJTAjBgNVBAMMHEJ1bmRlc2RydWNrZXJl
                    aS1Sb290LUNBLTIwMjIXDTI2MDcwNzEwNTkxMVoXDTI3MDcwNzEwNTkxMVowJzAl
                    AhQUAIDKAH7r7KyQDzMQ9w0Yhhb5NxcNMjUwMjE3MDk1NzQwWqAvMC0wHwYDVR0j
                    BBgwFoAUoJdl8PPYk3ormI56nz5z0GyJ19swCgYDVR0UBAMCAQ8wDQYJKoZIhvcN
                    AQEMBQADggIBAFzKsEULQoE5MzWHv2b39v2deeqUKcG2TVfT5bPB45ZWgwKDEu2A
                    Q5kmHIjwydG+7Ty2mfAd20ml1WCo39FFjpReoOU7bBXkXVD+zKPZtNFYyG4HrXKP
                    5A6M3rqiju0eArYQEi1d0wmCjU/nVJKToDS6U9Xw67nNmwjQ7QSKM9LTORqV02Uw
                    hOmUeiqFbK4OOc4cCKpi3KlbJW5ChjZeZ7sTTHeD/1Cl1FHGSCBfdCqpQKSFFRrj
                    4/R2NVzscVYEiXqaU5etgba/Wr7KsnNMglfrwFOEfrQOz0tsOlxgeOyZUDV6o/w3
                    +Qn5S01G6ir0Dy1uTUJqjG7VicfMsaF3xvvADfLeDrasQNyO1y3ZfPdWPTMAl25q
                    FETIwgj1I5GDRKhn7bUWP0fWMj4MlsJhjx5V1lCPCXbWg8E5/gH39vWUNOvQ8WN4
                    HLaHXBv1zyIb0qAqT244gBlGNprytzpn1vIT1AaVQMgTO+yeIXmvVOqQ3lTsBY8U
                    WAMixCYMb5cp93iPAnerMBMSvD0JSgIpARDPrPCFCwT5gcQiURo5rzgV4U9QE/gO
                    UeHJHxDoA0g75IiTP6HTKk4qnAmfyFSrL71+pxra3YTV62Fd29t8+zLq1nDnqLDj
                    l+UcvhlT/FjlgBBVVQVk8Ljyb32TBJE6oMbfm7J1Fk49QPMof+CgYiHn
                    -----END X509 CRL-----
                    """;
        WireMockServer wireMockServer = null;
        try {
            wireMockServer = new WireMockServer(WireMockConfiguration.options().dynamicPort().bindAddress(proxyHost));
            wireMockServer.start();
            int httpPort = wireMockServer.port();

            System.setProperty("http.proxyHost", proxyHost);
            System.setProperty("http.proxyPort", "" + httpPort);
            System.setProperty("http.nonProxyHosts", "");

            wireMockServer.stubFor(WireMock.get(WireMock.urlPathEqualTo("/crl/Bundesdruckerei-Root-CA-2022.crl"))
                .willReturn(WireMock.ok(bdrRootCrl))
            );

            // Validate the certificate chain more than once
            assertThatNoException()
                .isThrownBy(() -> validatorNoSelfSigned.validate(Set.of(bdrAnchorCert), List.of(bdrSubCert), ""));
            assertThatNoException()
                .isThrownBy(() -> validatorNoSelfSigned.validate(Set.of(bdrAnchorCert), List.of(bdrSubCert), ""));
            assertThatNoException()
                .isThrownBy(() -> validatorNoSelfSigned.validate(Set.of(bdrAnchorCert), List.of(bdrSubCert), ""));

            // there are 2 CRL-DPs defined, every CRL should be cached
            WireMock.verify(2, WireMock.getRequestedFor(WireMock.urlPathEqualTo("/crl/Bundesdruckerei-Root-CA-2022.crl")));
        } finally {
            if (envNonProxyHosts != null) {
                System.setProperty("http.nonProxyHosts", envNonProxyHosts);
            } else System.clearProperty("http.nonProxyHosts");
            if (envProxyHost != null) {
                System.setProperty("http.proxyHost", envProxyHost);
            } else System.clearProperty("http.proxyHost");
            if (envProxyPort != null) {
                System.setProperty("http.proxyPort", envProxyPort);
            } else System.clearProperty("http.proxyPort");

            if (wireMockServer != null) {
                wireMockServer.stop();
            }
        }
    }
}
