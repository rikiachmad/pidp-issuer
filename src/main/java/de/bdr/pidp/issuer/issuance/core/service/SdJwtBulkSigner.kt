/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service

import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.util.Base64
import de.bdr.pidp.issuer.base.jwt.BulkRemoteSigner
import de.bdr.pidp.issuer.issuance.core.signer.CredentialSigner
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.IssuerSerial

internal class SdJwtBulkSigner(signer: CredentialSigner) {
    val algorithm = signer.algorithm.jwsAlgorithm
    val signer = BulkRemoteSigner(setOf(signer.algorithm.jwsAlgorithm), signer::bulkSign)

    private val encodedCertChain = signer.certificateChain.map { it.encoded }

    init {
        check(encodedCertChain.isNotEmpty()) { "Signer must not return an empty cert chain" }
    }

    private val kid = encodedCertChain.first().let { encoded ->
        val cert = Certificate.getInstance(encoded)
        java.util.Base64.getEncoder().encodeToString(IssuerSerial(cert.issuer, cert.serialNumber.value).encoded)
    }

    fun customizeHeader(builder: JWSHeader.Builder) {
        builder.x509CertChain(encodedCertChain.subList(0, 1).map { Base64.encode(it) })
        builder.keyID(kid)
    }
}
