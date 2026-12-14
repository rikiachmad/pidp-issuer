/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import de.bdr.pidp.issuer.base.jwt.BulkRemoteSigner
import eu.europa.ec.eudi.sdjwt.SdJwt
import eu.europa.ec.eudi.sdjwt.SdJwtFactory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

object NimbusBulkSigner {

    fun issuer(
        sdJwtFactory: SdJwtFactory = SdJwtFactory.Default,
        signer: BulkRemoteSigner,
        signAlgorithm: JWSAlgorithm,
        jwsHeaderCustomization: JWSHeader.Builder.() -> Unit = {},
    ): BulkSdJwtIssuer<SignedJWT> = BulkSdJwtIssuer(sdJwtFactory) { unsignedSdJwts ->
        val jwsHeader = JWSHeader.Builder(signAlgorithm).apply(jwsHeaderCustomization).build()

        val unsigned = unsignedSdJwts.map { unsignedSdJwt ->
            val jwt = SignedJWT(jwsHeader, JWTClaimsSet.parse(unsignedSdJwt.jwtPayload.toString()))
            SdJwt(jwt, unsignedSdJwt.disclosures)
        }
        val jwts = unsigned.map { it.jwt }

        val signedJwts = withContext(Dispatchers.IO) {
            signer.prepare(jwts)
            unsigned.onEach { it.jwt.sign(signer) }
        }
        signedJwts
    }
}

/**
 * From [eu.europa.ec.eudi.sdjwt.runCatchingCancellable]
 */
internal inline fun <R> runCatchingCancellable(block: () -> R): Result<R> {
    return try {
        Result.success(block())
    } catch (ce: CancellationException) {
        throw ce
    } catch (e: Exception) {
        Result.failure(e)
    }
}
