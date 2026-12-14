/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package de.bdr.pidp.issuer.issuance.core.service

import eu.europa.ec.eudi.sdjwt.SdJwt
import eu.europa.ec.eudi.sdjwt.SdJwtFactory
import eu.europa.ec.eudi.sdjwt.UnsignedSdJwt
import eu.europa.ec.eudi.sdjwt.dsl.values.SdJwtObject

typealias BulkSignSdJwt<SIGNED_JWT> = suspend (List<UnsignedSdJwt>) -> List<SdJwt<SIGNED_JWT>>

/**
 * Adapts [eu.europa.ec.eudi.sdjwt.SignSdJwt], modified for bulk operations
 */
fun interface BulkSdJwtIssuer<out SIGNED_JWT> {

    suspend fun issue(sdJwtSpec: List<SdJwtObject>): Result<List<SdJwt<SIGNED_JWT>>>

    companion object {

        operator fun <SIGNED_JWT> invoke(
            sdJwtFactory: SdJwtFactory,
            bulkSignSdJwt: BulkSignSdJwt<SIGNED_JWT>,
        ): BulkSdJwtIssuer<SIGNED_JWT> = BulkSdJwtIssuer { sdJwtObjects ->
            runCatchingCancellable {
                val unsignedSdJwt = sdJwtObjects.map { sdJwtFactory.createSdJwt(it).getOrThrow() }
                bulkSignSdJwt(unsignedSdJwt)
            }
        }
    }
}
