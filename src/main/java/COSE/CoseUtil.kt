/*
 * Copyright 2024-2026 Bundesdruckerei GmbH
 * For the license see the accompanying file LICENSE.MD.
 */
package COSE

import com.upokecenter.cbor.CBORObject
import de.bdr.pidp.issuer.issuance.core.signer.CredentialSigner
import de.bundesdruckerei.mdoc.kotlin.core.auth.IssuerSigned

fun Sign1Message.sign(signer: CredentialSigner) {
    if (rgbContent == null) throw CoseException("No Content Specified")
    if (rgbSignature != null) return

    if (rgbProtected == null) {
        rgbProtected = if (objProtected.size() > 0) objProtected.EncodeToBytes() else ByteArray(0)
    }

    val obj = CBORObject.NewArray()
    obj.Add(contextString)
    obj.Add(rgbProtected)
    obj.Add(externalData)
    obj.Add(rgbContent)

    rgbSignature = signer.sign(obj.EncodeToBytes())

    ProcessCounterSignatures()
}

fun Sign1Message.getSignatureData(): ByteArray {
    if (rgbContent == null) throw CoseException("No Content Specified")

    if (rgbProtected == null) {
        rgbProtected = if (objProtected.size() > 0) objProtected.EncodeToBytes() else ByteArray(0)
    }

    val obj = CBORObject.NewArray()
    obj.Add(contextString)
    obj.Add(rgbProtected)
    obj.Add(externalData)
    obj.Add(rgbContent)

    return obj.EncodeToBytes()
}

fun Sign1Message.setSignature(signature: ByteArray) {
    if (rgbSignature != null) return

    rgbSignature = signature
}

fun bulkSign(
    issuerSigneds: List<IssuerSigned>,
    signer: CredentialSigner
) {
    val bytes =
        issuerSigneds.stream().map(IssuerSigned::issuerAuth)
            .map { i -> i.getSignatureData() }.toList()
    val signed = signer.bulkSign(bytes)

    for (i in 0..<issuerSigneds.size) {
        issuerSigneds[i].issuerAuth.setSignature(signed[i]!!)
    }
}
