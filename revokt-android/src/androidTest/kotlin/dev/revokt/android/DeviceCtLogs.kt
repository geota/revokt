// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.ct.CtLogRecords
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import dev.revokt.jsse.Revokt
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit

/** Two CT logs of two operators, minted on the device, and SCTs they signed (spec §5.6, §5.7). */
internal class DeviceCtLogs {
    private class Log(
        val operator: String,
    ) {
        val keys: KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val id: ByteArray = sha256(keys.public.encoded)
    }

    private val logs = listOf(Log("Operator A"), Log("Operator B"))

    /** What the TLS extension carries for [leaf]: one SCT of each log, over the leaf itself. */
    fun tls(leaf: X509Certificate): ByteArray = list(0, prefixed(leaf.encoded, 3))

    /** What a leaf under [issuer] embeds: one SCT of each log, over the precertificate TBS it is given. */
    fun embedded(issuer: DevicePki.Ca): (ByteArray) -> ByteArray =
        { tbs -> list(1, sha256(issuer.certificate.publicKey.encoded) + prefixed(tbs, 3)) }

    /** The list of the two logs, published on [revokt]'s loader as [installPreload] publishes its set. */
    fun publishOn(revokt: Revokt) {
        val records =
            logs.mapIndexed { i, log ->
                val json =
                    """{"id":"log-$i","key":"${b64(log.keys.public.encoded)}","logID":"${b64(log.id)}",""" +
                        """"operator":"${log.operator}","admissible":true,"crlite_enrolled":true,"tiled":false}"""
                Json.parse(json.encodeToByteArray()) as JsonObject
            }
        val now = System.currentTimeMillis()
        val generation =
            DatasetGeneration(
                generationId = "1",
                freshness = Freshness.LAST_VERIFIED_POLL,
                fromSeed = false,
                sourceTimestampMillis = now,
                seedFormat = null,
                pending = false,
                staleGateOpen = true,
                signedTimestampMillis = now,
                ctLogs = (CtLogRecords.read(records) as CtLogRecords.Read.Logs).list,
            )
        checkNotNull(revokt.loader)
            .submit {
                val ref = revokt.runtime.snapshot
                val current = ref.snapshot
                ref.publish(
                    GenerationSnapshot(
                        current.generationEpoch + 1,
                        current.datasets + (Dataset.CT_LOGS to generation),
                    ),
                )
                revokt.publish()
            }.get(30, TimeUnit.SECONDS)
    }

    private fun list(
        type: Int,
        entry: ByteArray,
    ): ByteArray {
        val time = number(System.currentTimeMillis() - 1_000, 8)
        val signed = byteArrayOf(0, 0) + time + byteArrayOf(0, type.toByte()) + entry + byteArrayOf(0, 0)
        val scts =
            logs.map { log ->
                val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(log.keys.private) }
                signer.update(signed)
                byteArrayOf(0) + log.id + time + byteArrayOf(0, 0, 4, 3) + prefixed(signer.sign(), 2)
            }
        return prefixed(scts.fold(ByteArray(0)) { all, sct -> all + prefixed(sct, 2) }, 2)
    }

    private companion object {
        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

        fun number(
            value: Long,
            size: Int,
        ): ByteArray = ByteArray(size) { (value ushr 8 * (size - 1 - it)).toByte() }

        fun prefixed(
            bytes: ByteArray,
            size: Int,
        ): ByteArray = number(bytes.size.toLong(), size) + bytes
    }
}
