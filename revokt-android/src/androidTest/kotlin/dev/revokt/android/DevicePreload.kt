// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.jsse.Revokt
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * An `INTERMEDIATES` install's end on [this] instance's loader (intermediates.md "The preload set"), as revokt-jsse's
 * `installPreload` does on the JVM: generation [id] published with the preload set of [certificates], then the
 * loader's state publish, which republishes the set to every trust manager's index. The sync itself is the engine's.
 */
internal fun Revokt.installPreload(
    id: String,
    certificates: List<X509Certificate>,
) {
    val pem = Base64.getMimeEncoder(64, "\n".toByteArray())
    val bodies =
        certificates.map {
            ("-----BEGIN CERTIFICATE-----\n" + pem.encodeToString(it.encoded) + "\n-----END CERTIFICATE-----\n")
                .encodeToByteArray()
        }
    val set = PreloadSet.build(id, bodies, 1L shl 20)
    check(set.certificates.size == certificates.size) { "a test certificate was left out of the preload set" }
    val generation =
        DatasetGeneration(
            generationId = id,
            freshness = Freshness.LAST_VERIFIED_POLL,
            fromSeed = false,
            sourceTimestampMillis = id.toLong(),
            seedFormat = null,
            pending = false,
            staleGateOpen = true,
            signedTimestampMillis = id.toLong(),
            preload = set,
        )
    checkNotNull(loader)
        .submit {
            val ref = runtime.snapshot
            val current = ref.snapshot
            ref.publish(
                GenerationSnapshot(
                    current.generationEpoch + 1,
                    current.datasets + (Dataset.INTERMEDIATES to generation),
                    current.coverageEndMillis,
                ),
            )
            publish()
        }.get(30, TimeUnit.SECONDS)
}
