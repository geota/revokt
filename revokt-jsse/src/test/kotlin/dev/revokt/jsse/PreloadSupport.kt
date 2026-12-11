// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadSet
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * An `INTERMEDIATES` install's end on [this] instance's loader (spec §7.4 "The generation"): generation [id] (its
 * `"<ts>"`) published with the preload set of [certificates], then the loader's state publish, which republishes the set
 * to every index. The sync itself is the engine's `PreloadSyncTest`; this is the binding's half. Without [republish],
 * the set is published ([Revokt.preloads]) and no index is republished: the state a rebuild may meet.
 */
internal fun Revokt.installPreload(
    id: String,
    certificates: List<X509Certificate>,
    republish: Boolean = true,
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
            if (republish) publish() else preloads.refresh()
        }.get(30, TimeUnit.SECONDS)
}

/** The `preloadGenerationId` of [this] trust manager's anchor snapshot. */
internal val RevoktTrustManager.preloadGenerationId: String? get() = anchors?.snapshot?.preloadGenerationId
