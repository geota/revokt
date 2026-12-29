// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.GenerationFiles
import dev.revokt.KotlinRevocationEngine
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.preload.PreloadSet
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * An `INTERMEDIATES` install's end on [this] instance's loader (spec §7.4 "The generation"): generation [id] (its
 * `"<ts>"`) published with the preload set of [certificates], which republishes the set to every index first, then the
 * loader's state publish. The sync itself is the engine's `PreloadSyncTest`; this is the binding's half.
 */
internal fun Revokt.installPreload(
    id: String,
    certificates: List<X509Certificate>,
) {
    val pem = Base64.getMimeEncoder(64, "\n".toByteArray())
    installPreloadBodies(
        id,
        certificates.map {
            ("-----BEGIN CERTIFICATE-----\n" + pem.encodeToString(it.encoded) + "\n-----END CERTIFICATE-----\n")
                .encodeToByteArray()
        },
    )
}

/** [installPreload] over the records' attachment [bodies] as served (each one PEM `CERTIFICATE` block). */
internal fun Revokt.installPreloadBodies(
    id: String,
    bodies: List<ByteArray>,
) {
    val set = PreloadSet.build(id, bodies, 1L shl 20)
    check(set.certificates.size == bodies.size) { "a test certificate was left out of the preload set" }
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
    publishGeneration(Dataset.INTERMEDIATES, generation)
}

/**
 * Publishes [generation], or none, as [dataset]'s on [this] instance's loader, `generationEpoch++`, then the loader's state publish
 * (which republishes a preload set to every index): an install's end, its sync being the engine's tests.
 */
internal fun Revokt.publishGeneration(
    dataset: Dataset,
    generation: DatasetGeneration?,
) {
    checkNotNull(loader)
        .submit {
            val ref = runtime.snapshot
            val current = ref.snapshot
            ref.publish(
                GenerationSnapshot(
                    current.generationEpoch + 1,
                    if (generation == null) current.datasets - dataset else current.datasets + (dataset to generation),
                ),
            )
            publish()
        }.get(30, TimeUnit.SECONDS)
}

/** The `preloadGenerationId` of [this] trust manager's anchor snapshot. */
internal val RevoktTrustManager.preloadGenerationId: String? get() = anchors?.snapshot?.preloadGenerationId

/** Publishes a `CRLITE` generation answering `NOT_ENROLLED` on [this] instance's loader (the split's input). */
internal fun Revokt.publishCrlite() {
    val handle = answeringHandle("crlite-1") { CrliteQueryResult.NOT_ENROLLED }
    checkNotNull(loader)
        .submit {
            val ref = runtime.snapshot
            val current = ref.snapshot
            val crlite =
                DatasetGeneration(
                    "crlite-1",
                    Freshness.RECORD_LAST_MODIFIED,
                    false,
                    1,
                    null,
                    false,
                    true,
                    crlite = handle,
                )
            ref.publish(
                GenerationSnapshot(
                    current.generationEpoch + 1,
                    current.datasets + (Dataset.CRLITE to crlite),
                ),
            )
            publish()
        }.get(30, TimeUnit.SECONDS)
}

/** An engine answering `NOT_ENROLLED` for every key: the input of the `NOT_ENROLLED` split (spec §7.4). */
internal class NotEnrolledEngine : RevocationEngine {
    override val formats: Set<FilterFormat> = setOf(FilterFormat.V3, FilterFormat.V4)

    override fun prepare(generation: GenerationFiles): PreparedGeneration = error("not used")

    override fun close() = Unit
}

/** The Kotlin engine, which loads the test seed, answering `NOT_ENROLLED` for every key. */
internal class NotEnrolledKotlinEngine(
    private val inner: RevocationEngine = KotlinRevocationEngine(),
) : RevocationEngine by inner {
    override fun prepare(generation: GenerationFiles): PreparedGeneration {
        val real = inner.prepare(generation)
        return object : PreparedGeneration by real {
            override fun query(q: CrliteQuery): CrliteQueryResult = CrliteQueryResult.NOT_ENROLLED
        }
    }
}
