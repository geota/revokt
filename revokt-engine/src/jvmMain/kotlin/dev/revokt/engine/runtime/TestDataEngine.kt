// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.update.discardUnlessExposed

/**
 * An engine that holds its own test data instead of installed generations (spec testing.md, `FakeRevokt.setRevoked`):
 * revokt-testing's engine, the one implementation. The runtime hook that publishes such an engine's own generation
 * ([publishTestGeneration], reached through `Revokt.publishTestGeneration`) refuses every other engine, the Kotlin
 * engine included, so a production `Revokt` can never take it. `@RevoktInternalApi`: implemented by revokt-testing
 * only, never by a consumer.
 */
@RevoktInternalApi
public interface TestDataEngine : RevocationEngine

/**
 * The runtime's engine as a [TestDataEngine] (spec testing.md `setRevoked`): throws [IllegalArgumentException] for any
 * other engine, the Kotlin engine included, so the test-data hook never runs on a production instance, and for a
 * [TestDataEngine] whose [formats] (the engine's `formats`, read once at `build()`, spec §4) are not empty, so the
 * generation the hook publishes is always the engine's only data: no seed or fetched generation can reach it.
 */
@RevoktInternalApi
public fun CrliteRuntime.testDataEngine(formats: Set<FilterFormat>): TestDataEngine {
    val test =
        requireNotNull(engine as? TestDataEngine) {
            "the engine \"${engine.name}\" is not revokt-testing's: only an instance built from FakeRevokt.builder() " +
                "takes test data (spec testing.md)"
        }
    require(formats.isEmpty()) {
        "the test-data engine \"${engine.name}\" reads $formats: its own data must be its only data (spec testing.md)"
    }
    return test
}

/**
 * Publishes the [TestDataEngine]'s own generation (spec testing.md `setRevoked`), on the loader only: [install] builds
 * the new generation, then the `CRLITE` entry is that one, not from a seed, not pending, `RECORD_LAST_MODIFIED` at
 * [nowMillis], with `generationEpoch++`; an evaluation that read the previous snapshot finishes on the previous one. It
 * writes nothing else: no store, seed, pin, rollback floor or `updater.json`, and no sync result. Throws
 * [IllegalArgumentException] before [install] runs as [testDataEngine] does, [formats] being the engine's, read at
 * `build()`.
 */
@RevoktInternalApi
@Suppress("TooGenericExceptionCaught") // Closes the unpublished generation, then rethrows.
public fun CrliteRuntime.publishTestGeneration(
    formats: Set<FilterFormat>,
    nowMillis: Long,
    install: (TestDataEngine) -> PreparedGeneration,
) {
    val prepared = install(testDataEngine(formats))
    try {
        publishTest(prepared, nowMillis)
    } catch (t: Throwable) {
        prepared.discardUnlessExposed(snapshot, t)
        throw t
    }
}

@OptIn(RevoktInternalApi::class)
private fun CrliteRuntime.publishTest(
    prepared: PreparedGeneration,
    nowMillis: Long,
) {
    val handle = CrliteHandle.of(prepared)
    val current = snapshot.snapshot
    val generation =
        DatasetGeneration(
            generationId = handle.generationId,
            freshness = Freshness.RECORD_LAST_MODIFIED,
            fromSeed = false,
            sourceTimestampMillis = nowMillis,
            seedFormat = null,
            pending = false,
            staleGateOpen = true,
            crlite = handle,
        )
    snapshot.publish(
        GenerationSnapshot(current.generationEpoch + 1, current.datasets + (Dataset.CRLITE to generation)),
    )
}
