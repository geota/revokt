// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot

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
 * other engine, the Kotlin engine included, so the test-data hook never runs on a production instance.
 */
@RevoktInternalApi
public fun CrliteRuntime.testDataEngine(): TestDataEngine =
    requireNotNull(engine as? TestDataEngine) {
        "the engine \"${engine.name}\" is not revokt-testing's: only an instance built from FakeRevokt.builder() " +
            "takes test data (spec testing.md)"
    }

/**
 * Publishes the [TestDataEngine]'s own generation (spec testing.md `setRevoked`), on the loader only: [install] replaces
 * the engine's data and returns its generation id, then the `CRLITE` entry is that id, not from a seed, not pending,
 * `RECORD_LAST_MODIFIED` at [nowMillis], with `generationEpoch++` so the verdict caches miss. It writes nothing else: no
 * store, seed, pin, rollback floor or `updater.json`, and no sync result. Throws [IllegalArgumentException] before
 * [install] runs when the engine is not a [TestDataEngine].
 */
@RevoktInternalApi
public fun CrliteRuntime.publishTestGeneration(
    nowMillis: Long,
    install: (TestDataEngine) -> String,
) {
    val generationId = install(testDataEngine())
    val current = snapshot.snapshot
    val generation =
        DatasetGeneration(
            generationId = generationId,
            freshness = Freshness.RECORD_LAST_MODIFIED,
            fromSeed = false,
            sourceTimestampMillis = nowMillis,
            seedFormat = null,
            pending = false,
            staleGateOpen = true,
        )
    snapshot.publish(
        GenerationSnapshot(
            current.generationEpoch + 1,
            current.datasets + (Dataset.CRLITE to generation),
            engine.coverageEndMillis,
        ),
    )
}
