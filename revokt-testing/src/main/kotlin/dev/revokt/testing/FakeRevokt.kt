// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.testing

import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.RevoktTestingApi
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt

/**
 * A `Revokt` for consumer tests (spec testing.md): the production builder with a test preset, and a test data source
 * that makes a chain `REVOKED` without a signed feed, a pin or key material.
 */
public object FakeRevokt {
    /**
     * A new `Revokt.Builder` with the test preset (spec testing.md "The preset"): a fresh `RevoktStorage.inMemory()`,
     * `SeedSource.none()` and no `remoteSettings`, so no CRLite source and no channel; `DEFAULT` with no required
     * dataset, so `NO_DATA` never fires and `ready` is true once started; and a fresh revokt-testing engine (`name`
     * `"fake"`, no format), which joins one `Revokt` only, so a second `build()` of this builder throws. Every other
     * setting is the builder's default, the signature verifier and the platform trust included: a handshake runs the
     * real trust-manager flow. The test may change any setting before `build()`.
     */
    @JvmStatic
    public fun builder(): Revokt.Builder =
        Revokt
            .builder()
            .storage(RevoktStorage.inMemory())
            .seed(SeedSource.none())
            .policy(
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build(),
            ).revocationEngine(FakeEngine())

    /**
     * Replaces the revoked set of [revokt], built from a [builder], with a copy of [revoked] (duplicates collapse; an
     * empty collection revokes nothing) and publishes it as the `CRLITE` generation `fake/<n>`, `n` counting the calls on
     * that instance from 1 (spec testing.md "`setRevoked`"). It runs on the loader after any in-flight task, with
     * `generationEpoch++`, so the verdict caches miss, and returns once the generation is published: an evaluation that
     * starts after the return sees the set. A listed pair is then `REVOKED` whatever the leaf's SCTs; any other leaf is
     * `NO_SCTS` without SCTs and `NOT_REVOKED` with them. Nothing else moves: no store write, seed, pin, signature
     * check, rollback floor or `updater.json` write, no `SyncResult` and no event.
     *
     * Throws [IllegalArgumentException] when [revokt]'s engine is not revokt-testing's, and [IllegalStateException]
     * outside `STARTED` (and from the loader thread), in that order. Whether the engine is this preset's `FakeEngine`, not
     * merely a test-data engine, is checked on the loader after the lifecycle, so only an engine no preset makes meets
     * an [IllegalStateException] first. An interrupt while waiting throws [InterruptedException]; the set may still be
     * published after the call threw.
     */
    @RevoktTestingApi
    @JvmStatic
    @Throws(InterruptedException::class)
    public fun setRevoked(
        revokt: Revokt,
        revoked: Collection<RevokedSerial>,
    ) {
        val copy = revoked.toSet()
        revokt.publishTestGeneration { engine ->
            require(engine is FakeEngine) { "the engine is not FakeRevokt's: build from FakeRevokt.builder()" }
            engine.replace(copy)
        }
    }
}
