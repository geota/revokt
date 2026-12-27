// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.testing

import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.engine.runtime.TestDataEngine

/**
 * `FakeRevokt`'s engine (spec testing.md), injected through the §3.2 seam: `name` `"fake"` and no format, so no seed or
 * fetched generation ever reaches [prepare]. Its only data is the revoked set of each generation [replace] builds,
 * which `FakeRevokt.setRevoked` publishes through `Revokt.publishTestGeneration`, on the loader; an evaluation that
 * read an earlier one keeps that one's set.
 */
internal class FakeEngine : TestDataEngine {
    @Volatile
    private var closed = false

    /** The [replace] calls so far: the `n` of `fake/<n>`. Written on the loader only, one task at a time. */
    private var calls = 0

    override val formats: Set<FilterFormat> get() = emptySet()

    override val name: String get() = "fake"

    override fun prepare(generation: GenerationFiles): PreparedGeneration =
        error("the fake engine reads no filter format, so no generation is ever offered to it")

    /** The generation whose revoked set is [serials], `fake/<n>` for the n-th call; served once it is published. */
    fun replace(serials: Collection<RevokedSerial>): PreparedGeneration {
        val revoked = serials.mapTo(HashSet()) { it.key }
        calls++
        return Generation("fake/$calls", revoked)
    }

    override fun close() {
        closed = true
    }

    /**
     * One immutable revoked set, with no coverage end. [query] answers, in order: after the engine's [close], or once
     * discarded, `ENGINE_ERROR`; a listed (issuer SPKI, serial) pair ([RevokedSerial.key]), `REVOKED` whatever `q.scts`
     * holds; an empty `q.scts`, `NO_SCTS`; else `NOT_REVOKED`. The second answer is the stated non-conformance of
     * testing.md: §3.2 puts `NO_SCTS` first for every engine, so the engine conformance tests of test-plan.md §9.3 do
     * not run against this engine.
     */
    private inner class Generation(
        override val generationId: String,
        private val revoked: Set<String>,
    ) : PreparedGeneration {
        @Volatile
        private var discarded = false

        override val coverageEndMillis: Long? get() = null

        override fun query(q: CrliteQuery): CrliteQueryResult =
            when {
                closed || discarded -> CrliteQueryResult.ENGINE_ERROR
                RevokedSerial.key(q.issuerSpkiHash, q.serial) in revoked -> CrliteQueryResult.REVOKED
                q.scts.isEmpty() -> CrliteQueryResult.NO_SCTS
                else -> CrliteQueryResult.NOT_REVOKED
            }

        override fun close() {
            discarded = true
        }

        override fun toString(): String = "PreparedGeneration($generationId)"
    }
}
