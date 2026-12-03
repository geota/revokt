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
 * `FakeRevokt`'s engine (spec testing.md), injected through the §3.2 seam: `name` `"fake"`, no format, so no seed or
 * fetched generation ever reaches [prepare], and no coverage end. Its only data is the revoked set [replace] installs,
 * which `FakeRevokt.setRevoked` does through `Revokt.publishTestGeneration`, on the loader.
 *
 * [query] answers, in order: after [close], `ENGINE_ERROR`; with no set (before the first [replace], or after [clear]),
 * `NO_DATA`; a listed (issuer SPKI, serial) pair, `REVOKED` whatever `q.scts` holds; an empty `q.scts`, `NO_SCTS`; else
 * `NOT_REVOKED`. The third answer is the stated non-conformance of testing.md: §3.2 puts `NO_SCTS` first for every
 * engine, so the engine conformance tests of test-plan.md §9.3 do not run against this engine.
 */
internal class FakeEngine : TestDataEngine {
    /** The revoked set's lookup keys ([RevokedSerial.key]); null before the first [replace] and after [clear]. */
    @Volatile
    private var revoked: Set<String>? = null

    @Volatile
    private var closed = false

    /** The [replace] calls so far: the `n` of `fake/<n>`. Written on the loader only, one task at a time. */
    private var calls = 0

    override val formats: Set<FilterFormat> get() = emptySet()

    override val name: String get() = "fake"

    override val coverageEndMillis: Long? get() = null

    override fun prepare(generation: GenerationFiles): PreparedGeneration =
        error("the fake engine reads no filter format, so no generation is ever offered to it")

    override fun activate(prepared: PreparedGeneration): Unit =
        error("the fake engine prepares no generation, so none is ever activated")

    override fun clear() {
        revoked = null
    }

    override fun query(q: CrliteQuery): CrliteQueryResult {
        if (closed) return CrliteQueryResult.ENGINE_ERROR
        val set = revoked ?: return CrliteQueryResult.NO_DATA
        return when {
            RevokedSerial.key(q.issuerSpkiHash, q.serial) in set -> CrliteQueryResult.REVOKED
            q.scts.isEmpty() -> CrliteQueryResult.NO_SCTS
            else -> CrliteQueryResult.NOT_REVOKED
        }
    }

    /** Replaces the revoked set with [serials] and returns the new generation id, `fake/<n>` for the n-th call. */
    fun replace(serials: Collection<RevokedSerial>): String {
        revoked = serials.mapTo(HashSet()) { it.key }
        calls++
        return "fake/$calls"
    }

    override fun close() {
        closed = true
    }
}
