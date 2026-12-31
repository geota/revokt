// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The seam a CRLite engine plugs into (spec §3.2), internal to revokt: revokt ships one engine
 * ([KotlinRevocationEngine]), and the CI-only upki engine implements it as the differential test (test-plan.md §9.3).
 * `Revokt` owns the engine, whether defaulted or injected, and closes it last; an instance may be injected into one
 * `Revokt` only. The seam carries [Dataset.CRLITE] only. The engine only builds generations: what an evaluation queries
 * is the [PreparedGeneration] its snapshot holds, so there is no live generation here to disagree with it. [prepare] is
 * serialised by the caller and throws after [close]. [close] is idempotent, waits for the in-flight queries of every
 * generation it prepared at most [RevoktLimits.ENGINE_CLOSE_DRAIN], and ends them all.
 */
@RevoktInternalApi
public interface RevocationEngine : AutoCloseable {
    /**
     * The formats this engine reads, the same at every read; a generation in any other format is never offered to
     * [prepare].
     */
    public val formats: Set<FilterFormat>

    /**
     * The engine's name, `Finding.EngineError.engineName` on every `ENGINE_ERROR` whose producer is the engine (spec
     * §3.2, §4, §5.5), so never null there: by default the class's simple name, or `"anonymous"` when the class has
     * none. It must not throw and is the same at every read. On Android under R8, which renames classes, an
     * engine overrides it with a stable string.
     */
    public val name: String get() = this::class.simpleName ?: "anonymous"

    /** Builds a queryable generation from [generation] (decode, validate). Throws on a corrupt one. */
    public fun prepare(generation: GenerationFiles): PreparedGeneration
}

/**
 * One immutable generation built by [RevocationEngine.prepare] (spec §3.2), queried on its own: the published snapshot
 * holds it, and the cross-engine suite's engine probes use it directly (test-plan.md §9.3).
 *
 * **Ownership.** [close] discards it. Only the loader that prepared it calls [close], and only while the published
 * reference has never held it; once it has, a reader may hold it, so nothing ends it but [RevocationEngine.close], and
 * replacing it in the snapshot closes nothing.
 */
@RevoktInternalApi
public interface PreparedGeneration : AutoCloseable {
    public val generationId: String

    /** The end of this generation's coverage in epoch milliseconds, or null when the engine cannot tell. */
    public val coverageEndMillis: Long?

    /**
     * The only engine input, extracted by revokt's parser from the path-verified leaf and issuer (spec §5.1). Called
     * concurrently from connection threads; throws nothing but a fatal error (§5.5). It goes through the owning engine's
     * close gate. Precedence, fixed for every engine: [CrliteQueryResult.ENGINE_ERROR] once the engine is closing, when
     * the query is still running after [RevoktLimits.ENGINE_CLOSE_DRAIN], and once discarded; with no SCTs,
     * [CrliteQueryResult.NO_SCTS]; else the §6.2 aggregate.
     */
    public fun query(q: CrliteQuery): CrliteQueryResult
}
