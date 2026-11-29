// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.runtime

import dev.revokt.Evaluator
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.Verdict
import dev.revokt.engine.walker.IndexedSnapshot

/**
 * The evaluation behind a `Revokt`'s trust managers (spec §5.1 flow steps 2 and 3): decision steps 1 to 8 over the
 * runtime's generation reference and policy, read once each per handshake, with step 6's `PLATFORM_ONLY` promotion.
 * It shares the engine, the walk inputs and the cross-call memo with [Evaluator.evaluate] ([CrliteRuntime.evaluators])
 * and counts and emits nothing (B32: the trust manager does). `@RevoktInternalApi`: the JVM binding's plumbing.
 */
@RevoktInternalApi
public class Handshakes internal constructor(
    private val evaluator: RevoktEvaluator,
) {
    /**
     * The verdict for [chain] (the presented chain as read, leaf first, after flow step 1 accepted it) at [host], the
     * host the overload found (normalised here to host', once), over [anchors], the trust manager's one read of its
     * anchor snapshot. A throw inside decision steps 1 to 8 is the verdict's `ENGINE_ERROR` (§5.5); only a fatal error
     * propagates.
     */
    public fun evaluate(
        chain: List<ByteArray>,
        host: String?,
        anchors: IndexedSnapshot,
    ): Verdict = evaluator.handshake(chain, host, anchors)
}

/** A runtime's [evaluator] (`revokt.evaluator`) and its trust managers' [handshakes], over one engine and memo. */
@RevoktInternalApi
public class Evaluators internal constructor(
    evaluator: RevoktEvaluator,
) {
    public val evaluator: Evaluator = evaluator
    public val handshakes: Handshakes = Handshakes(evaluator)
}
