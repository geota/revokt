// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Evaluator
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.Verdict
import dev.revokt.engine.parse.PlatformRead
import dev.revokt.engine.walker.IndexedSnapshot
import java.security.cert.X509Certificate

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
     * The verdict for [chain], the presented chain after flow step 1 accepted it, at [host], the host the overload found
     * (normalised to host', once), over [anchors], the trust manager's one read of its anchor snapshot. The chain is
     * read inside the catch boundary (spec §5.5, [read]), so a throw inside decision steps 1 to 8, reading the
     * certificates included, is the verdict's `ENGINE_ERROR`; only a fatal error propagates.
     */
    public fun evaluate(
        chain: Array<out X509Certificate?>?,
        host: String?,
        anchors: IndexedSnapshot,
    ): Verdict {
        val certificates = chain?.toList().orEmpty()
        return evaluator.handshake({ read(certificates) }, host, anchors)
    }

    internal companion object {
        private val EMPTY = ByteArray(0)

        /**
         * The presented chain as the engine reads it (spec §9.2 read fallback, §5.3), leaf first: each certificate's
         * `getEncoded()` (a null element, or one whose `getEncoded()` throws an `Exception` or returns null, is an empty
         * encoding, so a leaf without bytes is `PARSE_FAILED(STRUCTURE)` and an issuer without bytes a dropped
         * candidate), then the read fallback, which parses. Over `MAX_PRESENTED` certificates or `MAX_PRESENTED_BYTES`
         * of encodings, decision step 3 cuts the chain without parsing the issuers, so only the leaf is read through the
         * fallback and the issuers stay as encoded (§5.1 step 3: `MAX_PRESENTED` bounds parsing). An `Error`
         * propagates, to the boundary.
         */
        internal fun read(chain: List<X509Certificate?>): List<ByteArray> {
            val encoded = chain.map { certificate -> certificate?.let(PlatformRead::encoded) }
            val cut =
                chain.size > RevoktLimits.MAX_PRESENTED ||
                    encoded.sumOf { (it?.size ?: 0).toLong() } > RevoktLimits.MAX_PRESENTED_BYTES
            return chain.mapIndexed { i, certificate ->
                val bytes = encoded[i]
                when {
                    certificate == null || bytes == null -> EMPTY
                    cut && i > 0 -> bytes
                    else -> PlatformRead.of(certificate, bytes).read
                }
            }
        }
    }
}

/** A runtime's [evaluator] (`revokt.evaluator`) and its trust managers' [handshakes], over one engine and memo. */
@RevoktInternalApi
public class Evaluators internal constructor(
    evaluator: RevoktEvaluator,
) {
    public val evaluator: Evaluator = evaluator
    public val handshakes: Handshakes = Handshakes(evaluator)
}
