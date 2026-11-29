// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Evaluator
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.Verdict
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.PlatformRead
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.isFatal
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
     * (normalised to host', once), over [anchors], the trust manager's one read of its anchor snapshot. `decide` reads
     * the chain ([PlatformCertificates]) inside the catch boundary (spec §5.5): a throw reading the leaf, or anywhere
     * else in decision steps 1 to 8, is the verdict's `ENGINE_ERROR`, a throw reading an issuer drops that candidate,
     * and only a fatal error propagates. The trust manager applies the result to [StatusCounters] (flow step 3a).
     */
    public fun evaluate(
        chain: Array<out X509Certificate?>?,
        host: String?,
        anchors: IndexedSnapshot,
    ): Evaluation =
        evaluator.handshake(PlatformCertificates(chain?.toList().orEmpty()), host, anchors).let {
            Evaluation(it.verdict, it.decision?.detail)
        }
}

/**
 * One handshake's [verdict] (spec §5.1 flow step 3) and the decision's [detail], which carries the counters `Verdict`
 * does not (`fallbackUsed`, `candidatesDropped`); null when the catch boundary caught a throw before a decision.
 */
@RevoktInternalApi
public class Evaluation internal constructor(
    public val verdict: Verdict,
    internal val detail: PathDetail?,
)

/**
 * A trust manager's presented chain, read from the platform's certificates as `decide` asks (spec §5.3, §9.2): each
 * certificate's `getEncoded()` for step 3's sizes, then, once `decide` reads it, the §9.2 read fallback and its parse,
 * each kept. A null element, or one whose `getEncoded()` throws an `Exception` or returns null, has no bytes: an empty
 * encoding, so a leaf is `PARSE_FAILED(STRUCTURE)` and an issuer a dropped candidate. Any other throw (an `Error` from
 * `getEncoded()`, a throw from the parser) propagates to `decide`, which drops that issuer, or, for the leaf, to the
 * catch boundary (§5.5). Not shared between threads: one per handshake.
 */
internal class PlatformCertificates(
    private val certificates: List<X509Certificate?>,
) : PresentedCertificates {
    private val encoded = arrayOfNulls<ByteArray>(certificates.size)
    private val encodedTaken = BooleanArray(certificates.size)
    private val encodedFailed = arrayOfNulls<Throwable>(certificates.size)
    private val reads = arrayOfNulls<PlatformRead>(certificates.size)

    override val size: Int get() = certificates.size

    override fun encodedSize(i: Int): Long = (encoded(i)?.size ?: 0).toLong()

    override fun bytes(i: Int): ByteArray = read(i)?.read ?: EMPTY

    override fun parse(i: Int): CertificateParse = read(i)?.parse ?: CertificateParser.parse(EMPTY)

    override fun unparsedBytes(i: Int): ByteArray = reads[i]?.read ?: encoded(i) ?: EMPTY

    /** `getEncoded()` once: its bytes, or its non-fatal throw, are kept, so every later call sees the same answer. */
    private fun encoded(i: Int): ByteArray? {
        encodedFailed[i]?.let { throw it }
        if (!encodedTaken[i]) {
            encoded[i] =
                try {
                    certificates[i]?.let(PlatformRead::encoded)
                } catch (
                    // Kept and thrown again on every later call: getEncoded() is asked once, so step 3's count and the
                    // read see the same certificate (an issuer counted as no bytes is never read later).
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    if (!isFatal(t)) encodedFailed[i] = t
                    throw t
                }
            encodedTaken[i] = true
        }
        return encoded[i]
    }

    private fun read(i: Int): PlatformRead? {
        reads[i]?.let { return it }
        val certificate = certificates[i] ?: return null
        val bytes = encoded(i) ?: return null
        return PlatformRead.of(certificate, bytes).also { reads[i] = it }
    }

    private companion object {
        private val EMPTY = ByteArray(0)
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
