// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Enforcement
import dev.revokt.EvaluationOrigin
import dev.revokt.Evaluator
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.PlatformRead
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.isFatal
import dev.revokt.normalisedHost
import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * The evaluation behind a `Revokt`'s trust managers (spec §5.1 flow steps 2 to 3b): decision steps 1 to 8 over the
 * runtime's generation reference and [policy]'s (policy, policyEpoch) pair, read once each per handshake, with step 6's
 * `PLATFORM_ONLY` promotion; then, when [shadow] (read once, beside the policy pair) holds a policy, steps
 * 7 and 8 again under it (step 3a); then both verdicts counted on [counters] (step 3a) and, while a listener is
 * registered, their event enqueued on [listeners] (step 3b), carrying the policy pair's epoch. It shares the engine,
 * the walk inputs and the cross-call memo with [Evaluator.evaluate] ([CrliteRuntime.evaluators]), which counts and emits nothing and runs no shadow (B32). `@RevoktInternalApi`: the JVM
 * binding's plumbing.
 */
@RevoktInternalApi
public class Handshakes internal constructor(
    private val evaluator: RevoktEvaluator,
    private val counters: LiveCounters,
    private val listeners: Listeners,
    private val clock: () -> Long,
    private val shadow: () -> RevoktPolicy?,
    private val policy: () -> PolicyPair<RevoktPolicy>,
    private val generation: () -> GenerationSnapshot,
) {
    /**
     * The verdict for [chain], the presented chain after flow step 1 accepted it, at [host], the host the overload found
     * (normalised to host', once), over [anchors], the trust manager's one read of its anchor snapshot, under
     * [enforcement] and [policyPair], the handshake's one read of them (`ENFORCE` or `OBSERVE`, and the (policy,
     * policyEpoch) pair; by default one read of the policy supplier), and [shadowPolicy], read beside them (flow step 0
     * or 2; by default one read of the shadow supplier). `decide` reads the chain
     * ([PlatformCertificates]) inside the catch boundary (spec §5.5): a throw reading the leaf, or anywhere else in
     * decision steps 1 to 8, is the verdict's `ENGINE_ERROR`, a throw reading an issuer drops that candidate, and only a
     * fatal error propagates. The verdict is final before the shadow runs (step 3a: only after the enforced boundary
     * closed, and not when the verdict carries `EngineError(BOUNDARY)`), and before it is counted and emitted; none of
     * them changes it. Step 4 is the caller's.
     *
     * With [refresh], the trust manager's (trust-managers.md "Anchor refresh", the walker-reason trigger): once the verdict is
     * final, counted and emitted, a walker reason of `NO_CANDIDATE` or `UNANCHORED` on the decision's detail
     * schedules an anchor-snapshot rebuild; the verdict stands.
     *
     * With [platform], decision step 4 (spec §5.1, Android): when host' is known, the platform's verified chain at host'
     * (then, after a throw, at no host) is the path, `source = PLATFORM`, for this call. Without it (the JVM) step 4
     * does not run.
     *
     * [origin] is the event's: what called this.
     */
    @Suppress("LongParameterList") // The handshake's one read of each input, and its trust manager's refresh.
    public fun evaluate(
        chain: Array<out X509Certificate?>?,
        host: String?,
        anchors: IndexedSnapshot,
        enforcement: Enforcement,
        policyPair: PolicyPair<RevoktPolicy> = policy(),
        shadowPolicy: RevoktPolicy? = shadow(),
        refresh: AnchorRefresh? = null,
        platform: PlatformChain? = null,
        origin: EvaluationOrigin = EvaluationOrigin.TRUST_MANAGER,
    ): Verdict {
        val certificates = PlatformCertificates(chain?.toList().orEmpty())
        // Flow step 2: one read of the generation reference; the (policy, policyEpoch) pair, read once with the
        // enforcement, and the shadow policy beside it.
        val gen = generation()
        val enforced = policyPair
        val evaluated =
            evaluator.handshake(
                certificates,
                host,
                anchors,
                enforced.policy.form,
                shadow = shadowPolicy != null,
                snapshot = gen,
                platform = platform?.let(::platformPaths),
            )
        val verdict = evaluated.verdict
        // Flow step 3a: the shadow after the enforced boundary closed, then the counters, never inside
        // the evaluation.
        val shadowVerdict = shadowPolicy?.let { evaluated.shadow(it.form) }
        val evaluation = Evaluation(verdict, evaluated.decision?.detail, shadowVerdict)
        counters.apply(evaluation, enforcement)
        // Flow step 3b: an event only while a listener is registered. All of it under one
        // catch: a throw here (a consumer clock's included) counts listenerFailures and never reaches step 4.
        if (listeners.active) {
            listeners.guarded {
                emit(certificates, host, verdict, shadowVerdict, enforcement, enforced.epoch, origin)
            }
        }
        refresh?.trigger(evaluation.detail)
        return verdict
    }

    /**
     * host' of [host] (spec §5.1 flow step 2: ASCII-folded, one trailing dot stripped, empty as none), for a trust
     * manager's 3-arg overload, which calls the platform with host' before [evaluate] runs. Apply it once, to the host as
     * given: [evaluate] normalises the host it is handed itself.
     */
    public fun hostPrime(host: String?): String? = normalisedHost(host)

    /**
     * Flow step 3b's event for [verdict] and [shadowVerdict] under the pair of [policyEpoch], enqueued on [listeners] at
     * [verdict]'s priority.
     */
    @Suppress("LongParameterList") // The event's fields.
    private fun emit(
        certificates: PlatformCertificates,
        host: String?,
        verdict: Verdict,
        shadowVerdict: Verdict?,
        enforcement: Enforcement,
        policyEpoch: Long,
        origin: EvaluationOrigin,
    ) {
        val chainSha256 = certificates.chainSha256()
        val leafSerial = certificates.leafSerial()
        val hostPrime = normalisedHost(host)
        val atMillis = clock()
        listeners.emit { sequence ->
            RevoktEvent
                .Builder()
                .sequence(sequence)
                .atMillis(atMillis)
                .policyEpoch(policyEpoch)
                .host(hostPrime)
                .chainSha256(chainSha256)
                .leafSerial(leafSerial)
                .verdict(verdict)
                .shadowVerdict(shadowVerdict)
                .enforcement(enforcement)
                .origin(origin)
                .build()
        }
    }
}

/**
 * The platform's verified chain for one handshake (spec §5.1, `android.md` "Verified chain"), the trust manager's
 * `platformTrust.verifiedChain(delegate, …, host)`: of the presented chain, or the list its 3-arg overload's flow step
 * 1 already returned; and of `path`, when it is given, a path revokt found and asks about (§4.1 "On Android"). Null
 * when the platform names no path for the delegate; a throw is a refusal. `@RevoktInternalApi`: the JVM binding's
 * plumbing.
 */
@RevoktInternalApi
public fun interface PlatformChain {
    public fun verifiedChain(
        host: String?,
        path: List<X509Certificate>?,
    ): List<X509Certificate?>?
}

/**
 * [platform] as decide calls it: each certificate's `getEncoded()`; a null, or a null encoding, is kept as a null, which
 * step 4 counts as a failed call, and a throw from `getEncoded()` is a failed call too.
 */
private fun platformPaths(platform: PlatformChain): PlatformPaths =
    PlatformPaths { host, path ->
        val certificates =
            path?.map { der ->
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            }
        platform.verifiedChain(host, certificates)?.map { it?.encoded }
    }

/**
 * One handshake's [verdict] (spec §5.1 flow step 3), the decision's [detail], which carries the counters `Verdict`
 * does not (`fallbackUsed`, `candidatesDropped`; null when the catch boundary caught a throw before a decision), and
 * the [shadowVerdict] of step 3a (null when no shadow policy is set or the shadow was skipped).
 */
@RevoktInternalApi
public class Evaluation internal constructor(
    public val verdict: Verdict,
    internal val detail: PathDetail?,
    public val shadowVerdict: Verdict? = null,
)

/**
 * A policy and its epoch, published together as one `@Volatile` reference and read once per handshake (spec §4
 * `policy`, `shadowPolicy`, §5.1 flow step 2): [policy] is null for an unset shadow policy, and every setter call
 * publishes a new pair with [epoch] one higher.
 */
@RevoktInternalApi
public class PolicyPair<out P : RevoktPolicy?>(
    public val policy: P,
    public val epoch: Long,
)

/**
 * A trust manager's presented chain, read from the platform's certificates as `decide` asks (spec §5.3): each
 * certificate's `getEncoded()` once, for step 3's sizes, then, once `decide` reads it, its parse, each kept. A null
 * element, or one whose `getEncoded()` throws an `Exception` or returns null, has no bytes: an empty encoding, so a leaf
 * is `PARSE_FAILED(STRUCTURE)` and an issuer a dropped candidate. Any other throw (an `Error` from `getEncoded()`, a
 * throw from the parser) propagates to `decide`, which drops that issuer, or, for the leaf, to the catch boundary
 * (§5.5). Not shared between threads: one per handshake.
 */
internal class PlatformCertificates(
    private val certificates: List<X509Certificate?>,
) : PresentedCertificates {
    private val encoded = arrayOfNulls<ByteArray>(certificates.size)
    private val encodedTaken = BooleanArray(certificates.size)
    private val encodedFailed = arrayOfNulls<Throwable>(certificates.size)
    private val parses = arrayOfNulls<CertificateParse>(certificates.size)

    override val size: Int get() = certificates.size

    override fun encodedSize(i: Int): Long = (encoded(i)?.size ?: 0).toLong()

    override fun bytes(i: Int): ByteArray = encoded(i)?.also { read(i) } ?: EMPTY

    override fun parse(i: Int): CertificateParse = read(i) ?: CertificateParser.parse(EMPTY)

    override fun unparsedBytes(i: Int): ByteArray = encoded(i) ?: EMPTY

    override fun wasRead(i: Int): Boolean = parses[i] != null

    /**
     * The chain hash (spec §5.1 flow step 2): SHA-256 over `u32be(length) ‖ DER` of each certificate's `getEncoded()`
     * in order, one with no bytes (or whose read throws) as empty. Only a fatal error propagates.
     */
    fun chainSha256(): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        for (i in certificates.indices) {
            val der = quietly { encoded(i) } ?: EMPTY
            digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(der.size).array())
            digest.update(der)
        }
        return digest.digest()
    }

    /** The leaf's `rawSerial` from its parse; null when there is no leaf, it does not parse, or its read throws. */
    fun leafSerial(): ByteArray? =
        if (certificates.isEmpty()) {
            null
        } else {
            quietly { (read(0) as? CertificateParse.Parsed)?.certificate?.rawSerial() }
        }

    /** [block]'s value, or null where it throws a non-fatal throwable (spec §5.5). */
    private inline fun <T> quietly(block: () -> T?): T? =
        try {
            block()
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            if (isFatal(t)) throw t
            null
        }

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

    /** Certificate [i]'s parse of its `getEncoded()`, parsed once and kept; null when it has no bytes. */
    private fun read(i: Int): CertificateParse? {
        parses[i]?.let { return it }
        val bytes = encoded(i) ?: return null
        return CertificateParser.parse(bytes).also { parses[i] = it }
    }

    private companion object {
        private val EMPTY = ByteArray(0)
    }
}

/**
 * A runtime's [evaluator] (`revokt.evaluator`) and its trust managers' [handshakes], over one engine and memo; the
 * handshakes read the policy pair from [policy] and the shadow policy from [shadow].
 */
@RevoktInternalApi
public class Evaluators internal constructor(
    evaluator: RevoktEvaluator,
    counters: LiveCounters,
    listeners: Listeners,
    clock: () -> Long,
    shadow: () -> RevoktPolicy?,
    policy: () -> PolicyPair<RevoktPolicy>,
    generation: () -> GenerationSnapshot,
) {
    public val evaluator: Evaluator = evaluator
    public val handshakes: Handshakes = Handshakes(evaluator, counters, listeners, clock, shadow, policy, generation)
}
