// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One verdict of a handshake or of `Revokt.evaluate` (spec §4 `RevoktEvent`, §5.1 flow step 3b), as a `RevoktListener`
 * receives it: emitted on every verdict computed under `ENFORCE` or `OBSERVE`, never by `Evaluator.evaluate`. An output type: a
 * value with a private constructor and an internal builder, equal by content; the `ByteArray` getters return copies.
 *
 * When `verdict is Verdict.Rejected`, [enforcement] is `ENFORCE` and [origin] is [EvaluationOrigin.TRUST_MANAGER], a trust
 * manager refused the chain with a `RevoktCertificateException`, which normally fails a connection. It is no exact count
 * of them: OkHttp on Android can ask again about a connection that is open, and an app can call the trust manager itself.
 * `Revokt.evaluate` returns its verdict and refuses nothing.
 *
 * **[toString] prints the [host] and the leaf's serial**, which say whom your user connects to. Do not send it, or a log
 * that holds it, where that must not go: pick the fields you need.
 */
public class RevoktEvent private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).

    /**
     * Monotonic per `Revokt`, from 1; a listener that sees a jump missed the events the ring dropped before it read them
     * (`RevoktCounters.droppedEvents`, `droppedRejectedEvents`).
     */
    public val sequence: Long = requireNotNull(builder.sequence) { "sequence is not set" }

    /** When the event was emitted, on the instance's clock. */
    public val atMillis: Long = requireNotNull(builder.atMillis) { "atMillis is not set" }

    /** The epoch of the policy the verdict was computed under: process-local, not stable across processes. */
    public val policyEpoch: Long = builder.policyEpoch

    /** The host the evaluation used, normalised (host', spec §5.1 flow step 2); null when it had none. */
    public val host: String? = builder.host

    private val chain: ByteString = requireNotNull(builder.chainSha256) { "chainSha256 is not set" }

    /** SHA-256 over each presented certificate in order as `u32be(length) ‖ DER` (spec §5.1 flow step 2), a copy. */
    public val chainSha256: ByteArray get() = chain.toByteArray()

    private val serial: ByteString? = builder.leafSerial

    /** The leaf's serial as encoded (`rawSerial`, §9.2), a copy; null when the leaf did not parse. */
    public val leafSerial: ByteArray? get() = serial?.toByteArray()

    public val verdict: Verdict = requireNotNull(builder.verdict) { "verdict is not set" }

    /** The shadow policy's verdict; null when no `shadowPolicy` is set, and when the enforced evaluation threw first. */
    public val shadowVerdict: Verdict? = builder.shadowVerdict

    /** The enforcement the evaluation read, once (spec §4 `revokt.enforcement`). */
    public val enforcement: Enforcement = requireNotNull(builder.enforcement) { "enforcement is not set" }

    /** What asked for the verdict: a trust manager, or a call of `Revokt.evaluate`. */
    public val origin: EvaluationOrigin = builder.origin

    /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "sequence" to sequence,
            "atMillis" to atMillis,
            "policyEpoch" to policyEpoch,
            "host" to host,
            "chainSha256" to chain.hex(),
            "leafSerial" to serial?.hex(),
            "verdict" to verdict,
            "shadowVerdict" to shadowVerdict,
            "enforcement" to enforcement,
            "origin" to origin,
        )

    override fun equals(other: Any?): Boolean = other is RevoktEvent && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        fields().joinToString(prefix = "RevoktEvent(", postfix = ")") { (name, value) -> "$name=$value" }

    /** Builds a [RevoktEvent] for the runtime and tests; the arrays are copied in. */
    @RevoktInternalApi
    public class Builder {
        internal var sequence: Long? = null
            private set
        internal var atMillis: Long? = null
            private set
        internal var policyEpoch: Long = 0
            private set
        internal var host: String? = null
            private set
        internal var chainSha256: ByteString? = null
            private set
        internal var leafSerial: ByteString? = null
            private set
        internal var verdict: Verdict? = null
            private set
        internal var shadowVerdict: Verdict? = null
            private set
        internal var enforcement: Enforcement? = null
            private set
        internal var origin: EvaluationOrigin = EvaluationOrigin.TRUST_MANAGER
            private set

        public fun sequence(sequence: Long): Builder = apply { this.sequence = sequence }

        public fun atMillis(atMillis: Long): Builder = apply { this.atMillis = atMillis }

        public fun policyEpoch(epoch: Long): Builder = apply { policyEpoch = epoch }

        public fun host(host: String?): Builder = apply { this.host = host }

        public fun chainSha256(sha256: ByteArray): Builder = apply { chainSha256 = sha256.toByteString() }

        public fun leafSerial(serial: ByteArray?): Builder = apply { leafSerial = serial?.toByteString() }

        public fun verdict(verdict: Verdict): Builder = apply { this.verdict = verdict }

        public fun shadowVerdict(verdict: Verdict?): Builder = apply { shadowVerdict = verdict }

        public fun enforcement(enforcement: Enforcement): Builder = apply { this.enforcement = enforcement }

        public fun origin(origin: EvaluationOrigin): Builder = apply { this.origin = origin }

        public fun build(): RevoktEvent = RevoktEvent(this)
    }
}
