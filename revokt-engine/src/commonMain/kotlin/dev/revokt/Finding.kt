// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * What an evaluation found, carried on a verdict (spec §4). Growable: a subtype may be added in a minor, so the class is
 * not sealed. A `when` used as an expression needs an `else` branch. One used as a statement may name only some
 * subtypes, and passes over the others in silence: add an `else` to see every finding. Only revokt makes subtypes. Every
 * subtype is a value type with a private constructor and an internal builder; equality is by content, and `ByteArray`
 * getters return fresh copies.
 */
public abstract class Finding private constructor() {
    /**
     * The path finding (spec §4, §5.1): the status the walk and decision steps 1 to 6 reached, the one [reason] for it,
     * the leaf-issuer keys evaluated, the reported path's anchor and where the chain came from. The walker's counters
     * and the rest of its detail are on the evaluation's one `DEBUG` log line, not here. The builder checks that
     * [reason] is set exactly when [status] is `NO_ISSUER`, `PARSE_FAILED` or `PATH_BUDGET_EXCEEDED`, and is a reason
     * of that status.
     */
    public class Path private constructor(
        builder: Builder,
    ) : Finding() {
        // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
        // fields are added (the class is growable).
        public val status: PathStatus = requireNotNull(builder.status) { "status is not set" }

        public val source: ChainSource = requireNotNull(builder.source) { "source is not set" }

        /**
         * Why the path is not `FOUND`: the reported reason, after decide's `UNSUPPORTED_ALGORITHM` label or
         * `PLATFORM_ONLY` promotion; null for `FOUND` and `NOT_WALKED`.
         */
        public val reason: PathReason? = builder.reason

        private val issuerSpkis: List<ByteString> = builder.issuerSpkiSha256s

        private val anchor: ByteString? = builder.anchorCertSha256

        init {
            val explained =
                status == PathStatus.NO_ISSUER || status == PathStatus.PARSE_FAILED ||
                    status == PathStatus.PATH_BUDGET_EXCEEDED
            require((reason != null) == explained) {
                "reason is set exactly when status is NO_ISSUER, PARSE_FAILED or PATH_BUDGET_EXCEEDED (spec §4): got " +
                    "status=$status, reason=$reason"
            }
            require(reason == null || reason.status == status) { "$reason is not a $status reason (spec §4)" }
        }

        /**
         * The SHA-256 of every distinct leaf-issuer SPKI evaluated: walker keys in candidate order, then the fallback
         * key if new; the first is the reported path's. When `Rule.MTC_UNCHECKED` fires CRLite was asked about none of
         * them, and no [Crlite] finding names one. Empty on `NO_ISSUER`, also when CRLite answered `REVOKED` under a
         * presented key: the [Crlite] finding carries that key. Fresh copies.
         */
        public val issuerSpkiSha256s: List<ByteArray> get() = issuerSpkis.map { it.toByteArray() }

        /** The SHA-256 of the reported path's anchor DER; null when the reported path is empty. A fresh copy. */
        public val anchorCertSha256: ByteArray? get() = anchor?.toByteArray()

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder =
            Builder()
                .status(status)
                .source(source)
                .reason(reason)
                .issuerSpkiSha256s(issuerSpkiSha256s)
                .anchorCertSha256(anchorCertSha256)

        /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
        private fun fields(): List<Pair<String, Any?>> =
            listOf(
                "status" to status,
                "source" to source,
                "reason" to reason,
                "issuerSpkiSha256s" to issuerSpkis,
                "anchorCertSha256" to anchor,
            )

        override fun equals(other: Any?): Boolean = other is Path && fields() == other.fields()

        override fun hashCode(): Int = fields().hashCode()

        override fun toString(): String =
            fields().joinToString(prefix = "Path(", postfix = ")") { (name, value) -> "$name=${shown(value)}" }

        /** Builds a [Finding.Path] for tests and fakes; [build] checks the invariants the constructor does. */
        @RevoktInternalApi
        public class Builder {
            internal var status: PathStatus? = null
                private set
            internal var source: ChainSource? = null
                private set
            internal var reason: PathReason? = null
                private set
            internal var issuerSpkiSha256s: List<ByteString> = emptyList()
                private set
            internal var anchorCertSha256: ByteString? = null
                private set

            public fun status(status: PathStatus): Builder = apply { this.status = status }

            public fun source(source: ChainSource): Builder = apply { this.source = source }

            public fun reason(reason: PathReason?): Builder = apply { this.reason = reason }

            /** Replaces the leaf-issuer key hashes with copies of [sha256s]. */
            public fun issuerSpkiSha256s(sha256s: List<ByteArray>): Builder =
                apply { issuerSpkiSha256s = sha256s.map { it.toByteString() } }

            public fun anchorCertSha256(sha256: ByteArray?): Builder =
                apply { anchorCertSha256 = sha256?.toByteString() }

            public fun build(): Path = Path(this)
        }
    }

    /**
     * What decision step 7 found for one leaf-issuer key (spec §4, §5.1): the engine's answer, the key it was asked
     * about and the coverage end of the generation that answered.
     */
    public class Crlite private constructor(
        builder: Builder,
    ) : Finding() {
        public val result: CrliteQueryResult = requireNotNull(builder.result) { "result is not set" }

        private val issuerSpki: ByteString? = builder.issuerSpkiSha256

        /** The end of the answering generation's coverage; null when the engine cannot tell (§3.2). */
        public val coverageEndMillis: Long? = builder.coverageEndMillis

        /** The SHA-256 of the issuer SPKI the query was for, one of `Finding.Path.issuerSpkiSha256s`, or a presented key on `NO_ISSUER`. A fresh copy. */
        public val issuerSpkiSha256: ByteArray? get() = issuerSpki?.toByteArray()

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder =
            Builder().result(result).issuerSpkiSha256(issuerSpkiSha256).coverageEndMillis(coverageEndMillis)

        override fun equals(other: Any?): Boolean =
            other is Crlite &&
                result == other.result &&
                issuerSpki == other.issuerSpki &&
                coverageEndMillis == other.coverageEndMillis

        override fun hashCode(): Int = listOf(result, issuerSpki, coverageEndMillis).hashCode()

        override fun toString(): String =
            "Crlite(result=$result, issuerSpkiSha256=${issuerSpki?.hex()}, coverageEndMillis=$coverageEndMillis)"

        /** Builds a [Finding.Crlite] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var result: CrliteQueryResult? = null
                private set
            internal var issuerSpkiSha256: ByteString? = null
                private set
            internal var coverageEndMillis: Long? = null
                private set

            public fun result(result: CrliteQueryResult): Builder = apply { this.result = result }

            public fun issuerSpkiSha256(sha256: ByteArray?): Builder =
                apply { issuerSpkiSha256 = sha256?.toByteString() }

            public fun coverageEndMillis(millis: Long?): Builder = apply { coverageEndMillis = millis }

            public fun build(): Crlite = Crlite(this)
        }
    }

    /**
     * One dataset's data as a verdict saw it (spec §4, §8 data rules): the generation it read, where that came from and
     * how old it was, and the data rules that fired for it. Every generation is Mozilla-signed (#218), so the only
     * data-quality dimension is age.
     */
    public class DataState private constructor(
        builder: Builder,
    ) : Finding() {
        // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
        // fields are added (the class is growable).
        public val dataset: Dataset = requireNotNull(builder.dataset) { "dataset is not set" }

        /**
         * The generation read, `"<changeset timestamp>/<last applied record id>"`; null when the dataset has no
         * generation.
         */
        public val generationId: String? = builder.generationId

        /** What [sourceTimestampMillis] means for this dataset and source. */
        public val freshness: Freshness? = builder.freshness

        public val fromSeed: Boolean = builder.fromSeed

        public val sourceTimestampMillis: Long? = builder.sourceTimestampMillis

        /**
         * The generation's age when the verdict was computed, `now − sourceTimestampMillis`, clamped at 0 when the
         * signed timestamp is ahead of the local clock.
         */
        public val ageMillis: Long? = builder.ageMillis

        /**
         * True until the loader's start task installs a generation for this dataset or ends: the seed step, then the first
         * sync when a fetching source is configured. `NO_DATA` never fires while it is.
         */
        public val pending: Boolean = builder.pending

        /** The seed's format, when [fromSeed]. */
        public val seedFormat: Int? = builder.seedFormat

        /** The loud flag: `ageMillis > staleAfter`. Fires no rule. */
        public val stale: Boolean = builder.stale

        /** The data rules that fired for this dataset (`NO_DATA`, `STALE`), in `Rule.PRECEDENCE` order. */
        public val firedRules: Set<Rule> = builder.firedRules

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder =
            Builder()
                .dataset(dataset)
                .generationId(generationId)
                .freshness(freshness)
                .fromSeed(fromSeed)
                .sourceTimestampMillis(sourceTimestampMillis)
                .ageMillis(ageMillis)
                .pending(pending)
                .seedFormat(seedFormat)
                .stale(stale)
                .firedRules(firedRules)

        /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
        private fun fields(): List<Pair<String, Any?>> =
            listOf(
                "dataset" to dataset,
                "generationId" to generationId,
                "freshness" to freshness,
                "fromSeed" to fromSeed,
                "sourceTimestampMillis" to sourceTimestampMillis,
                "ageMillis" to ageMillis,
                "pending" to pending,
                "seedFormat" to seedFormat,
                "stale" to stale,
                "firedRules" to firedRules,
            )

        override fun equals(other: Any?): Boolean = other is DataState && fields() == other.fields()

        override fun hashCode(): Int = fields().hashCode()

        override fun toString(): String =
            fields().joinToString(prefix = "DataState(", postfix = ")") { (name, value) -> "$name=$value" }

        /** Builds a [Finding.DataState] for tests and fakes. */
        @Suppress("TooManyFunctions") // One setter per spec §4 field, plus build().
        @RevoktInternalApi
        public class Builder {
            internal var dataset: Dataset? = null
                private set
            internal var generationId: String? = null
                private set
            internal var freshness: Freshness? = null
                private set
            internal var fromSeed: Boolean = false
                private set
            internal var sourceTimestampMillis: Long? = null
                private set
            internal var ageMillis: Long? = null
                private set
            internal var pending: Boolean = false
                private set
            internal var seedFormat: Int? = null
                private set
            internal var stale: Boolean = false
                private set
            internal var firedRules: Set<Rule> = emptySet()
                private set

            public fun dataset(dataset: Dataset): Builder = apply { this.dataset = dataset }

            public fun generationId(id: String?): Builder = apply { generationId = id }

            public fun freshness(freshness: Freshness?): Builder = apply { this.freshness = freshness }

            public fun fromSeed(fromSeed: Boolean): Builder = apply { this.fromSeed = fromSeed }

            public fun sourceTimestampMillis(millis: Long?): Builder = apply { sourceTimestampMillis = millis }

            public fun ageMillis(millis: Long?): Builder = apply { ageMillis = millis }

            public fun pending(pending: Boolean): Builder = apply { this.pending = pending }

            public fun seedFormat(format: Int?): Builder = apply { seedFormat = format }

            public fun stale(stale: Boolean): Builder = apply { this.stale = stale }

            /** Replaces the fired rules with a read-only copy of [rules], in `Rule.PRECEDENCE` order. */
            public fun firedRules(rules: Set<Rule>): Builder =
                apply { firedRules = buildSet { Rule.PRECEDENCE.filterTo(this) { it in rules } } }

            public fun build(): DataState = DataState(this)
        }
    }

    /**
     * One certificate the policy's [DistrustCondition] distrusts (spec §4.1 "On a path"), in the order found: by path,
     * then leaf to terminal. One on a path other than `Verdict.path` fires no rule.
     */
    public class DistrustedCertificate private constructor(
        builder: Builder,
    ) : Finding() {
        private val cert: ByteString = requireNotNull(builder.certSha256) { "certSha256 is not set" }

        /** The algorithm of the certificate's key; `EC_UNNAMED` for a curve it does not name, null when it cannot be read. */
        public val key: KeyAlgorithm? = builder.key

        /** True for every certificate on the path but the first. */
        public val isIssuer: Boolean = builder.isIssuer

        /** Whether it is distrusted on `Verdict.path`: the answer can depend on a path's root. */
        public val onReportedPath: Boolean = builder.onReportedPath

        /**
         * Whether revokt could not tell something the condition asks, tried every value it can have, and one of them would
         * have spared the certificate: which curve, for example, or whether the platform ships the root.
         */
        public val restedOnUnknown: Boolean = builder.restedOnUnknown

        /** The SHA-256 of the certificate's DER. A fresh copy. */
        public val certSha256: ByteArray get() = cert.toByteArray()

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder =
            Builder()
                .certSha256(certSha256)
                .key(key)
                .isIssuer(isIssuer)
                .onReportedPath(onReportedPath)
                .restedOnUnknown(restedOnUnknown)

        /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
        private fun fields(): List<Pair<String, Any?>> =
            listOf(
                "certSha256" to cert,
                "key" to key,
                "isIssuer" to isIssuer,
                "onReportedPath" to onReportedPath,
                "restedOnUnknown" to restedOnUnknown,
            )

        override fun equals(other: Any?): Boolean = other is DistrustedCertificate && fields() == other.fields()

        override fun hashCode(): Int = fields().hashCode()

        override fun toString(): String =
            fields().joinToString(prefix = "DistrustedCertificate(", postfix = ")") { (name, value) ->
                "$name=${shown(value)}"
            }

        /** Builds a [Finding.DistrustedCertificate] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var certSha256: ByteString? = null
                private set
            internal var key: KeyAlgorithm? = null
                private set
            internal var isIssuer: Boolean = false
                private set
            internal var onReportedPath: Boolean = false
                private set
            internal var restedOnUnknown: Boolean = false
                private set

            /** Sets a copy of [sha256]. */
            public fun certSha256(sha256: ByteArray): Builder = apply { certSha256 = sha256.toByteString() }

            public fun key(key: KeyAlgorithm?): Builder = apply { this.key = key }

            public fun isIssuer(isIssuer: Boolean): Builder = apply { this.isIssuer = isIssuer }

            public fun onReportedPath(onReportedPath: Boolean): Builder = apply { this.onReportedPath = onReportedPath }

            public fun restedOnUnknown(rested: Boolean): Builder = apply { restedOnUnknown = rested }

            public fun build(): DistrustedCertificate = DistrustedCertificate(this)
        }
    }

    /**
     * One hit of the L1/L2 path layer (spec §4, onecrl.md §4): one per (rule, certificate, record), ordered by path in
     * the order found, then leaf to terminal, then by rule precedence. A root past its distrust date (§4.2) is one too,
     * after those of L1 and L2. A hit on a path other than `Verdict.path` fires
     * no rule by itself. On a `NO_ISSUER` or `PARSE_FAILED` verdict with no path, or a `PATH_BUDGET_EXCEEDED` one whose
     * leaf the parser rejects, the presented certificates are tested instead, then the anchors that issued one: each
     * hit fires its rule with [onReportedPath] false.
     */
    public class PathHit private constructor(
        builder: Builder,
    ) : Finding() {
        // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
        // fields are added (the class is growable).

        /** The path-level evidence rule the hit is for: `DENYLIST`, `ONECRL`, `CRLSET` or `DISTRUST_AFTER`. */
        public val rule: Rule = requireNotNull(builder.rule) { "rule is not set" }

        /** The dataset whose generation hit. */
        public val dataset: Dataset = requireNotNull(builder.dataset) { "dataset is not set" }

        private val cert: ByteString = requireNotNull(builder.certSha256) { "certSha256 is not set" }

        /** Whether this hit was made on `Verdict.path`: a CRLSet serial hit also depends on the path's parent key. */
        public val onReportedPath: Boolean = builder.onReportedPath

        /**
         * The record that hit: the OneCRL record's `id`, the part of the CRLSet that matched (crlset.md), null for the
         * denylist and for `DISTRUST_AFTER`.
         */
        public val recordId: String? = builder.recordId

        /** The SHA-256 of the certificate's DER. A fresh copy. */
        public val certSha256: ByteArray get() = cert.toByteArray()

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder =
            Builder()
                .rule(rule)
                .dataset(dataset)
                .certSha256(certSha256)
                .onReportedPath(onReportedPath)
                .recordId(recordId)

        /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
        private fun fields(): List<Pair<String, Any?>> =
            listOf(
                "rule" to rule,
                "dataset" to dataset,
                "certSha256" to cert,
                "onReportedPath" to onReportedPath,
                "recordId" to recordId,
            )

        override fun equals(other: Any?): Boolean = other is PathHit && fields() == other.fields()

        override fun hashCode(): Int = fields().hashCode()

        override fun toString(): String =
            fields().joinToString(prefix = "PathHit(", postfix = ")") { (name, value) -> "$name=${shown(value)}" }

        /** Builds a [Finding.PathHit] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var rule: Rule? = null
                private set
            internal var dataset: Dataset? = null
                private set
            internal var certSha256: ByteString? = null
                private set
            internal var onReportedPath: Boolean = false
                private set
            internal var recordId: String? = null
                private set

            public fun rule(rule: Rule): Builder = apply { this.rule = rule }

            public fun dataset(dataset: Dataset): Builder = apply { this.dataset = dataset }

            /** Sets a copy of [sha256]. */
            public fun certSha256(sha256: ByteArray): Builder = apply { certSha256 = sha256.toByteString() }

            public fun onReportedPath(onReportedPath: Boolean): Builder = apply { this.onReportedPath = onReportedPath }

            public fun recordId(id: String?): Builder = apply { recordId = id }

            public fun build(): PathHit = PathHit(this)
        }
    }

    /**
     * What the Certificate Transparency check found for `Verdict.path` (spec §5.7 "The decision"). Absent when it did not
     * run: with no path, on one in date that ends at an anchor the user or the app added, for a Merkle Tree Certificate,
     * with no source of the log list, and while the first list is still being fetched. A path through an expired or not yet
     * valid certificate is judged whatever anchor it ends at.
     */
    public class Ct private constructor(
        builder: Builder,
    ) : Finding() {
        public val status: CtStatus = requireNotNull(builder.status) { "status is not set" }

        /** Why SCTs that could count were not judged, whatever the [status]; empty when all were. */
        public val unjudged: Set<CtUnjudged> = builder.unjudged

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().status(status).unjudged(unjudged)

        override fun equals(other: Any?): Boolean = other is Ct && status == other.status && unjudged == other.unjudged

        override fun hashCode(): Int = listOf(status, unjudged).hashCode()

        override fun toString(): String = "Ct(status=$status, unjudged=$unjudged)"

        /** Builds a [Finding.Ct] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var status: CtStatus? = null
                private set
            internal var unjudged: Set<CtUnjudged> = emptySet()
                private set

            public fun status(status: CtStatus): Builder = apply { this.status = status }

            /** Sets a copy of [reasons], in declaration order. */
            public fun unjudged(reasons: Set<CtUnjudged>): Builder =
                apply { unjudged = buildSet { CtUnjudged.entries.filterTo(this) { it in reasons } } }

            public fun build(): Ct = Ct(this)
        }
    }

    /**
     * An algorithm OID a layer could not verify (spec §4, §5.1): the walk emits one per OID it met, on every outcome,
     * with [outcomeDepended] true exactly when the path is `NO_ISSUER` with reason `UNSUPPORTED_ALGORITHM`. The Certificate
     * Transparency check emits one when the verifier does not support a log's signatures, true exactly when its status is
     * `SCT_NOT_JUDGED` (§5.7).
     */
    public class UnsupportedAlgorithm private constructor(
        builder: Builder,
    ) : Finding() {
        /** The dotted OID. */
        public val oid: String = requireNotNull(builder.oid) { "oid is not set" }

        /** The layer that met it. */
        public val where: Layer = requireNotNull(builder.where) { "where is not set" }

        public val outcomeDepended: Boolean = builder.outcomeDepended

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().oid(oid).where(where).outcomeDepended(outcomeDepended)

        override fun equals(other: Any?): Boolean =
            other is UnsupportedAlgorithm &&
                oid == other.oid &&
                where == other.where &&
                outcomeDepended == other.outcomeDepended

        override fun hashCode(): Int = listOf(oid, where, outcomeDepended).hashCode()

        override fun toString(): String =
            "UnsupportedAlgorithm(oid=$oid, where=$where, outcomeDepended=$outcomeDepended)"

        /** Builds a [Finding.UnsupportedAlgorithm] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var oid: String? = null
                private set
            internal var where: Layer? = null
                private set
            internal var outcomeDepended: Boolean = false
                private set

            public fun oid(oid: String): Builder = apply { this.oid = oid }

            public fun where(layer: Layer): Builder = apply { where = layer }

            public fun outcomeDepended(depended: Boolean): Builder = apply { outcomeDepended = depended }

            public fun build(): UnsupportedAlgorithm = UnsupportedAlgorithm(this)
        }
    }

    /**
     * A verifier or algorithm failure (spec §3 "Verifier contract", §4): one the walk recorded, whose link counts as
     * `INVALID` (§5.1), one met while a rule asked for the root of a path the platform or the caller named, which is then
     * not known (§4.2), or one of the Certificate Transparency check, whose SCT is not judged (§5.7). Never the PKIX fallback, which is [FallbackNotUsed].
     */
    public class VerifierError private constructor(
        builder: Builder,
    ) : Finding() {
        /** The dotted OID of the signature algorithm whose verification failed. */
        public val oid: String = requireNotNull(builder.oid) { "oid is not set" }

        public val message: String = requireNotNull(builder.message) { "message is not set" }

        /** The layer whose verification failed: `PATH` or `CT`. */
        public val where: Layer = builder.where

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().oid(oid).message(message).where(where)

        override fun equals(other: Any?): Boolean =
            other is VerifierError && oid == other.oid && message == other.message && where == other.where

        override fun hashCode(): Int = listOf(oid, message, where).hashCode()

        override fun toString(): String = "VerifierError(oid=$oid, message=$message, where=$where)"

        /** Builds a [Finding.VerifierError] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var oid: String? = null
                private set
            internal var message: String? = null
                private set
            internal var where: Layer = Layer.PATH
                private set

            public fun oid(oid: String): Builder = apply { this.oid = oid }

            public fun message(message: String): Builder = apply { this.message = message }

            /** `PATH` when not set. */
            public fun where(layer: Layer): Builder = apply { where = layer }

            public fun build(): VerifierError = VerifierError(this)
        }

        internal companion object {
            /**
             * A verifier throw as the walk records it (spec §5.1 decision list): [oid] is the child's own TBS signature
             * OID, `""` when that `AlgorithmIdentifier` does not decode (`Cert.tbsSigOid`). Or as another layer does, [where].
             */
            fun of(
                oid: String,
                message: String,
                where: Layer = Layer.PATH,
            ): VerifierError =
                Builder()
                    .oid(oid)
                    .message(message)
                    .where(where)
                    .build()
        }
    }

    /**
     * Decision step 6 evaluated no PKIX fallback path (spec §4, §5.1): exactly one when the step-5 walk ended `NotFound`
     * or `Budget` and no fallback path was evaluated. "Not used" rather than "not run": a [FallbackReason.FAILED]
     * fallback did run.
     */
    public class FallbackNotUsed private constructor(
        builder: Builder,
    ) : Finding() {
        public val reason: FallbackReason = requireNotNull(builder.reason) { "reason is not set" }

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().reason(reason)

        override fun equals(other: Any?): Boolean = other is FallbackNotUsed && reason == other.reason

        override fun hashCode(): Int = reason.hashCode()

        override fun toString(): String = "FallbackNotUsed(reason=$reason)"

        /** Builds a [Finding.FallbackNotUsed] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var reason: FallbackReason? = null
                private set

            public fun reason(reason: FallbackReason): Builder = apply { this.reason = reason }

            public fun build(): FallbackNotUsed = FallbackNotUsed(this)
        }
    }

    /**
     * A presented certificate whose outer signature AlgorithmIdentifier differs from its TBS one after NULL/absent
     * normalisation (spec §5.1): once per such certificate, computed at parse time.
     */
    public class AlgorithmIdMismatch private constructor(
        builder: Builder,
    ) : Finding() {
        /** The certificate's index in the presented chain, the leaf at 0. */
        public val certIndex: Int = requireNotNull(builder.certIndex) { "certIndex is not set" }

        init {
            require(certIndex >= 0) { "certIndex is an index into the presented chain, got $certIndex" }
        }

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().certIndex(certIndex)

        override fun equals(other: Any?): Boolean = other is AlgorithmIdMismatch && certIndex == other.certIndex

        override fun hashCode(): Int = certIndex

        override fun toString(): String = "AlgorithmIdMismatch(certIndex=$certIndex)"

        /** Builds a [Finding.AlgorithmIdMismatch] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var certIndex: Int? = null
                private set

            public fun certIndex(index: Int): Builder = apply { certIndex = index }

            public fun build(): AlgorithmIdMismatch = AlgorithmIdMismatch(this)
        }
    }

    /**
     * Why `ENGINE_ERROR` fired (spec §4, §5.5): one per producer occurrence. The builder checks that an
     * [EngineErrorProducer.ENGINE] error names its engine: [engineName] is the engine's `RevocationEngine.name` (§3.2),
     * so never null there.
     */
    public class EngineError private constructor(
        builder: Builder,
    ) : Finding() {
        public val message: String = requireNotNull(builder.message) { "message is not set" }

        public val producer: EngineErrorProducer = requireNotNull(builder.producer) { "producer is not set" }

        /** The engine's `RevocationEngine.name` when [producer] is `ENGINE`: `"kotlin"` and `"upki"` for the shipped two. */
        public val engineName: String? = builder.engineName

        init {
            require(producer != EngineErrorProducer.ENGINE || engineName != null) {
                "engineName is set whenever producer is ENGINE (spec §4)"
            }
        }

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().message(message).producer(producer).engineName(engineName)

        override fun equals(other: Any?): Boolean =
            other is EngineError &&
                message == other.message &&
                producer == other.producer &&
                engineName == other.engineName

        override fun hashCode(): Int = listOf(message, producer, engineName).hashCode()

        override fun toString(): String = "EngineError(message=$message, producer=$producer, engineName=$engineName)"

        /** Builds a [Finding.EngineError] for tests and fakes; [build] checks the invariant the constructor does. */
        @RevoktInternalApi
        public class Builder {
            internal var message: String? = null
                private set
            internal var producer: EngineErrorProducer? = null
                private set
            internal var engineName: String? = null
                private set

            public fun message(message: String): Builder = apply { this.message = message }

            public fun producer(producer: EngineErrorProducer): Builder = apply { this.producer = producer }

            public fun engineName(name: String?): Builder = apply { engineName = name }

            public fun build(): EngineError = EngineError(this)
        }
    }

    /** A fired `REJECT` rule an exemption lifted (spec §4, §8 exemptions): one per exempted rule. */
    public class Exempted private constructor(
        builder: Builder,
    ) : Finding() {
        public val rule: Rule = requireNotNull(builder.rule) { "rule is not set" }

        /** A builder holding this finding's values. */
        internal fun newBuilder(): Builder = Builder().rule(rule)

        override fun equals(other: Any?): Boolean = other is Exempted && rule == other.rule

        override fun hashCode(): Int = rule.hashCode()

        override fun toString(): String = "Exempted(rule=$rule)"

        /** Builds a [Finding.Exempted] for tests and fakes. */
        @RevoktInternalApi
        public class Builder {
            internal var rule: Rule? = null
                private set

            public fun rule(rule: Rule): Builder = apply { this.rule = rule }

            public fun build(): Exempted = Exempted(this)
        }
    }
}

/** A field value as [Finding] subtypes print it: hashes in hex. */
private fun shown(value: Any?): Any? =
    when (value) {
        is ByteString -> value.hex()
        is List<*> -> value.map(::shown)
        else -> value
    }
