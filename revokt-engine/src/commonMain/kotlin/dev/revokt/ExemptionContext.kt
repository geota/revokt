// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * What an [Exemption] is asked about (spec §4, §8 exemptions): one fired, exemptable `REJECT` rule and the facts of the
 * evaluation that fired it. An output type, growable: new evidence lands as new
 * nullable properties. A value with a private constructor and an internal builder; equality is by content.
 */
public class ExemptionContext private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).
    public val rule: Rule = requireNotNull(builder.rule) { "rule is not set" }

    /** The presented chain; the caller's path on an evaluation of a `verifiedPath`. */
    public val chain: PresentedChain = requireNotNull(builder.chain) { "chain is not set" }

    /**
     * The verdict's path finding; for an empty reported path its `anchorSha256` is null, and also, for an L1/L2 [rule],
     * [Rule.POLICY], [Rule.DISTRUST], [Rule.DISTRUST_UNCHECKED] or a Certificate Transparency one, when the reported path runs through an expired or not
     * yet valid certificate, since it is not the platform's. For the two rules of the distrust dates it is null too when the platform was asked about
     * the path and did not accept it, or when its last certificate is not known to be the root (spec §4.2 "Exemptions"). A custom
     * predicate that matches a missing anchor matches in these cases too.
     */
    public val path: Finding.Path = requireNotNull(builder.path) { "path is not set" }

    /**
     * The host as host' (§5.1 flow step 2: ASCII lowercased, one trailing dot stripped); null when the call carried
     * none, or when it was empty once normalised.
     */
    public val host: String? = builder.host

    public val nowMillis: Long = requireNotNull(builder.nowMillis) { "nowMillis is not set" }

    /** The verdict's data states: an entry for every required and every consulted dataset. */
    public val dataStates: Map<Dataset, Finding.DataState> = builder.dataStates

    /**
     * Whether the last certificate of [path] is known to be the root it ends at (spec §4.2 "A full test"), for a [CompiledExemption]. It can
     * verify a signature, so it is worked out when asked. No property, and no part of equality: it is false where nobody said.
     */
    internal val rootPlaced: () -> Boolean = builder.rootPlaced

    /** A builder holding this context's values. */
    internal fun newBuilder(): Builder =
        Builder()
            .rule(rule)
            .chain(chain)
            .path(path)
            .primedHost(host)
            .nowMillis(nowMillis)
            .dataStates(dataStates)
            .rootPlaced(rootPlaced)

    /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "rule" to rule,
            "chain" to chain,
            "path" to path,
            "host" to host,
            "nowMillis" to nowMillis,
            "dataStates" to dataStates,
        )

    override fun equals(other: Any?): Boolean = other is ExemptionContext && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        fields().joinToString(prefix = "ExemptionContext(", postfix = ")") { (name, value) -> "$name=$value" }

    /** Builds an [ExemptionContext]; the evaluator's and in-module tests'. */
    @RevoktInternalApi
    public class Builder {
        internal var rule: Rule? = null
            private set
        internal var chain: PresentedChain? = null
            private set
        internal var path: Finding.Path? = null
            private set
        internal var host: String? = null
            private set
        internal var nowMillis: Long? = null
            private set
        internal var dataStates: Map<Dataset, Finding.DataState> = emptyMap()
            private set
        internal var rootPlaced: () -> Boolean = { false }
            private set

        public fun rule(rule: Rule): Builder = apply { this.rule = rule }

        public fun chain(chain: PresentedChain): Builder = apply { this.chain = chain }

        public fun path(path: Finding.Path): Builder = apply { this.path = path }

        /** The host as the call carried it; stored as host' (an empty one as null). Pass it once, not normalised. */
        public fun host(host: String?): Builder = apply { this.host = normalisedHost(host) }

        /** A host that is already host', kept as it is: [hostPrime] strips one dot, so applying it twice would differ. */
        internal fun primedHost(host: String?): Builder = apply { this.host = host }

        public fun nowMillis(millis: Long): Builder = apply { nowMillis = millis }

        /** Replaces the data states with a read-only copy of [dataStates]. */
        public fun dataStates(dataStates: Map<Dataset, Finding.DataState>): Builder =
            apply { this.dataStates = buildMap { putAll(dataStates) } }

        /** Whether the path's last certificate is known to be its root; asked only when a [CompiledExemption] needs it. */
        public fun rootPlaced(placed: () -> Boolean): Builder = apply { rootPlaced = placed }

        public fun build(): ExemptionContext = ExemptionContext(this)
    }
}
