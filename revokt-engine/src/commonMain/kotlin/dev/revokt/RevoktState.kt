// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * The slow-changing state of one `Revokt` (spec §4 `revokt.state`), published on its lifecycle steps, at each install
 * and at each sync's end, never per handshake. An output type: a value with a private constructor and an internal
 * builder, equal by content, so a `StateFlow` of it publishes only a change.
 *
 * [warnings] (the [WarningCode] conditions) and [diagnostics] (the configuration `WARNING`s in effect) are the
 * conditions true at the publish: the session-sticky codes stay until `close()` (the warnings `SEED_UNREADABLE`,
 * `SEED_CHANNEL_MISMATCH`, `STORE_MIGRATED`, `STORE_NEWER_LAYOUT`, `STORE_UNREADABLE`, `STORE_LOCKED`; the diagnostic
 * `SEED_PAST_REJECT_THRESHOLD`), the last sync's `CAP_NEAR_LIMIT` until a sync that does not raise it, and the
 * configuration's `WARNING`s from `start()` on. Consumers match on codes, never on messages.
 */
public class RevoktState private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).
    public val lifecycle: RevoktLifecycle = requireNotNull(builder.lifecycle) { "lifecycle is not set" }

    /**
     * Whether the instance runs on `RevoktStorage.inMemory()` for the life of the process instead of its configured
     * storage (another process holds the store lock, ownership, `STORE_NEWER_LAYOUT` under `IN_MEMORY`): never retried.
     */
    public val storageFallback: Boolean = builder.storageFallback

    /** `lifecycle == STARTED` and every required dataset has a generation; true at once with none required. */
    public val ready: Boolean = builder.ready

    public val enforcement: Enforcement = requireNotNull(builder.enforcement) { "enforcement is not set" }

    /**
     * An entry for every configured or required dataset; `fromSeed` and `freshness` say where its generation came from.
     * Each `ageMillis` is frozen at the publish: compute a live age from `sourceTimestampMillis`.
     */
    public val dataStates: Map<Dataset, Finding.DataState> = builder.dataStates

    /** What the signature verifier's startup probe reported it cannot verify. */
    public val unsupportedOids: Set<String> = builder.unsupportedOids

    /**
     * Whether the signed source is failing (spec §7.1): three consecutive feed failures or more, or no verified data for
     * longer than the policy's `signedSourceFailingAfter` (`ROLLBACK_REFUSED` on every poll included).
     */
    public val signedSourceFailing: Boolean = builder.signedSourceFailing

    /**
     * While [signedSourceFailing]: the time of the last verified data it is failing since (the last verified changeset,
     * else the seed's install), null when nothing ever verified; null while it is not failing.
     */
    public val signedSourceFailingSinceMillis: Long? = builder.signedSourceFailingSinceMillis

    /** How the last sync ended; null before the first. */
    public val lastSync: SyncResult? = builder.lastSync

    /**
     * When the next scheduled sync runs, on the wall clock; null when nothing polls, before `start()`, after `close()`,
     * and when the clock threw as the sync was scheduled.
     */
    public val nextSyncAtMillis: Long? = builder.nextSyncAtMillis

    public val warnings: List<RevoktWarning> = builder.warnings

    public val diagnostics: List<PolicyDiagnostic> = builder.diagnostics

    /** A builder holding this state's values. */
    internal fun newBuilder(): Builder =
        Builder()
            .lifecycle(lifecycle)
            .storageFallback(storageFallback)
            .ready(ready)
            .enforcement(enforcement)
            .dataStates(dataStates)
            .unsupportedOids(unsupportedOids)
            .signedSourceFailing(signedSourceFailing, signedSourceFailingSinceMillis)
            .lastSync(lastSync)
            .nextSyncAtMillis(nextSyncAtMillis)
            .warnings(warnings)
            .diagnostics(diagnostics)

    /** Every field, named, in declaration order: equality, hashing and [toString] all read this one list. */
    private fun fields(): List<Pair<String, Any?>> =
        listOf(
            "lifecycle" to lifecycle,
            "storageFallback" to storageFallback,
            "ready" to ready,
            "enforcement" to enforcement,
            "dataStates" to dataStates,
            "unsupportedOids" to unsupportedOids,
            "signedSourceFailing" to signedSourceFailing,
            "signedSourceFailingSinceMillis" to signedSourceFailingSinceMillis,
            "lastSync" to lastSync,
            "nextSyncAtMillis" to nextSyncAtMillis,
            "warnings" to warnings,
            "diagnostics" to diagnostics,
        )

    override fun equals(other: Any?): Boolean = other is RevoktState && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        fields().joinToString(prefix = "RevoktState(", postfix = ")") { (name, value) -> "$name=$value" }

    /** Builds a [RevoktState] for the runtime, tests and fakes. */
    @Suppress("TooManyFunctions") // One setter per spec §4 field, plus build().
    @RevoktInternalApi
    public class Builder {
        internal var lifecycle: RevoktLifecycle? = null
            private set
        internal var storageFallback: Boolean = false
            private set
        internal var ready: Boolean = false
            private set
        internal var enforcement: Enforcement? = null
            private set
        internal var dataStates: Map<Dataset, Finding.DataState> = emptyMap()
            private set
        internal var unsupportedOids: Set<String> = emptySet()
            private set
        internal var signedSourceFailing: Boolean = false
            private set
        internal var signedSourceFailingSinceMillis: Long? = null
            private set
        internal var lastSync: SyncResult? = null
            private set
        internal var nextSyncAtMillis: Long? = null
            private set
        internal var warnings: List<RevoktWarning> = emptyList()
            private set
        internal var diagnostics: List<PolicyDiagnostic> = emptyList()
            private set

        public fun lifecycle(lifecycle: RevoktLifecycle): Builder = apply { this.lifecycle = lifecycle }

        public fun storageFallback(fallback: Boolean): Builder = apply { storageFallback = fallback }

        public fun ready(ready: Boolean): Builder = apply { this.ready = ready }

        public fun enforcement(enforcement: Enforcement): Builder = apply { this.enforcement = enforcement }

        /** Replaces the data states with a read-only copy of [states]. */
        public fun dataStates(states: Map<Dataset, Finding.DataState>): Builder =
            apply {
                dataStates =
                    buildMap { putAll(states) }
            }

        /** Replaces the unsupported OIDs with a read-only copy of [oids]. */
        public fun unsupportedOids(oids: Set<String>): Builder =
            apply {
                unsupportedOids =
                    buildSet { addAll(oids) }
            }

        /** Sets both fields: [sinceMillis] is kept only while [failing]. */
        public fun signedSourceFailing(
            failing: Boolean,
            sinceMillis: Long?,
        ): Builder =
            apply {
                signedSourceFailing = failing
                signedSourceFailingSinceMillis = sinceMillis.takeIf { failing }
            }

        public fun lastSync(result: SyncResult?): Builder = apply { lastSync = result }

        public fun nextSyncAtMillis(atMillis: Long?): Builder = apply { nextSyncAtMillis = atMillis }

        /** Replaces the warnings with a read-only copy of [warnings]. */
        public fun warnings(warnings: List<RevoktWarning>): Builder =
            apply {
                this.warnings =
                    buildList { addAll(warnings) }
            }

        /** Replaces the diagnostics with a read-only copy of [diagnostics]. */
        public fun diagnostics(diagnostics: List<PolicyDiagnostic>): Builder =
            apply {
                this.diagnostics =
                    buildList { addAll(diagnostics) }
            }

        public fun build(): RevoktState = RevoktState(this)
    }
}
