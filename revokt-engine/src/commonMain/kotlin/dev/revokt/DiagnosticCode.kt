// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

/**
 * What a [PolicyDiagnostic] is about (spec §4): one code per configuration check that `validate(enforcement)` or
 * `start()` runs. What `Revokt.Builder.build()` refuses has no code here: it throws, with a message. Runtime conditions
 * are [WarningCode]s, and why a sync stopped is its [SyncFailure]. Growable: a code may be added in a minor, so
 * give a `when` over codes an `else` branch. Persist `name`, never `ordinal`. Match on the code, never on the message.
 */
public enum class DiagnosticCode {
    /** An exemption registered on an `EVIDENCE` rule. */
    EXEMPTION_ON_EVIDENCE_RULE,

    /** `STALE` rejects and no dataset has a `rejectStaleAfter`, so the rule can never fire. */
    STALE_REJECTS_WITHOUT_THRESHOLD,

    /** An exemption on a rule whose outcome is `ALLOW`. */
    EXEMPT_ON_ALLOW,

    /** `PATH_BUDGET_EXCEEDED` allows. */
    BUDGET_ALLOWS,

    /** An `EVIDENCE` rule allowed where the preset the policy derives from rejects. */
    EVIDENCE_LOWERED_BELOW_PRESET,

    /** A required dataset's staleness entry cleared. */
    STALENESS_CLEARED_FOR_REQUIRED_DATASET,

    /** `NO_DATA` rejects, and a required dataset has no local data source (a seed): an `ERROR` under `ENFORCE`. */
    NO_DATA_REJECTS_WITHOUT_LOCAL_DATA,

    /** A CRLite source is configured, and `CRLITE` is not a required dataset, so a loss of data would be silent. */
    NO_REQUIRED_DATASETS,

    /** The in-memory store with a fetching source: a full download on every restart. */
    IN_MEMORY_STORE_WITH_FETCHING_SOURCE,

    /** A Remote Settings source, and the revocation engine does not read v3, the format Mozilla serves. */
    FORMAT_UNSUPPORTED,

    /** A required dataset with a local data source and no fetching source: it updates only when the seed does. */
    NO_FETCHING_SOURCE,

    /** `ioDispatcher` is `Dispatchers.Unconfined`, so fetches would run on the loader thread. */
    IO_DISPATCHER_UNCONFINED,

    /** `start()`: `STALE` rejects and the seed is already older than its dataset's `rejectStaleAfter`. */
    SEED_PAST_REJECT_THRESHOLD,

    /** `start()`: `NO_ISSUER` rejects and the signature verifier cannot verify a classical algorithm, key or curve. */
    UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP,

    /** `start()`: a rule whose preset row flipped from `ALLOW` to `REJECT` in this minor rejects in the policy. */
    RULE_FLIPPED_THIS_MINOR,

    /**
     * In `STARTED` under `ENFORCE`, `NO_DATA` rejects and a required dataset has no generation, is not pending, and its
     * local source was found unreadable: an `ERROR`, so the enforcement and policy setters refuse the change.
     */
    NO_DATA_AT_FLIP,

    /**
     * `NO_ISSUER` rejects on `AndroidPlatformTrust` with no `NO_ISSUER` exemption: a `WARNING` citing the §5.2 gap, where a
     * chain the walker cannot complete is `NO_ISSUER(PLATFORM_ONLY)`.
     */
    STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION,

    /**
     * No source of revocation data is configured (no seed, no Remote Settings, no CRLSet source, no bundled denylist),
     * and `NO_DATA` cannot reject for it, since nothing is required or the rule allows: no certificate is checked for
     * revocation unless the store already holds data, and nothing else says so.
     */
    NO_REVOCATION_SOURCE,

    /**
     * The policy has a [DistrustCondition], and on `AndroidPlatformTrust` a trust manager's delegate is a plain one,
     * which does not name the path it verified: a `WARNING`, since a chain revokt cannot complete there is
     * `DISTRUST_CONDITION_UNCHECKED`.
     */
    CONDITION_ON_PLAIN_DELEGATE,

    /**
     * `CT_NOT_MET`, `CT_UNVERIFIED` or `CT_LIST_UNUSABLE` rejects and no source provides `CT_LOGS`: a `WARNING`, since without the
     * log list none of the three ever fires, and no certificate is held to Certificate Transparency.
     */
    CT_REJECTS_WITHOUT_LIST,
}
