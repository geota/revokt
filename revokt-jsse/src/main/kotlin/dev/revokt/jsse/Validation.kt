// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.FilterFormat
import dev.revokt.Outcome
import dev.revokt.PolicyDiagnostic
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.RevoktWarning
import dev.revokt.Rule
import dev.revokt.Severity
import dev.revokt.WarningCode
import dev.revokt.engine.runtime.seedArchiveUnreadable
import dev.revokt.policyDiagnostic
import dev.revokt.validatePolicy
import kotlinx.coroutines.Dispatchers
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/**
 * `Revokt.validate(enforcement)` (spec §4) for [policy], the published one or the one a setter would publish: the
 * configuration-dependent V diagnostics, in the order §4 lists them, then `NO_DATA_AT_FLIP` from [started], the state
 * of a `STARTED` instance (null outside `STARTED`, where it is never emitted), then the policy's own (revokt-engine's
 * `validatePolicy`), then `IO_DISPATCHER_UNCONFINED`. A per-dataset code lists its datasets in declaration order. Only
 * `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`, `FORMAT_UNSUPPORTED`, `NO_DATA_AT_FLIP` and `EVIDENCE_LOWERED_BELOW_PRESET` can
 * be an `ERROR`, and only under `ENFORCE`, so under `OFF` and `OBSERVE` every one is a `WARNING`.
 */
internal fun validateConfiguration(
    config: RevoktConfig,
    policy: RevoktPolicy,
    enforcement: Enforcement,
    started: RevoktState?,
): List<PolicyDiagnostic> {
    val localSources = requiredDatasets(policy).filter(config::hasLocalSource).toSet()
    return noDataRejectsWithoutLocalData(localSources, policy, enforcement) +
        noRequiredDatasets(config, policy) +
        noRevocationSource(config, policy) +
        inMemoryStoreWithFetchingSource(config) +
        formatUnsupported(config, enforcement) +
        noFetchingSource(config, localSources) +
        noDataAtFlip(policy, enforcement, started, config.runtime.seedArchiveUnreadable()) +
        strictOnAndroid(config, policy) +
        conditionOnPlainDelegate(config, policy) +
        ctRejectsWithoutList(config, policy) +
        validatePolicy(policy, enforcement) +
        ioDispatcherUnconfined(config)
}

/**
 * A shadow policy's diagnostics (spec §4 `shadowPolicy`: validated under `OBSERVE` semantics, so every one is a
 * `WARNING`): the V codes that depend on the policy, with [policy] in the configuration's policy's place, in
 * [validateConfiguration]'s order. The codes of the configuration alone (`IN_MEMORY_STORE_WITH_FETCHING_SOURCE`,
 * `FORMAT_UNSUPPORTED`, `IO_DISPATCHER_UNCONFINED`) are not the shadow's, and are left out.
 */
internal fun validateShadow(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> {
    val localSources = requiredDatasets(policy).filter(config::hasLocalSource).toSet()
    return noDataRejectsWithoutLocalData(localSources, policy, Enforcement.OBSERVE) +
        noRequiredDatasets(config, policy) +
        noRevocationSource(config, policy) +
        noFetchingSource(config, localSources) +
        strictOnAndroid(config, policy) +
        conditionOnPlainDelegate(config, policy) +
        ctRejectsWithoutList(config, policy) +
        validatePolicy(policy, Enforcement.OBSERVE)
}

private fun requiredDatasets(policy: RevoktPolicy): List<Dataset> =
    Dataset.entries.filter { it in policy.requiredDatasets }

/** `ERROR` under `ENFORCE`, else `WARNING`: under `OFF` every V code is a `WARNING` (spec §4). */
private fun Enforcement.errorWhenEnforced(): Severity =
    when (this) {
        Enforcement.ENFORCE -> Severity.ERROR
        else -> Severity.WARNING
    }

/**
 * `NO_DATA` rejects and a required dataset has no local source: until a first fetch lands, every handshake
 * rejects unless an exemption applies.
 */
private fun noDataRejectsWithoutLocalData(
    localSources: Set<Dataset>,
    policy: RevoktPolicy,
    enforcement: Enforcement,
): List<PolicyDiagnostic> =
    if (policy.outcome(Rule.NO_DATA) != Outcome.REJECT) {
        emptyList()
    } else {
        requiredDatasets(policy).filterNot { it in localSources }.map { dataset ->
            diagnostic(
                DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA,
                enforcement.errorWhenEnforced(),
                dataset,
                "NO_DATA rejects and required dataset $dataset has no local data source, so every " +
                    "handshake is rejected until data arrives, unless an exemption applies: add its local artifact, " +
                    "or allow NO_DATA",
            )
        }
    }

/**
 * `NO_DATA_AT_FLIP` (spec §4, the one state-dependent V code): under `ENFORCE` in `STARTED` ([started]), with `NO_DATA`
 * rejecting, an `ERROR` per required dataset that has no generation, is no longer pending, and whose local source the
 * start task found unreadable (`SEED_UNREADABLE` for it, or `STORE_UNREADABLE`): every handshake would be rejected. While
 * the dataset is pending the flip is accepted, since the start task may still install data.
 */
private fun noDataAtFlip(
    policy: RevoktPolicy,
    enforcement: Enforcement,
    started: RevoktState?,
    archiveFault: Boolean,
): List<PolicyDiagnostic> {
    if (started == null || enforcement != Enforcement.ENFORCE || policy.outcome(Rule.NO_DATA) != Outcome.REJECT) {
        return emptyList()
    }
    return requiredDatasets(policy)
        .filter { dataset ->
            val data = started.dataStates[dataset]
            data != null &&
                data.generationId == null &&
                !data.pending &&
                started.warnings.any { it.unreadableSourceOf(dataset, archiveFault) }
        }.map { dataset ->
            diagnostic(
                DiagnosticCode.NO_DATA_AT_FLIP,
                Severity.ERROR,
                dataset,
                "NO_DATA rejects and required dataset $dataset has no data: the start task found its local source " +
                    "unreadable, so every handshake would be rejected; fix the source and restart, allow NO_DATA, " +
                    "or stay in OBSERVE",
            )
        }
}

/**
 * `STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION` (spec §4, §5.2): on `AndroidPlatformTrust`, a policy that rejects
 * `NO_ISSUER` with no exemption registered on it, a `WARNING` under every enforcement. A chain the walker cannot complete
 * there (an omitted intermediate the platform completes, a cross-certificate it caches) is `NO_ISSUER(PLATFORM_ONLY)`
 * until M2's preload, and that policy rejects it.
 */
private fun strictOnAndroid(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> =
    if (
        AndroidRuntime.isAndroidPlatformTrust(config.platformTrust) &&
        policy.outcome(Rule.NO_ISSUER) == Outcome.REJECT &&
        policy.exemption(Rule.NO_ISSUER) == null
    ) {
        listOf(
            diagnostic(
                DiagnosticCode.STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION,
                Severity.WARNING,
                null,
                "NO_ISSUER rejects on AndroidPlatformTrust with no NO_ISSUER exemption: a chain whose intermediate " +
                    "the platform completes and revokt cannot (spec §5.2) is NO_ISSUER(PLATFORM_ONLY) and is " +
                    "rejected; exempt NO_ISSUER for the hosts that need it (hostSuffixIn(…) and platformOnly(), §8)",
            ),
        )
    } else {
        emptyList()
    }

/**
 * `CONDITION_ON_PLAIN_DELEGATE` (spec §4, android.md): on `AndroidPlatformTrust`, a policy with a distrust condition
 * while the delegate of a live trust manager is plain, a `WARNING` under every enforcement.
 */
private fun conditionOnPlainDelegate(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> {
    val applies = policy.distrustCondition != null && AndroidRuntime.isAndroidPlatformTrust(config.platformTrust)
    val delegates = if (applies) config.trustManagers.livePublished().map { it.platformDelegate } else emptyList()
    val plain = delegates.firstOrNull { !namesItsPath(it) }
    return listOfNotNull(
        plain?.let {
            diagnostic(
                DiagnosticCode.CONDITION_ON_PLAIN_DELEGATE,
                Severity.WARNING,
                null,
                "the policy has a distrust condition, and the delegate ${it.javaClass.name} does not name the path " +
                    "it verified: a chain whose intermediate the platform completes and revokt cannot is " +
                    "DISTRUST_CONDITION_UNCHECKED, which rejects (spec §4.1); use the platform's own trust manager, " +
                    "or one with the 3-argument checkServerTrusted",
            )
        },
    )
}

private val CT_RULES = listOf(Rule.CT_NOT_MET, Rule.CT_UNVERIFIED, Rule.CT_LIST_UNUSABLE)

/**
 * `CT_REJECTS_WITHOUT_LIST` (spec §4, §5.7): a CT rule rejects and no source provides the log list, so none of them can
 * ever fire: a `WARNING` under every enforcement.
 */
private fun ctRejectsWithoutList(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> {
    val rejecting = CT_RULES.filter { policy.outcome(it) == Outcome.REJECT }
    return if (rejecting.isEmpty() || config.hasFetchingSource(Dataset.CT_LOGS)) {
        emptyList()
    } else {
        listOf(
            diagnostic(
                DiagnosticCode.CT_REJECTS_WITHOUT_LIST,
                Severity.WARNING,
                Dataset.CT_LOGS,
                "${rejecting.joinToString()} rejects and no source provides the Certificate Transparency log list, " +
                    "so nothing is held to it: add remoteSettings(MozillaRemoteSettings.DEFAULT), or derive the " +
                    "policy from RevoktPolicy.DEFAULT, which allows these rules",
            ),
        )
    }
}

/** Whether [delegate] has the public 3-argument `checkServerTrusted` that `X509TrustManagerExtensions` looks for. */
private fun namesItsPath(delegate: X509TrustManager): Boolean =
    delegate.javaClass.methods.any { m ->
        m.name == "checkServerTrusted" &&
            m.parameterTypes.contentEquals(
                arrayOf(Array<X509Certificate>::class.java, String::class.java, String::class.java),
            )
    }

/**
 * Whether this warning is the start task's finding that [dataset]'s local source is unreadable. A fault of the seed's
 * whole archive is reported once, as `CRLITE`'s (onecrl.md §2), so for `ONECRL`, whose local source is that seed's
 * part, `CRLITE`'s `SEED_UNREADABLE` counts too when [archiveFault] says a seed load of this session ended on one; a
 * `CRLITE` part's own fault never does (B174).
 */
internal fun RevoktWarning.unreadableSourceOf(
    dataset: Dataset,
    archiveFault: Boolean,
): Boolean =
    code == WarningCode.STORE_UNREADABLE ||
        (
            code == WarningCode.SEED_UNREADABLE &&
                (
                    this.dataset == dataset ||
                        (dataset == Dataset.ONECRL && this.dataset == Dataset.CRLITE && archiveFault)
                )
        )

/** A CRLite source without `CRLITE` among the required datasets: a loss of data would be silent. */
private fun noRequiredDatasets(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> =
    if (config.hasCrliteSource && Dataset.CRLITE !in policy.requiredDatasets) {
        listOf(
            diagnostic(
                DiagnosticCode.NO_REQUIRED_DATASETS,
                Severity.WARNING,
                Dataset.CRLITE,
                "a CRLite source is configured, but CRLITE is not a required dataset, so a loss of data would be silent",
            ),
        )
    } else {
        emptyList()
    }

/**
 * No dataset that lists revoked or distrusted certificates has a source, and `NO_DATA` cannot reject for it: nothing is
 * required, or the rule allows. Unless the store already holds data from an earlier run, which is not read here, no
 * certificate is then checked for revocation. Where `NO_DATA` does reject, `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` says so.
 */
private fun noRevocationSource(
    config: RevoktConfig,
    policy: RevoktPolicy,
): List<PolicyDiagnostic> {
    val noDataRejects = policy.outcome(Rule.NO_DATA) == Outcome.REJECT && policy.requiredDatasets.isNotEmpty()
    return if (noDataRejects || config.hasRevocationSource) {
        emptyList()
    } else {
        listOf(
            diagnostic(
                DiagnosticCode.NO_REVOCATION_SOURCE,
                Severity.WARNING,
                null,
                "no source of revocation data is configured, so no certificate is checked for revocation unless the " +
                    "store already holds data: add a seed or remoteSettings(MozillaRemoteSettings.DEFAULT)",
            ),
        )
    }
}

/** The in-memory store with a fetching source: a full download on every restart, and no crash recovery. */
private fun inMemoryStoreWithFetchingSource(config: RevoktConfig): List<PolicyDiagnostic> =
    if (config.inMemoryStore && Dataset.entries.any(config::hasFetchingSource)) {
        listOf(
            diagnostic(
                DiagnosticCode.IN_MEMORY_STORE_WITH_FETCHING_SOURCE,
                Severity.WARNING,
                null,
                "the store is in memory and a fetching source is configured: every restart downloads the data again, " +
                    "with no crash recovery; set storage = JvmStorage.directory(…) to keep it",
            ),
        )
    } else {
        emptyList()
    }

/** A Remote Settings source while the engine does not read v3, the format Mozilla serves (spec §3.2). */
private fun formatUnsupported(
    config: RevoktConfig,
    enforcement: Enforcement,
): List<PolicyDiagnostic> =
    if (config.remoteSettings != null && FilterFormat.V3 !in config.engineFormats) {
        listOf(
            diagnostic(
                DiagnosticCode.FORMAT_UNSUPPORTED,
                enforcement.errorWhenEnforced(),
                Dataset.CRLITE,
                "the Remote Settings source serves V3 filters, and engine ${config.engineName} reads only " +
                    "${config.engineFormats}, so every sync would fail",
            ),
        )
    } else {
        emptyList()
    }

/** A required dataset with a local source and no fetching source: it updates only through the seed re-check. */
private fun noFetchingSource(
    config: RevoktConfig,
    localSources: Set<Dataset>,
): List<PolicyDiagnostic> =
    localSources
        .filterNot(config::hasFetchingSource)
        .map { dataset ->
            diagnostic(
                DiagnosticCode.NO_FETCHING_SOURCE,
                Severity.WARNING,
                dataset,
                if (dataset == Dataset.DENYLIST || dataset == Dataset.DISTRUST_AFTER) {
                    "required dataset $dataset has a bundled file and no fetching source, so its data changes " +
                        "only when the artifact is replaced and the instance restarted"
                } else {
                    "required dataset $dataset has a seed and no fetching source, so its data changes only " +
                        "when the seed is replaced"
                },
            )
        }

/** `ioDispatcher` is exactly `Dispatchers.Unconfined`: fetches would run on the loader, before their timeout applies. */
@Suppress("InjectDispatcher") // Compared with the injected one, never used to dispatch.
private fun ioDispatcherUnconfined(config: RevoktConfig): List<PolicyDiagnostic> =
    if (config.ioDispatcher === Dispatchers.Unconfined) {
        listOf(
            diagnostic(
                DiagnosticCode.IO_DISPATCHER_UNCONFINED,
                Severity.WARNING,
                null,
                "ioDispatcher is Dispatchers.Unconfined, which runs each fetch on the loader thread, where the " +
                    "per-fetch timeout cannot apply; use Dispatchers.IO or a thread pool",
            ),
        )
    } else {
        emptyList()
    }

private fun diagnostic(
    code: DiagnosticCode,
    severity: Severity,
    dataset: Dataset?,
    message: String,
): PolicyDiagnostic = policyDiagnostic(code, severity, rule = null, dataset = dataset, message = message)
