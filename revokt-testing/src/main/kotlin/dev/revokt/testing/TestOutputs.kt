// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.testing

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.CtStatus
import dev.revokt.CtUnjudged
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EvaluationOrigin
import dev.revokt.EngineErrorProducer
import dev.revokt.ExemptionContext
import dev.revokt.FallbackReason
import dev.revokt.FetchRequest
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.KeyAlgorithm
import dev.revokt.Layer
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.PolicyDiagnostic
import dev.revokt.PresentedChain
import dev.revokt.RevoktCounters
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktState
import dev.revokt.RevoktTestingApi
import dev.revokt.RevoktWarning
import dev.revokt.Rule
import dev.revokt.Severity
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.TrustManagerStatus
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.WarningCode
import java.security.cert.X509Certificate

/**
 * The output-type test factories (spec testing.md "The output-type factories"): §4's output types are built only by
 * revokt, so a consumer's fakes and a fetcher's tests build them here. Each factory takes what revokt's own builder
 * requires and builds through it (an `@RevoktInternalApi` builder of revokt-engine), so it throws
 * [IllegalArgumentException] exactly where that builder does and checks nothing more, and its value equals the one
 * revokt builds from the same properties. A property a factory does not take starts at null, empty, 0 or false (a
 * counter map zero-filled), except `FetchRequest.timeoutMillis`, which starts at `RevoktLimits.FETCH_TIMEOUT`. A
 * collection or array is copied when set. The internal `generationEpoch` has no
 * setter and is 0.
 */
@RevoktTestingApi
@Suppress("TooManyFunctions") // One factory per spec §4 output type (testing.md).
public object TestOutputs {
    /** A `Verdict.Accepted` on [path]; set `firedRules`, `findings`, `elapsedNanos`, `crlite` and `dataStates`. */
    @JvmStatic
    public fun accepted(path: Finding.Path): AcceptedBuilder = AcceptedBuilder(path)

    /** A `Verdict.Rejected` for [rule] on [path], `firedRules` starting as `{rule}`; the setters are [accepted]'s. */
    @JvmStatic
    public fun rejected(
        rule: Rule,
        path: Finding.Path,
    ): RejectedBuilder = RejectedBuilder(rule, path)

    /** A `Finding.Path`; set `reason`, `issuerSpkiSha256s` and `anchorCertSha256`. */
    @JvmStatic
    public fun path(
        status: PathStatus,
        source: ChainSource,
    ): PathBuilder = PathBuilder(status, source)

    /** A `Finding.Crlite`; set `issuerSpkiSha256` and `coverageEndMillis`. */
    @JvmStatic
    public fun crlite(result: CrliteQueryResult): CrliteBuilder = CrliteBuilder(result)

    /** A `Finding.DataState`; set every other property. */
    @JvmStatic
    public fun dataState(dataset: Dataset): DataStateBuilder = DataStateBuilder(dataset)

    @JvmStatic
    public fun unsupportedAlgorithm(
        oid: String,
        where: Layer,
        outcomeDepended: Boolean,
    ): Finding.UnsupportedAlgorithm =
        Finding.UnsupportedAlgorithm
            .Builder()
            .oid(oid)
            .where(where)
            .outcomeDepended(outcomeDepended)
            .build()

    /** What the Certificate Transparency check found (spec §5.7). */
    @JvmStatic
    @JvmOverloads
    public fun ct(
        status: CtStatus,
        unjudged: Set<CtUnjudged> = emptySet(),
    ): Finding.Ct =
        Finding.Ct
            .Builder()
            .status(status)
            .unjudged(unjudged)
            .build()

    @JvmStatic
    @JvmOverloads
    public fun verifierError(
        oid: String,
        message: String,
        where: Layer = Layer.PATH,
    ): Finding.VerifierError =
        Finding.VerifierError
            .Builder()
            .oid(oid)
            .message(message)
            .where(where)
            .build()

    @JvmStatic
    public fun fallbackNotUsed(reason: FallbackReason): Finding.FallbackNotUsed =
        Finding.FallbackNotUsed
            .Builder()
            .reason(reason)
            .build()

    /** Throws [IllegalArgumentException] for a negative [certIndex], as revokt's builder does. */
    @JvmStatic
    public fun algorithmIdMismatch(certIndex: Int): Finding.AlgorithmIdMismatch =
        Finding.AlgorithmIdMismatch
            .Builder()
            .certIndex(certIndex)
            .build()

    /** Throws [IllegalArgumentException] for [producer] `ENGINE` with no [engineName], as revokt's builder does. */
    @JvmStatic
    @JvmOverloads
    public fun engineError(
        message: String,
        producer: EngineErrorProducer,
        engineName: String? = null,
    ): Finding.EngineError =
        Finding.EngineError
            .Builder()
            .message(message)
            .producer(producer)
            .engineName(engineName)
            .build()

    /** A hit of the path layer; [recordId] is null for the denylist (onecrl.md §4) and the distrust dates (spec §4.2). */
    @JvmStatic
    @JvmOverloads
    public fun pathHit(
        rule: Rule,
        dataset: Dataset,
        certSha256: ByteArray,
        onReportedPath: Boolean,
        recordId: String? = null,
    ): Finding.PathHit =
        Finding.PathHit
            .Builder()
            .rule(rule)
            .dataset(dataset)
            .certSha256(certSha256)
            .onReportedPath(onReportedPath)
            .recordId(recordId)
            .build()

    /** A certificate the policy's condition distrusts (spec §4.1 "On a path"). */
    @JvmStatic
    public fun distrustedCertificate(
        certSha256: ByteArray,
        key: KeyAlgorithm?,
        isIssuer: Boolean,
        onReportedPath: Boolean,
        restedOnUnknown: Boolean,
    ): Finding.DistrustedCertificate =
        Finding.DistrustedCertificate
            .Builder()
            .certSha256(certSha256)
            .key(key)
            .isIssuer(isIssuer)
            .onReportedPath(onReportedPath)
            .restedOnUnknown(restedOnUnknown)
            .build()

    @JvmStatic
    public fun exempted(rule: Rule): Finding.Exempted =
        Finding.Exempted
            .Builder()
            .rule(rule)
            .build()

    /** The chain of [ders], leaf first, copied; each read by revokt's parser, one it rejects kept unparsed (§4). */
    @JvmStatic
    public fun presentedChain(ders: List<ByteArray>): PresentedChain =
        PresentedChain
            .Builder()
            .certificates(ders)
            .build()

    /** [presentedChain] over each certificate's `getEncoded()`. */
    @JvmStatic
    public fun presentedChainOf(certificates: List<X509Certificate>): PresentedChain =
        presentedChain(certificates.map { it.encoded })

    /**
     * An `ExemptionContext`; set `host` (normalised as revokt normalises it) and `dataStates`. The path's `anchorCertSha256` counts as the
     * root it ends at, for a `CompiledExemption` (spec §4.3).
     */
    @JvmStatic
    public fun exemptionContext(
        rule: Rule,
        chain: PresentedChain,
        path: Finding.Path,
        nowMillis: Long,
    ): ExemptionContextBuilder = ExemptionContextBuilder(rule, chain, path, nowMillis)

    @JvmStatic
    @JvmOverloads
    public fun policyDiagnostic(
        code: DiagnosticCode,
        severity: Severity,
        message: String,
        rule: Rule? = null,
        dataset: Dataset? = null,
    ): PolicyDiagnostic =
        PolicyDiagnostic
            .Builder()
            .code(code)
            .severity(severity)
            .message(message)
            .rule(rule)
            .dataset(dataset)
            .build()

    @JvmStatic
    @JvmOverloads
    public fun revoktWarning(
        code: WarningCode,
        message: String,
        dataset: Dataset? = null,
    ): RevoktWarning =
        RevoktWarning
            .Builder()
            .code(code)
            .message(message)
            .dataset(dataset)
            .build()

    /** A `SyncResult`; set `installed`, `sourceId`, `dataset`, `stopReason`, `httpStatus`, `cause` and `warnings`. */
    @JvmStatic
    public fun syncResult(
        outcome: SyncOutcome,
        atMillis: Long,
    ): SyncResultBuilder = SyncResultBuilder(outcome, atMillis)

    /** A `RevoktEvent`; set `policyEpoch`, `host`, `leafSerial`, `shadowVerdict` and `origin`, a trust manager's until set. */
    @JvmStatic
    public fun revoktEvent(
        sequence: Long,
        atMillis: Long,
        chainSha256: ByteArray,
        verdict: Verdict,
        enforcement: Enforcement,
    ): RevoktEventBuilder = RevoktEventBuilder(sequence, atMillis, chainSha256, verdict, enforcement)

    /** A `RevoktCounters`, every counter 0 and every map zero-filled until set. */
    @JvmStatic
    public fun revoktCounters(): RevoktCountersBuilder = RevoktCountersBuilder()

    /** A `TrustManagerStatus`, every count 0 and every nullable property null until set. */
    @JvmStatic
    public fun trustManagerStatus(): TrustManagerStatusBuilder = TrustManagerStatusBuilder()

    /** A `RevoktState`; set every other property. */
    @JvmStatic
    public fun revoktState(
        lifecycle: RevoktLifecycle,
        enforcement: Enforcement,
    ): RevoktStateBuilder = RevoktStateBuilder(lifecycle, enforcement)

    /** A `FetchRequest`; set `header`, `headers` and `timeoutMillis`, which starts at `RevoktLimits.FETCH_TIMEOUT`. */
    @JvmStatic
    public fun fetchRequest(
        url: String,
        maxBodyBytes: Long,
    ): FetchRequestBuilder = FetchRequestBuilder(url, maxBodyBytes)

    /** [accepted]'s builder. */
    @RevoktTestingApi
    public class AcceptedBuilder internal constructor(
        path: Finding.Path,
    ) {
        private val builder = Verdict.Accepted.Builder().path(path)

        public fun firedRules(rules: Set<Rule>): AcceptedBuilder = apply { builder.firedRules(rules) }

        public fun findings(findings: List<Finding>): AcceptedBuilder = apply { builder.findings(findings) }

        public fun elapsedNanos(elapsedNanos: Long): AcceptedBuilder = apply { builder.elapsedNanos(elapsedNanos) }

        public fun crlite(crlite: Finding.Crlite?): AcceptedBuilder = apply { builder.crlite(crlite) }

        public fun dataStates(dataStates: Map<Dataset, Finding.DataState>): AcceptedBuilder =
            apply { builder.dataStates(dataStates) }

        public fun build(): Verdict.Accepted = builder.build()
    }

    /**
     * [rejected]'s builder. [build] throws [IllegalArgumentException] when the rule is not in `firedRules` or a
     * `Finding.Exempted` in `findings` names it, as revokt's builder does.
     */
    @RevoktTestingApi
    public class RejectedBuilder internal constructor(
        rule: Rule,
        path: Finding.Path,
    ) {
        private val builder =
            Verdict.Rejected
                .Builder()
                .rejectingRule(rule)
                .firedRules(setOf(rule))
                .path(path)

        public fun firedRules(rules: Set<Rule>): RejectedBuilder = apply { builder.firedRules(rules) }

        public fun findings(findings: List<Finding>): RejectedBuilder = apply { builder.findings(findings) }

        public fun elapsedNanos(elapsedNanos: Long): RejectedBuilder = apply { builder.elapsedNanos(elapsedNanos) }

        public fun crlite(crlite: Finding.Crlite?): RejectedBuilder = apply { builder.crlite(crlite) }

        public fun dataStates(dataStates: Map<Dataset, Finding.DataState>): RejectedBuilder =
            apply { builder.dataStates(dataStates) }

        public fun build(): Verdict.Rejected = builder.build()
    }

    /**
     * [path]'s builder. [build] throws [IllegalArgumentException] when `reason` is set unless the status is `NO_ISSUER`,
     * `PARSE_FAILED` or `PATH_BUDGET_EXCEEDED`, missing when it is one, or a reason of another status, as revokt's
     * builder does.
     */
    @RevoktTestingApi
    public class PathBuilder internal constructor(
        status: PathStatus,
        source: ChainSource,
    ) {
        private val builder =
            Finding.Path
                .Builder()
                .status(status)
                .source(source)

        public fun reason(reason: PathReason?): PathBuilder = apply { builder.reason(reason) }

        public fun issuerSpkiSha256s(issuerSpkiSha256s: List<ByteArray>): PathBuilder =
            apply { builder.issuerSpkiSha256s(issuerSpkiSha256s) }

        public fun anchorCertSha256(anchorCertSha256: ByteArray?): PathBuilder =
            apply {
                builder.anchorCertSha256(anchorCertSha256)
            }

        public fun build(): Finding.Path = builder.build()
    }

    /** [crlite]'s builder. */
    @RevoktTestingApi
    public class CrliteBuilder internal constructor(
        result: CrliteQueryResult,
    ) {
        private val builder = Finding.Crlite.Builder().result(result)

        public fun issuerSpkiSha256(issuerSpkiSha256: ByteArray?): CrliteBuilder =
            apply { builder.issuerSpkiSha256(issuerSpkiSha256) }

        public fun coverageEndMillis(coverageEndMillis: Long?): CrliteBuilder =
            apply { builder.coverageEndMillis(coverageEndMillis) }

        public fun build(): Finding.Crlite = builder.build()
    }

    /** [dataState]'s builder. */
    @RevoktTestingApi
    public class DataStateBuilder internal constructor(
        dataset: Dataset,
    ) {
        private val builder = Finding.DataState.Builder().dataset(dataset)

        public fun generationId(generationId: String?): DataStateBuilder = apply { builder.generationId(generationId) }

        public fun freshness(freshness: Freshness?): DataStateBuilder = apply { builder.freshness(freshness) }

        public fun fromSeed(fromSeed: Boolean): DataStateBuilder = apply { builder.fromSeed(fromSeed) }

        public fun sourceTimestampMillis(sourceTimestampMillis: Long?): DataStateBuilder =
            apply { builder.sourceTimestampMillis(sourceTimestampMillis) }

        public fun ageMillis(ageMillis: Long?): DataStateBuilder = apply { builder.ageMillis(ageMillis) }

        public fun pending(pending: Boolean): DataStateBuilder = apply { builder.pending(pending) }

        public fun seedFormat(seedFormat: Int?): DataStateBuilder = apply { builder.seedFormat(seedFormat) }

        public fun stale(stale: Boolean): DataStateBuilder = apply { builder.stale(stale) }

        public fun firedRules(rules: Set<Rule>): DataStateBuilder = apply { builder.firedRules(rules) }

        public fun build(): Finding.DataState = builder.build()
    }

    /** [exemptionContext]'s builder. */
    @RevoktTestingApi
    public class ExemptionContextBuilder internal constructor(
        rule: Rule,
        chain: PresentedChain,
        path: Finding.Path,
        nowMillis: Long,
    ) {
        private val builder =
            ExemptionContext
                .Builder()
                .rule(rule)
                .chain(chain)
                .path(path)
                .nowMillis(nowMillis)
                .rootPlaced { true }

        /** The host as a call carries it, stored as host' (spec §5.1 flow step 2), an empty one as null. */
        public fun host(host: String?): ExemptionContextBuilder = apply { builder.host(host) }

        public fun dataStates(dataStates: Map<Dataset, Finding.DataState>): ExemptionContextBuilder =
            apply { builder.dataStates(dataStates) }

        public fun build(): ExemptionContext = builder.build()
    }

    /**
     * [syncResult]'s builder. [build] throws [IllegalArgumentException] when `stopReason` is set unless the outcome is
     * `SKIPPED` or `FAILED`, missing when it is one, or a code of the other outcome, as revokt's builder does.
     */
    @RevoktTestingApi
    public class SyncResultBuilder internal constructor(
        outcome: SyncOutcome,
        atMillis: Long,
    ) {
        private val builder = SyncResult.Builder().outcome(outcome).atMillis(atMillis)

        public fun installed(installed: Map<Dataset, String>): SyncResultBuilder =
            apply { builder.installed(installed) }

        public fun sourceId(sourceId: String?): SyncResultBuilder = apply { builder.sourceId(sourceId) }

        public fun dataset(dataset: Dataset?): SyncResultBuilder = apply { builder.dataset(dataset) }

        public fun stopReason(stopReason: SyncStopReason?): SyncResultBuilder = apply { builder.stopReason(stopReason) }

        public fun httpStatus(httpStatus: Int?): SyncResultBuilder = apply { builder.httpStatus(httpStatus) }

        public fun cause(cause: Throwable?): SyncResultBuilder = apply { builder.cause(cause) }

        public fun warnings(warnings: List<RevoktWarning>): SyncResultBuilder = apply { builder.warnings(warnings) }

        public fun build(): SyncResult = builder.build()
    }

    /** [revoktEvent]'s builder. */
    @RevoktTestingApi
    public class RevoktEventBuilder internal constructor(
        sequence: Long,
        atMillis: Long,
        chainSha256: ByteArray,
        verdict: Verdict,
        enforcement: Enforcement,
    ) {
        private val builder =
            RevoktEvent
                .Builder()
                .sequence(sequence)
                .atMillis(atMillis)
                .chainSha256(chainSha256)
                .verdict(verdict)
                .enforcement(enforcement)

        public fun policyEpoch(policyEpoch: Long): RevoktEventBuilder = apply { builder.policyEpoch(policyEpoch) }

        public fun host(host: String?): RevoktEventBuilder = apply { builder.host(host) }

        public fun leafSerial(leafSerial: ByteArray?): RevoktEventBuilder = apply { builder.leafSerial(leafSerial) }

        public fun shadowVerdict(shadowVerdict: Verdict?): RevoktEventBuilder =
            apply { builder.shadowVerdict(shadowVerdict) }

        public fun origin(origin: EvaluationOrigin): RevoktEventBuilder = apply { builder.origin(origin) }

        public fun build(): RevoktEvent = builder.build()
    }

    /** [revoktCounters]'s builder: one setter per `RevoktCounters` property. */
    @Suppress("TooManyFunctions") // One setter per spec §4 property, plus build().
    @RevoktTestingApi
    public class RevoktCountersBuilder internal constructor() {
        private val builder = RevoktCounters.Builder()

        public fun evaluations(evaluations: Long): RevoktCountersBuilder = apply { builder.evaluations = evaluations }

        public fun rejects(rejects: Map<Rule, Long>): RevoktCountersBuilder =
            apply { builder.rejects = rejects.toMap() }

        public fun wouldRejects(wouldRejects: Map<Rule, Long>): RevoktCountersBuilder =
            apply { builder.wouldRejects = wouldRejects.toMap() }

        public fun shadowWouldRejects(shadowWouldRejects: Map<Rule, Long>): RevoktCountersBuilder =
            apply { builder.shadowWouldRejects = shadowWouldRejects.toMap() }

        public fun fired(fired: Map<Rule, Long>): RevoktCountersBuilder = apply { builder.fired = fired.toMap() }

        public fun exempted(exempted: Map<Rule, Long>): RevoktCountersBuilder =
            apply { builder.exempted = exempted.toMap() }

        public fun noData(noData: Map<Dataset, Long>): RevoktCountersBuilder = apply { builder.noData = noData.toMap() }

        public fun stale(stale: Map<Dataset, Long>): RevoktCountersBuilder = apply { builder.stale = stale.toMap() }

        public fun noIssuer(noIssuer: Map<PathReason, Long>): RevoktCountersBuilder =
            apply { builder.noIssuer = noIssuer.toMap() }

        public fun parseFailed(parseFailed: Map<PathReason, Long>): RevoktCountersBuilder =
            apply { builder.parseFailed = parseFailed.toMap() }

        public fun chainSources(chainSources: Map<ChainSource, Long>): RevoktCountersBuilder =
            apply { builder.chainSources = chainSources.toMap() }

        public fun fallbackUsed(fallbackUsed: Long): RevoktCountersBuilder =
            apply { builder.fallbackUsed = fallbackUsed }

        public fun verifierErrors(verifierErrors: Long): RevoktCountersBuilder =
            apply { builder.verifierErrors = verifierErrors }

        public fun candidatesDropped(candidatesDropped: Long): RevoktCountersBuilder =
            apply { builder.candidatesDropped = candidatesDropped }

        public fun storeFailures(storeFailures: Long): RevoktCountersBuilder =
            apply { builder.storeFailures = storeFailures }

        public fun trustManagerCount(trustManagerCount: Int): RevoktCountersBuilder =
            apply { builder.trustManagerCount = trustManagerCount }

        public fun droppedEvents(droppedEvents: Long): RevoktCountersBuilder =
            apply { builder.droppedEvents = droppedEvents }

        public fun droppedRejectedEvents(droppedRejectedEvents: Long): RevoktCountersBuilder =
            apply { builder.droppedRejectedEvents = droppedRejectedEvents }

        public fun listenerFailures(listenerFailures: Long): RevoktCountersBuilder =
            apply { builder.listenerFailures = listenerFailures }

        public fun unevaluated(unevaluated: Map<UnevaluatedReason, Long>): RevoktCountersBuilder =
            apply { builder.unevaluated = unevaluated.toMap() }

        public fun dataWaits(dataWaits: Long): RevoktCountersBuilder = apply { builder.dataWaits = dataWaits }

        public fun dataWaitTimeouts(dataWaitTimeouts: Long): RevoktCountersBuilder =
            apply { builder.dataWaitTimeouts = dataWaitTimeouts }

        public fun dataWaitNanosTotal(dataWaitNanosTotal: Long): RevoktCountersBuilder =
            apply { builder.dataWaitNanosTotal = dataWaitNanosTotal }

        public fun evaluationsWhilePending(evaluationsWhilePending: Map<Dataset, Long>): RevoktCountersBuilder =
            apply { builder.evaluationsWhilePending = evaluationsWhilePending.toMap() }

        public fun build(): RevoktCounters = builder.build()
    }

    /** [trustManagerStatus]'s builder: one setter per `TrustManagerStatus` property. */
    @RevoktTestingApi
    public class TrustManagerStatusBuilder internal constructor() {
        private val builder = TrustManagerStatus.Builder()

        public fun anchorCount(anchorCount: Int): TrustManagerStatusBuilder =
            apply { builder.anchorCount = anchorCount }

        public fun anchorSnapshotId(anchorSnapshotId: Long?): TrustManagerStatusBuilder =
            apply { builder.anchorSnapshotId = anchorSnapshotId }

        public fun anchorSnapshotAgeMillis(anchorSnapshotAgeMillis: Long?): TrustManagerStatusBuilder =
            apply { builder.anchorSnapshotAgeMillis = anchorSnapshotAgeMillis }

        public fun anchorRefreshFailures(anchorRefreshFailures: Long): TrustManagerStatusBuilder =
            apply { builder.anchorRefreshFailures = anchorRefreshFailures }

        public fun lastAnchorRefreshFailedAtMillis(lastAnchorRefreshFailedAtMillis: Long?): TrustManagerStatusBuilder =
            apply { builder.lastAnchorRefreshFailedAtMillis = lastAnchorRefreshFailedAtMillis }

        public fun build(): TrustManagerStatus = builder.build()
    }

    /**
     * [revoktState]'s builder: one setter per other `RevoktState` property. [build] keeps
     * `signedSourceFailingSinceMillis` only while `signedSourceFailing`, as revokt's builder does.
     */
    @Suppress("TooManyFunctions") // One setter per spec §4 property, plus build().
    @RevoktTestingApi
    public class RevoktStateBuilder internal constructor(
        lifecycle: RevoktLifecycle,
        enforcement: Enforcement,
    ) {
        private val builder = RevoktState.Builder().lifecycle(lifecycle).enforcement(enforcement)
        private var signedSourceFailing = false
        private var signedSourceFailingSinceMillis: Long? = null

        public fun storageFallback(storageFallback: Boolean): RevoktStateBuilder =
            apply { builder.storageFallback(storageFallback) }

        public fun ready(ready: Boolean): RevoktStateBuilder = apply { builder.ready(ready) }

        public fun dataStates(dataStates: Map<Dataset, Finding.DataState>): RevoktStateBuilder =
            apply { builder.dataStates(dataStates) }

        public fun unsupportedOids(unsupportedOids: Set<String>): RevoktStateBuilder =
            apply { builder.unsupportedOids(unsupportedOids) }

        public fun signedSourceFailing(signedSourceFailing: Boolean): RevoktStateBuilder =
            apply { this.signedSourceFailing = signedSourceFailing }

        public fun signedSourceFailingSinceMillis(signedSourceFailingSinceMillis: Long?): RevoktStateBuilder =
            apply { this.signedSourceFailingSinceMillis = signedSourceFailingSinceMillis }

        public fun lastSync(lastSync: SyncResult?): RevoktStateBuilder = apply { builder.lastSync(lastSync) }

        public fun nextSyncAtMillis(nextSyncAtMillis: Long?): RevoktStateBuilder =
            apply { builder.nextSyncAtMillis(nextSyncAtMillis) }

        public fun warnings(warnings: List<RevoktWarning>): RevoktStateBuilder = apply { builder.warnings(warnings) }

        public fun diagnostics(diagnostics: List<PolicyDiagnostic>): RevoktStateBuilder =
            apply { builder.diagnostics(diagnostics) }

        public fun build(): RevoktState =
            builder.signedSourceFailing(signedSourceFailing, signedSourceFailingSinceMillis).build()
    }

    /**
     * [fetchRequest]'s builder. [build] throws [IllegalArgumentException] for a negative `maxBodyBytes` or a
     * `timeoutMillis` that is not positive, as revokt's builder does.
     */
    @RevoktTestingApi
    public class FetchRequestBuilder internal constructor(
        url: String,
        maxBodyBytes: Long,
    ) {
        private val builder = FetchRequest.Builder().url(url).maxBodyBytes(maxBodyBytes)

        /** Sets one header, replacing an earlier value under the same name. */
        public fun header(
            name: String,
            value: String,
        ): FetchRequestBuilder = apply { builder.header(name, value) }

        /** Replaces every header with a copy of [headers]. */
        public fun headers(headers: Map<String, String>): FetchRequestBuilder = apply { builder.headers(headers) }

        public fun timeoutMillis(timeoutMillis: Long): FetchRequestBuilder =
            apply { builder.timeoutMillis(timeoutMillis) }

        public fun build(): FetchRequest = builder.build()
    }
}
