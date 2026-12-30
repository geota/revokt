<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The test kit: `FakeRevokt` and the output-type factories (§3, §4)

Normative: `FakeRevokt` and the output-type test factories of §3's `revokt-testing` row, and how §4's output types are
built outside revokt. §3 and §4 point here, so a citation of either for those means this file. Section numbers here
are the core's. Every public declaration of `revokt-testing`, package `dev.revokt.testing`, but `FakeRevokt.builder()` is
`@RevoktTestingApi`: outside the 1.0 promise and the API dumps (§3.1 item 4). That holds for `SymVerifier`, `CertId`,
`KeyId`, `ReferenceWalker`, `RecordedFixture`, `RecordedFixtures` and the chain generator too, which this file does not
describe. In Kotlin a use without the opt-in is a warning; Java shows nothing, and the promise is the same.

## `FakeRevokt`

```kotlin
object FakeRevokt {
    @JvmStatic fun builder(): Revokt.Builder
    @RevoktTestingApi @JvmStatic fun setRevoked(revokt: Revokt, revoked: Collection<RevokedSerial>)
}
@RevoktTestingApi class RevokedSerial private constructor(…) { val issuerSpkiSha256: ByteArray; val serial: ByteArray
    companion object { @JvmStatic fun of(issuerSpkiSha256: ByteArray, serial: ByteArray): RevokedSerial
        @JvmStatic fun of(leaf: X509Certificate, issuer: X509Certificate): RevokedSerial } }
```

**The preset.** `builder()` returns a new `Revokt.Builder` set as follows (`FakeRevoktTest`):
- `storage(RevoktStorage.inMemory())`, a fresh store per call;
- `seed(SeedSource.none())` and no `remoteSettings`: no CRLite source, so R `CHANNEL_UNSET` does not apply and no
  `channel` is set;
- `policy(RevoktPolicy.DEFAULT.newBuilder().requiredDatasets(emptySet()).build())`, so `NO_DATA` never fires, readiness
  never waits for data, and `ready` is true once started;
- `revocationEngine(…)` through the §3.2 seam, a fresh revokt-testing engine per call: its `name` is `"fake"` and its
  `formats` is empty. An engine joins one `Revokt` only (§3.2), so a second `build()`
  of the same builder throws. With no format listed, a seed or a `remoteSettings` source added to the preset installs
  nothing: a seed is `SEED_UNREADABLE` (§6.5), a warning under every enforcement since no dataset is required (§4 S
  bullet), and V `FORMAT_UNSUPPORTED` applies (§4);
- every other setting is the builder's default, `signatureVerifier` and `platformTrust` included, so a handshake runs
  the real trust-manager flow (§5.1): a chain the delegate rejects is rejected as it is without revokt.

The test may change any setting with the builder's own methods before `build()`. `validate(ENFORCE)` on the preset
returns one, the `WARNING` `NO_REVOCATION_SOURCE` (§4), since `setRevoked` is no configured source. Until `setRevoked` publishes a set, the dataset has no generation, so decision step 7 queries
nothing and no CRLite rule fires (§4 status-to-rule table).

**`setRevoked`, the test data source** (`FakeRevocationsTest`):
- It takes an instance built from a `FakeRevokt.builder()`, whose engine is the preset's, else it throws
  `IllegalArgumentException`; and it runs in `STARTED` only, else `IllegalStateException`.
- It copies `revoked` into a new immutable generation (duplicates collapse; an empty collection revokes nothing; its
  `coverageEndMillis` is null) and publishes it as the `CRLITE` generation `fake/<n>`, where `n` counts the calls on
  that instance from 1. It does so on the loader after any in-flight task, with `generationEpoch++`, as on any install,
  and it returns once the generation is published: an evaluation that starts after the return sees the set, and one that
  read the snapshot before keeps the set it read (§3.2 "Ownership").
- The published `DataState`: `generationId` `fake/<n>`, `fromSeed` false, `pending` false, `freshness`
  `RECORD_LAST_MODIFIED`, and `sourceTimestampMillis` the instance's clock at the publish, so `STALE` follows the
  policy's staleness as for any generation. `RevoktState` is published again with that entry.
- Nothing else moves: no store write, seed, pin, signature check, rollback floor or `updater.json` write, no
  `SyncResult` (`lastSync` is unchanged) and no event.
- Each generation answers: after the engine's `close()`, `ENGINE_ERROR`; an
  `(issuerSpkiHash, serial)` pair in the set, `REVOKED` whatever `q.scts` holds; any other leaf as §3.2 orders it, an
  empty `q.scts` `NO_SCTS` and else `NOT_REVOKED`. So a test chain needs no SCTs to be revoked. This is a stated
  non-conformance of a test engine on that one point: §3.2 puts `NO_SCTS` before any answer for every engine, and the
  engine conformance tests (test-plan.md §9.3's engine probes and cross-engine suite) do not run against this engine.
  Key aggregation, policy, exemptions and enforcement then run as for any engine's answer.
- It reaches the instance only through `@RevoktInternalApi` members: the §3.2 seam the preset set, and one runtime
  hook that publishes a generation of the engine's own. The hook throws `IllegalArgumentException` for an instance whose
  engine is not revokt-testing's, and no production path calls it. The production pins are untouched, and
  no key material ships.

**`RevokedSerial`.** `of(issuerSpkiSha256, serial)` takes the SHA-256 of the issuer's SPKI TLV and the leaf's serial
content bytes as encoded (rawSerial, §4), and throws `IllegalArgumentException` unless the hash is 32 bytes and the
serial is non-empty. `of(leaf, issuer)` reads both from each certificate's `getEncoded()`, as revokt's parser does
(§9.2). The `ByteArray` getters return copies, and equality is by content (`FakeRevocationsTest`).

## The output-type factories

§4's output types are built only by revokt: each builder and `newBuilder()` is internal to revokt-engine, and
`FetchRequest`'s is too. A consumer's fakes and a fetcher's tests build them with these factories, which reach
revokt-engine's builders through `@RevoktInternalApi` (§3.1 item 4, the first-consumer rule of §4); no
public or `@RevoktTestingApi` member of revokt-engine builds an output type (`TestOutputsTest`).

```kotlin
@RevoktTestingApi object TestOutputs {
    @JvmStatic fun accepted(path: Finding.Path): AcceptedBuilder               // firedRules, findings, elapsedNanos, crlite, dataStates
    @JvmStatic fun rejected(rule: Rule, path: Finding.Path): RejectedBuilder   // the same setters; firedRules starts as {rule}
    @JvmStatic fun path(status: PathStatus, source: ChainSource): PathBuilder  // reason, issuerSpkiSha256s, anchorCertSha256
    @JvmStatic fun crlite(result: CrliteQueryResult): CrliteBuilder            // issuerSpkiSha256, coverageEndMillis
    @JvmStatic fun dataState(dataset: Dataset): DataStateBuilder               // generationId, freshness, fromSeed, sourceTimestampMillis, ageMillis, pending, seedFormat, stale, firedRules
    @JvmStatic fun unsupportedAlgorithm(oid: String, where: Layer, outcomeDepended: Boolean): Finding.UnsupportedAlgorithm
    @JvmStatic @JvmOverloads fun verifierError(oid: String, message: String, where: Layer = Layer.PATH): Finding.VerifierError
    @JvmStatic @JvmOverloads fun ct(status: CtStatus, unjudged: Set<CtUnjudged> = emptySet()): Finding.Ct   // [M3] §5.7
    @JvmStatic fun fallbackNotUsed(reason: FallbackReason): Finding.FallbackNotUsed
    @JvmStatic fun algorithmIdMismatch(certIndex: Int): Finding.AlgorithmIdMismatch
    @JvmStatic @JvmOverloads fun engineError(message: String, producer: EngineErrorProducer, engineName: String? = null): Finding.EngineError
    @JvmStatic fun exempted(rule: Rule): Finding.Exempted
    @JvmStatic @JvmOverloads fun pathHit(rule: Rule, dataset: Dataset, certSha256: ByteArray, onReportedPath: Boolean, recordId: String? = null): Finding.PathHit   // [M2] onecrl.md §4
    @JvmStatic fun distrustedCertificate(certSha256: ByteArray, key: KeyAlgorithm?, isIssuer: Boolean, onReportedPath: Boolean, restedOnUnknown: Boolean): Finding.DistrustedCertificate   // §4.1
    @JvmStatic fun presentedChain(ders: List<ByteArray>): PresentedChain
    @JvmStatic fun presentedChainOf(certificates: List<X509Certificate>): PresentedChain   // each getEncoded(); an entry revokt's parser rejects is kept unparsed (§4)
    @JvmStatic fun exemptionContext(rule: Rule, chain: PresentedChain, path: Finding.Path, nowMillis: Long): ExemptionContextBuilder   // host, dataStates
    @JvmStatic @JvmOverloads fun policyDiagnostic(code: DiagnosticCode, severity: Severity, message: String, rule: Rule? = null, dataset: Dataset? = null): PolicyDiagnostic
    @JvmStatic @JvmOverloads fun revoktWarning(code: WarningCode, message: String, dataset: Dataset? = null): RevoktWarning
    @JvmStatic fun syncResult(outcome: SyncOutcome, atMillis: Long): SyncResultBuilder   // installed, sourceId, failure, httpStatus, cause, warnings
    @JvmStatic fun revoktEvent(sequence: Long, atMillis: Long, chainSha256: ByteArray, verdict: Verdict, enforcement: Enforcement): RevoktEventBuilder   // policyEpoch, host, leafSerial, shadowVerdict
    @JvmStatic fun revoktCounters(): RevoktCountersBuilder                          // every property
    @JvmStatic fun trustManagerStatus(): TrustManagerStatusBuilder              // every property
    @JvmStatic fun revoktState(lifecycle: RevoktLifecycle, enforcement: Enforcement): RevoktStateBuilder   // every other property
    @JvmStatic fun fetchRequest(url: String, maxBodyBytes: Long): FetchRequestBuilder   // header(name, value), headers, timeoutMillis
}
```

- **The builders.** Each `…Builder` is a final class nested in `TestOutputs`. It has one setter per property the
  comment names, named after the property, taking the §4 type and returning the builder, and a `build()`. A property
  the factory does not take starts at null, empty, 0 or false, a counter map zero-filled as §4 states, except
  `FetchRequest.timeoutMillis`, which starts at `FETCH_TIMEOUT`. A collection or array is copied when set. Derived
  properties have no setter: `RevoktEvent.rejectedUnderEnforce` follows `verdict` and `enforcement`, and `generationEpoch` is 0
  (`TestOutputsTest`).
- **Equality.** A factory's value equals the one revokt builds from the same properties (§4 equality, so
  `elapsedNanos` and `cause` aside), and the host of an `ExemptionContext` is normalised as revokt normalises it
  (`TestOutputsTest`). Its path's `anchorCertSha256` counts as the root the path ends at, so a `CompiledExemption` (core §4.3) can be asked about it.
- **Checks.** A factory or `build()` throws `IllegalArgumentException` exactly where revokt's own builder does
  (`TestOutputsTest`):
  - `Rejected`: `rejectingRule` not in `firedRules`, or a `Finding.Exempted` for `rejectingRule`;
  - `Finding.Path`: a `reason` set unless `status` is `NO_ISSUER`, `PARSE_FAILED` or `PATH_BUDGET_EXCEEDED`, missing
    when it is one, or whose own status is another;
  - `AlgorithmIdMismatch`: a negative `certIndex`;
  - `EngineError`: producer `ENGINE` with no `engineName`;
  - `SyncResult`: a `stopReason` set unless the outcome is `SKIPPED` or `FAILED`, missing when it is one, or of the other
    outcome;
  - `FetchRequest`: a negative `maxBodyBytes`, or a `timeoutMillis` that is not positive.

  No other consistency between properties is checked: a test may build a value revokt would never produce.
- **Java.** Every factory and setter is callable from Java, with no function type or `kotlin.time` type in its
  signature (`TestOutputsJavaTest`).
