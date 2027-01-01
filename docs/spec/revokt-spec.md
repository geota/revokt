# revokt: a pure-Kotlin CRLite engine with JVM and Android bindings, growing into a WebPKI client-policy library

Status: **draft spec, revision 62** · Target: JVM 17+ and Android API 28+, Kotlin 2.3+ consumers · Date: 2026-12-04

> **Name: `revokt`.** Maven group `dev.revokt`, GitHub repository under the maintainer's own account, domain
> `revokt.dev`. `revokt.com` is an unrelated SaaS and the GitHub handle `Revokt` is taken; §13 gives the
> disambiguation rules that follow from that.

**This file is the normative core.** It states the behaviour of the current milestone (0.2) and what the next one
builds on. Its companions:
- [test-plan.md](test-plan.md): §9, the fixture rows, §9.1 fuzzing and the walker properties, §9.2 the differential
  parser oracle (normative);
- [testing.md](testing.md), [name-constraints.md](name-constraints.md), [trust-managers.md](trust-managers.md),
  [android.md](android.md), [ktor.md](ktor.md), [store.md](store.md), [seed-archive.md](seed-archive.md),
  [x5u-chain.md](x5u-chain.md), [intermediates.md](intermediates.md), [onecrl.md](onecrl.md), [crlset.md](crlset.md) and
  [ct-logs.md](ct-logs.md):
  §3's test kit, §5.1's nameConstraints rule, §5.1's trust managers per delegate and fresh evaluation, §5.2's Android
  binding, §5.4's Ktor adapters, §6.5's store with §3's storage seam, §6.5's seed archive and writer, §7.1's x5u chain,
  §7.4's intermediate preloading, §7.5's OneCRL and denylist with §5.5's L1/L2 layer, §7.5's Chrome CRLSets, and
  §7.6's CT log list (normative);
- [references.md](references.md): Appendix A, the verification log;
- [CHANGELOG.md](CHANGELOG.md): what each revision changed, and why;
- [`docs/design/`](../design/): non-normative notes for later milestones and cut features, each promoted into this
  file when its milestone starts;
- [`docs/decisions/`](../decisions/): the decision log and the divergences from the references;
- [`docs/design/core-rationale.md`](../design/core-rationale.md): the rationale, measurements and worked examples
  behind this file's sections (not normative).

What enters this file, and its word budget, follow CONTRIBUTING §1 ("Keeping the core small").

## 1. Problem and gap

Not normative: [core-rationale.md §1](../design/core-rationale.md#1-problem-and-gap).

## 2. Goals and non-goals

**Goals for M1 (0.x until M2)**
1. **CRLite leaf revocation** from Mozilla's signed filters, both channels, both encodings, C2SP
   `upki-revocation@v1.0.0` conformant: the store keeps every generation as a directory image any C2SP reader accepts.
2. **Authenticated data only.** Every generation the engine installs is Mozilla-signed, from the feed or from a seed
   whose signed records are re-verified, so a generation's age is the only data-quality dimension.
3. **Additive-only rejection.** The platform verdict runs first and is final for acceptance. revokt
   never rejects because of its own failures (`NO_ISSUER`, `PARSE_FAILED`,
   `ENGINE_ERROR` in `DEFAULT`). **Three stated exceptions**: `PATH_BUDGET_EXCEEDED` rejects in
   `DEFAULT`; it is reachable only by a chain carrying more same-name or same-key-identifier
   candidates for one certificate, or more verifying junk overall, than any honest chain has (§5.1), or by one whose names and name
   constraints need more than 250,000 comparisons, which an honest chain could (§10 residual 4).
   And `NO_DATA` rejects in `DEFAULT`, only after the consumer has promised local data and
   `validate()`/`start()` have confirmed it is loadable (§4; an unreadable sole seed fails `start()`). And `NOT_DER`
   rejects a chain that is not strict DER, as webpki and Firefox do (§9.2). A policy with a distrust condition (§4.1) opts
   into one more: `DISTRUST_CONDITION_UNCHECKED` rejects a chain on which revokt could not ask it.
4. **Pure-Kotlin engine**, `commonMain`, enforced by a CI-only native compile; 1.0 ships `jvm()` only.
5. **Per-handshake cost**: p95 under 1 ms with the JIT warm and the signature memo populated; first
   contact with an honest chain performs at most depth + 1 signature verifications (§5.1), besides [M3] one for each SCT
   judged (§5.7).
6. **Operable**: `Enforcement.OBSERVE` runs the exact policy that will be enforced and yields
   would-reject rates by rule, host, anchor and generation; runtime switch; explanatory status.
7. **Binary-compatible within a major** from 1.0; opt-in APIs excluded from the promise.

**Later goals** (§11): intermediates, OneCRL and emergency intermediate revocation (M2); CT (M3);
broader distrust (M4); Merkle Tree Certificates (M5).

**Non-goals**: OCSP or CRL fetching; client-certificate revocation; replacing the platform
verifier; non-JVM targets in 1.0.

## 3. Modules, dependencies and licensing

| Artifact | Source set | Contents | Depends on |
|---|---|---|---|
| `revokt-clubcard` | common | Port of `clubcard` and `clubcard-crlite` query and decoding (no builder), v3 and v4. Public only under `@RevoktInternalApi`. | Okio |
| `revokt-engine` | common | DER/TBS parser, `EvaluationRequest` and `Evaluator` (sealed; its single implementation lives beside it and is what `Revokt.evaluator` returns), candidate index and path walker, coverage index, generation model, policy and precedence, `Verdict`, JSON tree and canonical JSON, content-signature logic, C2SP cache reader/writer, `RevocationEngine` (Kotlin), the `SignatureVerifier`, `HttpFetcher`, `PathBuilderFallback` interfaces, `expect fun canonicalSubject`, `RevoktLimits`, the internal policy table; **no public type with a `java.time` member** | `revokt-clubcard`, Okio, kotlinx-coroutines |
| `revokt-engine` `jvmMain` | jvm | `KotlinRevocationEngine` (the default engine) and its CRLite evaluation, the updater state machine and sync, the Remote Settings protocol and `MozillaRemoteSettings`, `RevoktStorage` (`@RevoktInternalApi` in 0.2; [0.3] a sealed type built by its factories), `RevoktStorage.inMemory()` and the store layout, `OwnershipCheck` and `NewerLayout`, the seed loader and archive reader, JVM-only until a second target is planned (the native compile checks the common parts only), `Staleness`, `RevoktPolicy` and its `Builder` (the public policy surface, with `java.time` members), `JvmStorage`, `actual canonicalSubject` (`X500Principal.getName(CANONICAL)`), `SeedSource` (`none`, `of`, `fromResource`, `bundled`), `SeedOpener` and `JvmSeedSource`, `JcaSignatureVerifier(provider)`, `PkixPathBuilderFallback`, `PlatformTrust` (both `@RevoktInternalApi`), the `Rule → BasicReason` map (`java.security.cert`, so jvmMain; total over `Rule.entries`, asserted by the 0.1 golden fixture) and `RevoktCertificateException` beside it, `RevoktLoggers.jul()` | JDK |
| `revokt-jsse` | jvm | `Revokt` facade and `Builder`, `RevoktTrustManager`, `JvmPlatformTrust`, `X509Certificate` adapters, `JdkHttpFetcher` (HttpsURLConnection over the platform's default TLS, the default `http` on the JVM; never on Android, §4) | `revokt-engine` |
| `revokt-bc` *(optional)* | jvm | BouncyCastle `SignatureVerifier` for ML-DSA, SLH-DSA, composite OIDs and BC-only curves | `revokt-engine`, bcprov |
| `revokt-cel` *(optional)* | jvm | `RevoktCel.compileDistrustCondition`, the distrust-condition compiler (§4.1), and `compileExemption`, the same for exemptions (§4.3); for an app's tests, or a JVM that compiles at run time | `revokt-engine`, dev.cel:cel |
| `revokt-okhttp` | jvm | `RevoktOkHttp.install(builder, revokt, delegate?)`, `OkHttpClient.Builder.revokt(…)`, `OkHttpClient.withRevokt(…)`, `OkHttpClient.revoktTrustManager()`, OkHttp-backed `HttpFetcher` | `revokt-jsse`, OkHttp 4.12+ / 5.x |
| `revokt-netty` | jvm | `Revokt.nettySslContext(…)` (Java: `RevoktNetty.sslContext(revokt, …)`), a client `SslContext` for Netty and for gRPC over Netty | `revokt-jsse`, netty-handler 4.1 / 4.2 |
| `revokt-ktor-core` | jvm | Ktor-backed `HttpFetcher` (refuses CIO on Android: R `CIO_ON_ANDROID`, §4) | `revokt-jsse`, ktor-client-core |
| `revokt-ktor-okhttp`, `-ktor-cio`, `-ktor-java`, `-ktor-android` | jvm | One adapter per engine, no Ktor plugin (§5.4; Ktor's Android engine is a JVM artifact) | `revokt-ktor-core`, that engine; `revokt-ktor-okhttp` also `revokt-okhttp`, its OkHttp excluded for the engine's (`verifyPublishedOkHttp`) |
| `revokt-android` | android | `AndroidPlatformTrust` (final), `AndroidStorage.noBackup(context, name)` / `deviceProtected(context, name)`, `RevoktAndroid.syncOnForeground(provider)` (the §5.2 lifecycle observer, for consumers without WorkManager), `AndroidHttpFetcher` (HttpsURLConnection without the JDK-only `setAuthenticator`; the fallback default `http` on Android, §4), `RevoktAndroid.logger()`, consumer R8 rules, Baseline Profile; the Android PKIX fallback | `revokt-jsse` |
| `revokt-android-work` | android | WorkManager periodic sync: `RevoktWork` and the worker `RevoktSyncWorker`, normative in [android.md](android.md) "The WorkManager worker" | `revokt-android`, WorkManager |
| `revokt-testing` | jvm | `FakeRevokt` (a builder preset, since `Revokt` is final), `SymVerifier`, the reference walker (takes `List<ByteArray>`, returns `Set<String>` of lowercase-hex leaf-issuer SPKI hashes, so P2's equality is by value), recorded fixtures (`RecordedFixtures`: the §9 walker rows whose verifier is `SymVerifier`, each with its Walk column as a string and its `PathStatus` and `PathReason`, built at runtime; `RecordedFixtureTest` runs each against the walker), the §9.1 chain generator. Built from public API only, plus the output-type factories (§4); `FakeRevokt` and the factories: [testing.md](testing.md). | `revokt-engine`, `revokt-jsse` |
| `revokt-bom` | — | Code artifacts only, including both `revokt-engine` (KMP root) and `revokt-engine-jvm`; the Maven consumer test references both | — |
| `revokt-seed-compat`, `revokt-seed-default`, `revokt-denylist` *(M2)* | data | Date-versioned, weekly, not in the BOM; in 0.2 a GitHub release asset with attestations, not on Maven Central (§7.2) | — |
| `revokt-engine-upki` *(CI-only, unpublished)* | jvm 22+ | `RevocationEngine` over `revokt-upki-shim` via Panama (test-plan.md §9.3) | `revokt-engine`, `revokt-upki-shim` |
| `revokt-upki-shim` *(CI-only, unpublished)* | — | Rust cdylib (~40 lines) statically linking the `upki` crate; exposes `revokt_upki_config_new/free` (thin wrappers over `Config`/`Store`) and `revokt_upki_check(handle, serial, serial_len, spki_hash[32], scts, n)` over `RevocationCheckInput::new` + `Store::check`; returns ffi.rs's result codes; `catch_unwind` | Rust |
| `revokt-oracle` *(test-only)* | — | Rust cdylib (Panama) and CLI over `clubcard-crlite`, `upki`, `rust-query-crlite`, `x509-parser`, the §9.2 TLV locator, `canonical_json`, with a `catch_unwind` shim; plus a Go CLI over Mozilla's `crlite/go/types` (the producer oracle, §9.2; out of process, batched over a pipe) with a `recover` shim | Rust, Go |

**Dependency scopes**: `revokt-engine` is `api` in `revokt-jsse` and `revokt-jsse` is `api` in every binding (their types cross the builder signatures); `revokt-clubcard` `implementation` (MPL containment); Okio `implementation`;
kotlinx-coroutines **`api`** (in signatures); `androidx.profileinstaller` `api` (android); AndroidX
Lifecycle `compileOnly` with a `Class.forName` guard; OkHttp, Netty and Ktor engines `api` in their own
binding only; bcprov `api` in `revokt-bc` only; dev.cel `implementation`, in `revokt-cel` only (no CEL type is in its API); no kotlinx-serialization.

**Seams are interfaces injected through the builder.** Any interface member added after 1.0 has a
default body; an abstract addition is a major. One functional type per member.

```kotlin
interface SignatureVerifier {   // called for path links, SCTs (§5.7), Remote Settings collections and their signers' chains (§7.1) and a CRLSet's CRX (crlset.md), from handshake threads and the loader at once: thread-safe
    fun verify(sigAlg: ByteArray, spki: ByteArray, message: ByteArray, signature: ByteArray): VerifyResult   // message: the exact signed bytes; sigAlg: the AlgorithmIdentifier, a certificate's from its signed TBS
    fun unsupportedOids(): Set<String>                      // startup probe over the signature, key and curve OID tables
}
enum class VerifyResult { VERIFIED, INVALID, UNSUPPORTED }   // closed
@RevoktInternalApi interface PathBuilderFallback { fun build(chainDer: List<ByteArray>, anchors: AnchorSnapshot, nowMillis: Long): List<ByteArray>? }   // leaf first, trust anchor's certificate appended last; null = no path; a throw counts as a failed build: FallbackNotUsed(FAILED), every VirtualMachineError except StackOverflowError rethrown (§5.1 decision step 6); `@RevoktInternalApi`, as its only consumer PlatformTrust is
internal expect fun canonicalSubject(nameDer: ByteArray): String?     // JVM/Android: X500Principal(der).getName(CANONICAL), null on a construction failure; linuxX64 gate: an empty actual stub returning null (the gate only compiles); the public seam is PlatformTrust.canonicalSubject
fun interface RevoktLogger { fun log(level: LogLevel, message: String, cause: Throwable?) }   // commonMain; every "logged" in this document names its level. jvmMain: object RevoktLoggers { @JvmStatic fun jul(): RevoktLogger } (java.util.logging "dev.revokt"; DEBUG → FINE, INFO → INFO, WARN → WARNING, ERROR → SEVERE, the slf4j-jdk14 and log4j mapping, so DEBUG is hidden under JUL's default INFO level); revokt-android: RevoktAndroid.logger() (android.util.Log, tag "revokt"; kept by the consumer R8 rules); builder default: RevoktAndroid.logger() when revokt-android resolves by class name, else RevoktLoggers.jul() (a commonMain fun interface cannot gain companion members in another source set); a throwing logger is swallowed (never on a handshake path's verdict)
enum class LogLevel { DEBUG, INFO, WARN, ERROR }   // closed
// RevoktStorage (sealed; the internal StorageBackend it wraps), OwnershipCheck, NewerLayout, JvmStorage.directory(…), AndroidStorage's factories and the builder's storage default: store.md "The storage seam"
class FetchRequest private constructor(…) {   // val url: String; val headers: Map<String, String> /* engine sets User-Agent and If-None-Match, the latter synthesised as the quoted `<ts>` of the generation served (§7.1), never an echoed server ETag (a persisted ETag the transport rejects would fail every later request); a 304 is UNCHANGED and updates lastAttemptAtMillis only; never Accept-Encoding, which a fetcher that inflates sets itself (JdkHttpFetcher asks for gzip, §4) */; val maxBodyBytes: Long /* min(attachment.size, MAX_FILTER_BYTES) for a SIGNED body, else the per-kind RevoktLimits cap */; val timeoutMillis: Long /* enforced by the engine: each fetch runs under Future.get(timeoutMillis) on ioDispatcher; expiry is FAILED and the next sync proceeds, so a hung injected fetcher cannot block later syncs */ }
class FetchResponse private constructor(…) { class Builder { fun status(status: Int): Builder; fun addHeader(name: String, value: String): Builder; fun headers(headers: Map<String, List<String>>): Builder; fun body(body: ByteArray): Builder; fun build(): FetchResponse }; companion object { @JvmStatic fun of(status: Int, headers: Map<String, List<String>>, body: ByteArray): FetchResponse }   // public, not testing-API: an HttpFetcher must construct one
    val status: Int; val headers: Map<String, List<String>>; val body: ByteArray /* decoded, buffered; the fetcher stops at maxBodyBytes while inflating (gzip bomb) and throws; a fetcher never follows a 3xx and returns it as is, and a 3xx is FAILED; the engine re-checks and hashes */ }
fun interface HttpFetcher { @Throws(IOException::class) fun fetch(request: FetchRequest): FetchResponse /* synchronous; the consumer supplies it (or takes the platform default, §4), and it handshakes over the platform's TLS and trust manager, or its own client's: revokt adds no trust policy to a fetch; TLS and hostname verification are the fetcher's (HttpsURLConnection's endpoint identification; OkHttp's default hostnameVerifier); runs on ioDispatcher, never the loader; never follows a redirect, its underlying client configured not to, and nothing above it follows one either; must honour thread interruption and end by itself once timeoutMillis has passed, whatever the peer still sends (an interrupt does not wake a blocked socket read; a host name lookup, which nothing can cut short, is the one exception), so a timed-out fetch does not pile up; the body is handed to the loader, which alone writes the store; any Throwable = SyncOutcome.FAILED for that sync; a 401 or 407 is FAILED on every platform and no fetcher answers a challenge itself, Android's HttpsURLConnection answering a 401 Basic or a 407 from Authenticator.getDefault() (§10 residual 12) */ }   // a 401/407 is the SyncStopReason of the fetch it interrupted (CHANGESET_FETCH, X5U_FETCH or ATTACHMENT_FETCH)
// jvmMain (JVM types, so not in commonMain). PlatformTrust, SystemAnchors, PathBuilderFallback, PkixPathBuilderFallback, AnchorSnapshot, JvmPlatformTrust, AndroidPlatformTrust and Revokt.Builder.platformTrust are @RevoktInternalApi: revokt detects the platform, and only its own modules implement the seam. An app that trusts other roots passes its own trust manager to trustManager(delegate), sslContext(delegate) or a binding (§4), which needs none of these types
@RevoktInternalApi interface PlatformTrust {
    fun defaultDelegate(): X509TrustManager
    fun requiresExtendedDelegate(): Boolean
    @Throws(CertificateException::class) fun verifiedChain(delegate: X509TrustManager, chain: Array<X509Certificate>, host: String?): List<X509Certificate>?   // null = unavailable on this binding or for this delegate; a throw = decision step 4 failure
    @Throws(CertificateException::class) fun cleanedChain(delegate: X509TrustManager, chain: Array<X509Certificate>, host: String?): List<X509Certificate>   // the 3-arg return where verifiedChain is null (§5.1 overload table; `PlainDelegateChainTest`)
    fun isSameTrustConfiguration(delegate: X509TrustManager, hostname1: String?, hostname2: String?): Boolean   // RevoktTrustManager's answer; JVM: the delegate's public method of that name, else true (`RevoktTrustManagerTest`); Android: android.md
    fun pathBuilder(): PathBuilderFallback
    fun anchors(delegate: X509TrustManager): List<X509Certificate>    // getAcceptedIssuers()
    fun systemAnchors(): SystemAnchors? = null    // the roots the platform ships, for root.isSystem (§4.1); null = it does not say
    fun canonicalSubject(nameDer: ByteArray): String? = dev.revokt.canonicalSubject(nameDer) }   // the internal expect, qualified. JvmPlatformTrust and AndroidPlatformTrust are final; an override changes which certificates are related, and an issuer it misclassifies is left to the PKIX fallback (§5.1 deferral rule, §10 residual 1)
```

**Verifier contract.** The verifier gets the exact signed bytes, the signer's SPKI and an `AlgorithmIdentifier`, never a key or an
algorithm in a non-X.509 encoding. For a certificate they are its TBS, the candidate issuer's key and the signed TBS `signature` field. For an SCT [M3]
they are the bytes of §5.6, the log's key and ecdsa-with-SHA256, which the SCT names in TLS form. An implementation must not modify its arguments: the engine passes a certificate's
own arrays, shared by every handshake on the anchor snapshot. `JcaSignatureVerifier(provider: Provider? = null)` selects
`KeyFactory` by the SPKI key OID, creates `Signature`/`KeyFactory` per call, verifies `id-RSASSA-PSS` in three
encodings (below), caches parsed `PublicKey`s by SPKI hash in an LRU of 1,024 entries holding only keys that
produced `VERIFIED` (presented junk keys are server-chosen; entry count exposed), and classifies by the startup probe, never by a
server-chosen exception: an OID in `unsupportedOids()` → `UNSUPPORTED`; any
`GeneralSecurityException` on a supported OID → `INVALID`; any `RuntimeException` from the provider
→ `INVALID` plus `Finding.VerifierError`. Signature OIDs: RSA PKCS#1 SHA-2, `id-RSASSA-PSS`, ECDSA
SHA-2, Ed25519/448, ML-DSA-44/65/87 (RFC 9881), SLH-DSA, and composite ML-DSA: the 18 OIDs of RFC 10073,
`1.3.6.1.5.5.7.6.37` to `.54` (`KeyFamilyTest`). An OID outside these tables
is never in `unsupportedOids()` and is `INVALID`, as `sha1WithRSAEncryption` is. Key OIDs:
`rsaEncryption`, `id-ecPublicKey` with named curves, Ed25519/448, ML-DSA, SLH-DSA, those 18; an `id-RSASSA-PSS` key is outside
them, so `INVALID` under every provider.
Key families (they order `CandidateIndex.related()`, §5.1, and rule out an issuer in onecrl.md §4 "With no path"): RSA = {`rsaEncryption`} ↔ {RSA PKCS#1, PSS}; EC ↔
ECDSA; EdDSA, ML-DSA, SLH-DSA, composite: key OID equals signature OID; unknown compatible with
everything. Composite signatures are delegated to a provider owning the composite OID (BC; Conscrypt 2.9.0 and
2.10.0 register 15 of them, Appendix A) or `UNSUPPORTED`.

**`id-RSASSA-PSS`**. The signature `AlgorithmIdentifier` must be, byte for byte, one of three encodings: SHA-256,
SHA-384 or SHA-512 with NULL hash parameters, MGF1 on the same hash, a salt length equal to the hash length (32, 48 or
64 bytes) and `trailerField` omitted for its DEFAULT 1. These are mozilla::pkix's three and webpki's
`RSA_PSS_SHA256/384/512` (Appendix A), and the key must be `rsaEncryption`, as both require. Anything else is
`INVALID`, decided before the provider is called, whatever the provider would answer. That covers:
- a SHA-1 or SHA-224 message or MGF1 hash, including the all-default parameters (SHA-1, MGF1 with SHA-1);
- MGF1 on another hash than the message hash, which the JDK verifies;
- a salt length other than the hash length, and a `trailerField` written out, even as 1;
- hash parameters left out rather than NULL, a mask generation function other than `id-mgf1`, and absent or NULL
  `RSASSA-PSS-params`.

The probe decides first. When `id-RSASSA-PSS` is in `unsupportedOids()`, every PSS signature is `UNSUPPORTED`,
whatever its encoding, a SHA-1 one included.

**ECDSA range check**. The curve probe decides first, as for PSS: a
curve the provider does not support is `UNSUPPORTED`, never `INVALID`. Then, after the provider's `KeyFactory` has
decoded the key and before `Signature` is called, the verifier decodes the signature's `ECDSA-Sig-Value` and answers
`INVALID` unless 1 ≤ r ≤ n − 1 and 1 ≤ s ≤ n − 1.
- **n** is the order of the decoded key's own curve, `ECPublicKey.params.order`, so every curve the provider supports
  is covered: P-256, P-384 and P-521, and the brainpool curves under BC (tested with `revokt-bc`). A key whose order cannot be read is
  `INVALID`.
- **The `ECDSA-Sig-Value` profile:** a SEQUENCE of exactly two INTEGERs, with minimal definite lengths, each INTEGER
  in minimal two's complement and positive, and no bytes after the SEQUENCE. Anything else is `INVALID`. This can be
  stricter than the provider: SunEC verifies a negative INTEGER read as unsigned (checked on JDK 17.0.21, 21.0.13
  and 27, Appendix A). Why: [core-rationale.md §3](../design/core-rationale.md#3-modules-dependencies-and-licensing).
- **High s** (s > n/2) stays accepted: Mozilla's `ct-logs` collection signature has s > n/2,
  and SEC 1 and NSS accept it.
- **Scope:** every standalone ECDSA signature that reaches the verifier: a TLS chain's links, the x5u chain's links
  (§7.1), the content signature after its raw-to-DER conversion, and [M3] an SCT's (§5.7). A composite ML-DSA + ECDSA signature verifies as
  one provider operation, so its ECDSA component is the owning provider's responsibility; both owning providers range-check it (BC's `ECDSASigner`, and BoringSSL under Conscrypt; Appendix A).

**From OID to JCA service** (as `JcaSignatureVerifier`'s tables do). The probe and `verify` resolve each
signature and key OID through the same table, to one `Signature` name and one `KeyFactory` name. The probe marks an
OID unsupported when the provider has no service under that name. A named curve is probed separately: it is
unsupported unless a key on it, the curve's base point written as a certificate's SPKI (the curve named, the point
uncompressed), decodes through the provider's EC `KeyFactory`, and its `SHA256withECDSA` verifies a fixed valid
signature under that key and rejects `(r, s) = (1, 1)`. The names are:
- RSA PKCS#1 and ECDSA: their standard names, such as `SHA256withRSA` and `SHA256withECDSA`.
- `id-RSASSA-PSS`: `RSASSA-PSS`, with the encoding's parameters set through `PSSParameterSpec`. A provider without it
  but with `SHA256withRSA/PSS`, `SHA384withRSA/PSS` and `SHA512withRSA/PSS`, as Conscrypt registers PSS, runs the one
  for the encoding's hash, with the same `PSSParameterSpec`. A provider with neither the generic name nor all three
  hash-specific ones has `id-RSASSA-PSS` unsupported.
- Ed25519/448, ML-DSA and SLH-DSA: their names, such as `ML-DSA-44` and `SLH-DSA-SHA2-128s`.
- Each composite: its bare OID string, so only a provider registering that OID verifies one.

What these lookups give under Conscrypt 2.9.0 and 2.10.0, and the 20 OIDs `unsupportedOids()` then lists, is in
Appendix A. **Composite encoding, unverified:** the probe checks only that a service exists, so if Conscrypt's
composite key and signature encodings differ from RFC 10073 (not checked, Appendix A), the probe reports the OID supported and a real RFC 10073 certificate is
`INVALID` (its key does not decode or its signature does not verify), not `UNSUPPORTED`.

**Purity gate.** `linuxX64()` only when `revokt.purityGate` is present; never published; BCV
`klib { enabled = false }`. The expect/actual pairs left in commonMain (`lruMap`, `isFatal` and `restoreInterrupt`,
`canonicalSubject`) exist so that this compile covers the walker and the content-signature and x5u logic.
Generation publication is a `@Volatile` reference whose only writers are
the single-parallelism loader dispatcher and, in the sole-seed synchronous path of §4 S, the `start()`
caller's thread before any loader task exists; never two at once.

Dependency and version choices: Okio internal only; no JSON library (§7.1); Kotlin floor 2.3; stable stdlib types in
Kotlin-facing signatures with `java.time` and `long` overloads; no third-party or unstable stdlib types in public
signatures; minSdk 28; JVM bytecode 17, which Android consumers dex with AGP 8.10.0 or later, the first release that
builds every Android artifact, measured by the 0.3 consumer fixture (Appendix A), while the JVM artifacts call no JDK
API above API 28 (animal-sniffer against an API-28 signature, CONTRIBUTING); compile against OkHttp 4.12 and the Okio
3.x floor.

**License: Apache-2.0** for every published artifact except `revokt-clubcard` (MPL-2.0) and, if
the §12 trigger fires, `revokt-engine-upki` and its `revokt-upki-shim`. Data artifacts: "no copyright claimed; contains Mozilla
Remote Settings data", carried in the seed jar as its manifest's `Revokt-Data-License` and as `META-INF/LICENSE-DATA`
(`DataArtifactPluginFunctionalTest`); in 0.2 they are GitHub release assets with attestations, not on Maven Central, so
they have no POM. Why Apache over MIT: [core-rationale.md §3](../design/core-rationale.md#3-modules-dependencies-and-licensing).

**`revokt-clubcard`: MPL-2.0 port**, about 44 KB of Rust, contained per §3.1, replaceable later.

### 3.1 Containing the MPL port

Project rules, kept with their item numbers in [CONTRIBUTING §10.1](../../CONTRIBUTING.md#101-containing-the-mpl-port-spec-31);
"§3.1 item N" anywhere means that list's item N.

### 3.2 `RevocationEngine` and the upki-backed engine

```kotlin
@RevoktInternalApi interface RevocationEngine : AutoCloseable {
    val formats: Set<FilterFormat>                                   // the same at every read; a generation with any filter (the full or a delta) in another format is never offered to prepare() (§6.5 format check)
    val name: String get() = this::class.simpleName ?: "anonymous"   // the class's simple name, or "anonymous" when the class has none; Finding.EngineError.engineName on every ENGINE_ERROR whose producer is ENGINE (§4, §5.5), so never null there; the Kotlin engine returns "kotlin", the upki engine "upki"; must not throw, and is the same at every read; on Android under R8, which renames classes, an engine overrides it with a stable string
    fun prepare(generation: GenerationFiles): PreparedGeneration     // serialised: the loader dispatcher, or the start() caller's thread in the sole-seed synchronous path (§4 S), never concurrently; decodes and validates; throws on a corrupt generation and after close(); no generation prepared before is touched, and the engine publishes none: what evaluations query is the generation snapshot's ("Ownership" below)
}
@RevoktInternalApi interface PreparedGeneration : AutoCloseable {   // one immutable generation, queryable from prepare() on; RevocationEngine.close() is idempotent; an engine instance may be injected into one Revokt only, ever (R: build() throws on a second; a weak identity registry, so an engine's own equals is not consulted; a build() that throws registers nothing)
    val generationId: String; val coverageEndMillis: Long?           // its own; null when the engine cannot tell; the loader reads coverageEndMillis once, right after prepare() (§6.5)
    fun query(q: CrliteQuery): CrliteQueryResult                     // the only engine input, extracted by revokt's parser from the path-verified leaf and issuer (§5.1) for every engine, so an engine swap cannot change what is looked up; answers against this generation alone; called concurrently from connection threads; throws nothing but a fatal error (§5.5); precedence, fixed for every engine: after the engine's close(), or once discarded → ENGINE_ERROR; q.scts empty → NO_SCTS; else the §6.2 aggregate
    fun close()                                                      // discards it: the loader's, for a generation no evaluation could read; never called on a published one, which the engine's close() ends; idempotent
}
@RevoktInternalApi enum class FilterFormat { V3, V4 }                                          // growable; with the seam's other data types (GenerationFiles, CrliteQuery, CrliteSct), @RevoktInternalApi, since only the seam uses them (#221)
enum class CrliteQueryResult { NOT_REVOKED, REVOKED, NOT_COVERED, NOT_ENROLLED, NO_SCTS, NO_DATA, ENGINE_ERROR }   // growable; the only CRLite status type
@RevoktInternalApi class GenerationFiles internal constructor(…) {   // always C2SP layout: "index.bin" plus the files it names; internal Builder; jvmMain: @RevoktInternalApi object JvmGenerationFiles { @JvmStatic fun fromDirectory(dir: java.nio.file.Path, dataset: Dataset, format: FilterFormat): GenerationFiles }, so an engine is testable against the §9 corpus images from revokt-engine alone
    val generationId: String; val dataset: Dataset; val format: FilterFormat   // the full filter's encoding; each filter is read in its own (mixed encodings allowed), and every one is in the engine's formats (§6.5 format check)
    val names: Set<String>; fun bytes(name: String): ByteArray /* fresh copy; a disk-backed implementation later is not a break */; fun sha256(name: String): ByteArray /* content hash, computed once by the loader */; val sourceTimestampMillis: Long }
@RevoktInternalApi class CrliteSct private constructor(…) { val logId: ByteArray /* 32 bytes */; val timestampMillis: Long /* RFC 6962 u64 carried in Long; compared with java.lang.Long.compareUnsigned */ }   // internal Builder
@RevoktInternalApi class CrliteQuery private constructor(…) {        // growable value-semantics class (internal builder); a field added in a minor does not break engines
    val issuerSpkiHash: ByteArray /* SHA-256 of the issuer's SPKI TLV */; val serial: ByteArray /* rawSerial: DER INTEGER content bytes as encoded (the producer's RawValue.Bytes, §9.2) */; val scts: List<CrliteSct> /* order not significant; empty when no SCT extension has a list that parses under §9.2 (absent, or for example empty, a first item that fails, an inner identifier other than 0x04; §9.2 states every case); a list that fails later keeps the items before the failure */ }
```

**Seam.** The seam is internal: `RevocationEngine`, `PreparedGeneration`, `KotlinRevocationEngine` and
`Revokt.Builder.revocationEngine(engine: RevocationEngine)` are `@RevoktInternalApi` (§3.1 item 4), for revokt's own tests, `FakeRevokt`
([testing.md](testing.md)) and the CI-only upki engine, which is the differential test of test-plan.md §9.3. The builder defaults to the
Kotlin engine (`formats = {V3, V4}`, `name = "kotlin"`). Publishing the seam is revisited only if a real second engine
appears. The
updater builds `index.bin` itself for Remote Settings generations (the channel's one full filter and every delta,
ordered by time, with their coverage; `parent` is not read, §6.5), so every `GenerationFiles` is a directory image any C2SP reader accepts; the
only engine-specific property is `format`. **`index.bin` consistency.** The loader builds every `index.bin` it
installs, so each is **selection-equivalent** by construction: for every log id and every timestamp (inclusive at both
ends, overlapping windows allowed), the set of filters the `index.bin` log directory names for that
(log id, timestamp) equals the set of referenced filters whose own coverage map contains it, i.e. every
directory entry lies within its filter's window and every filter's window is exactly covered by its entries. A
seed's `index.bin` is rebuilt and byte-compared, and a mismatch installs nothing (`SEED_UNREADABLE`). **Every
`index.bin` revokt's loader reads (a seed's) is at most 1 MiB, checked before it is parsed;
revokt never fetches an `index.bin`** (the seed's cap, §6.5, applied to every source; an injected engine's own reads
are its concern): over the cap, a seed is `SEED_UNREADABLE`. **An `index.bin` the loader builds** for a Remote Settings
generation that is over 1 MiB fails the install before the generation file is written: `SyncOutcome.FAILED` with
`SyncStopReason.INDEX_INCONSISTENT`, so the loader never writes a generation it could not reload. A stored generation's
`index.bin`, rebuilt at every load (§6.5 Load), that is over 1 MiB is a failed load in the recovery chain. **revokt's index reader takes only the magic `upkiidx1`**
(C2SP `upki-revocation@v1.0.0`); the legacy `upkiidx0` that upki v1.0.5 also reads is rejected as malformed, with the
outcome of a mismatch (Appendix A); why selection equivalence makes the two engines agree:
[core-rationale.md §3.2](../design/core-rationale.md#32-revocationengine-and-the-upki-backed-engine). **A fetched generation with any placed filter (the full or a delta) whose encoding the
engine does not list is `SyncOutcome.FAILED` with `SyncStopReason.FORMAT_UNSUPPORTED`**
(every filter, not only the full, is checked, and the previous generation stays live), counts toward `consecutiveFailures`
and `signedSourceFailing`, and advances nothing (never a silent skip; a seed in such a format is
`SEED_UNREADABLE` at `start()`, §6.5; for fetching sources `validate()` warns or errors up front, §4 V `FORMAT_UNSUPPORTED`). **The seam carries `Dataset.CRLITE` only**: the loader
offers `prepare()` only generations whose `dataset == CRLITE`; every other dataset (M2 preload,
OneCRL, CRLSet, denylist; M3 log lists; M4 distrust; M5 MTC revoked ranges) is consumed by revokt's
own evaluators and never crosses this interface, so `GenerationFiles.dataset` is `CRLITE` for every
value an engine receives and `formats` is a CRLite-format set; a later pluggable evaluator for
another layer is a separate interface with its own builder method, never a widening of
`RevocationEngine`. The engine's
`close()` waits for its generations' in-flight `query` calls, at most `ENGINE_CLOSE_DRAIN` (5 s), then proceeds; a query still running after that answers `ENGINE_ERROR`, short of a fatal error, which propagates. A query
is complete at its last read of the engine's closed flag: one that read it unset may still return its answer after
`close()` has given up on the drain. **Ownership**:
`Revokt` owns the engine whether defaulted or injected and closes it last (§5.1 lifecycle). The published generation
snapshot's `CRLITE` entry holds the prepared generation itself, present exactly when the entry has a generation id and
with that id, and its coverage end (`GenerationSnapshotTest`). **One evaluation uses one `CRLITE` generation**: the one
its single snapshot read holds (§5.1 flow step 2) answers for every issuer key, whatever is published, reset or
installed meanwhile (`OneGenerationTest`). Until the published reference holds a prepared generation the loader
discards it on any failure, once; from then on only the engine's `close()` ends it, even when the publish then throws.
Which of the two applies is decided by the identity of the generation the published reference holds, never by its id,
which two prepared generations can share (`InstallTest`). An engine need not keep a reference to what it prepared: the
Kotlin engine keeps none, so a replaced generation goes with the last evaluation that read it. `NO_SCTS` means
an empty `q.scts`, which revokt's parser passes whenever no SCT extension's list parses (`CrliteQuery.scts` above; §10 item 7); the Kotlin engine answers
`NO_SCTS` on it, the upki engine `NOT_COVERED` (one equivalence class, test-plan.md §9.3).

The upki adapter (`revokt-engine-upki`) and the cross-engine equivalence classes are CI-only test infrastructure:
[test-plan.md §9.3](test-plan.md#93-the-upki-backed-engine-and-the-cross-engine-suite-ci-only).

## 4. Public API (sketch, M1 surface)

One configuration surface: fluent `Builder` classes (`fun channel(c: CrliteChannel): Builder`, …);
`Revokt(block)`, `sources { }`, `limits { }` and the assignment-style `var`s shown below are `@JvmSynthetic` sugar
over the same builder; the Java forms of the two blocks are `Revokt.Builder`'s flat `remoteSettings(…)`, `seed(…)`, `maxFilterBytes(…)`, `maxJsonBytes(…)`, `maxX5uBytes(…)` and `maxChangesetRecords(…)`, and [M2] `crlSet(…)`, `maxCrxBytes(…)` and `maxPreloadRecords(…)`, one source of each kind, a later call replacing an earlier one (`RevoktBuilderTest`). Every public value or output type, including every `Finding` subclass, is a final class with a private
constructor, content-based `equals`/`hashCode`/`toString` (timing fields excluded: a timing field is a measured duration, such as
`Verdict.elapsedNanos`; timestamps such as `atMillis` and `createdMillis` take part). An input type (`RevoktPolicy`,
`MozillaRemoteSettings`, `EvaluationRequest`, `FetchResponse`) has a nested `Builder` and `newBuilder()` (`Staleness` has
factories); service types such as `AndroidHttpFetcher()`, `JcaSignatureVerifier()` and exceptions have public
constructors. An output type (`Verdict.*`, every `Finding`, `ExemptionContext`, `PresentedChain`, `PolicyDiagnostic`,
`FetchRequest`; [0.3] `RevoktEvent`, `RevoktCounters`, `RevoktState`, `TrustManagerStatus`, `SyncResult`, `RevoktWarning`) is
built only by revokt: its builder and `newBuilder()` are internal, and the test factories a consumer's fakes need come
with `revokt-testing` ([testing.md](testing.md)). **First-consumer rule**: a type, member or
enum value is public only once a public member produces or consumes it; until then it is `internal`, or
`@RevoktInternalApi` where another revokt module or the CI-only upki engine uses it, and making it public later is
never a break. The API dumps (`apiCheck`) and the vocabulary pins (`PolicyVocabularyTest`, `FindingTest`) record it. `Finding` is an abstract class with a private constructor, **growable** (a subtype may be added in a minor; a `when` expression over it needs an `else` branch, and a `when` statement may name only some subtypes); `Verdict` is closed. No data classes, no inline value classes. **Public type rule**: stable stdlib types
in Kotlin-facing signatures; `java.time` and `long` overloads for Java; one functional type per
member; kotlinx-coroutines is the one non-stdlib dependency in signatures, with a listener or
`CompletableFuture` alternative for each member. `HttpFetcher.fetch`, `SeedOpener.open` and `PlatformTrust`'s chain methods
declare their checked exceptions (`@Throws`), as do revokt's implementations of them and every check of `RevoktTrustManager`.
A platform that cannot make its default trust manager or a TLS context is no case an app handles: `defaultDelegate()`,
`build()` and `sslContext()` throw an `IllegalStateException` with the cause (`NoPlatformTlsTest`). In the types of the
API dumps, a constructor that only revokt calls is private, since Java can call a Kotlin `internal` one. An interface with a
default method has no `DefaultImpls` class (`JavaSurfaceTest`). `Revokt` is the JVM facade in `revokt-jsse`.

```kotlin
val revokt = Revokt {
    channel = CrliteChannel.COMPAT                      // enum class CrliteChannel { COMPAT, DEFAULT } (growable); mandatory iff a CRLite source is configured (a seed counts, the default SeedSource.bundled() included, so only seed(SeedSource.none()) with no remoteSettings builds without a channel); R: build() throws when unset (the consumer chooses); channel-less datasets (M2+) use the literal store segment `all`
    storage = AndroidStorage.noBackup(context, "revokt")   // [0.3] a RevoktStorage? (Java: storage(RevoktStorage)); on the JVM JvmStorage.directory(path); null, the default, is a fresh RevoktStorage.inMemory() at each build() (§3); 0.2 has no member and runs on RevoktStorage.inMemory() (§11)
    platformTrust = AndroidPlatformTrust()              // @RevoktInternalApi (§3): an app passes its own trust manager as the delegate instead; default: auto-detected (AndroidPlatformTrust on an Android runtime, §4 R PLATFORM_TRUST_MISMATCH, else JvmPlatformTrust); R: on Android any other throws, so an app without revokt-android does
    signatureVerifier = JcaSignatureVerifier()
    revocationEngine = KotlinRevocationEngine()           // default; @RevoktInternalApi, the §3.2 seam
    clock = Clock.System                                // kotlin.time.Clock, stable from Kotlin 2.3; Java: clock(java.time.Clock); the monotonic deadlines read an internal TimeSource (a test seam)
    sources { remoteSettings(MozillaRemoteSettings.DEFAULT); seed(SeedSource.fromResource("/revokt/seed-compat.zip")) }   // seed default when none is configured: SeedSource.bundled(), resolved at build(): /revokt/seed-<channel>.zip from the revokt-seed-<channel> jar (§6.5; the quickstarts bundle it); absent from the classpath → no seed source, and validate() emits NO_DATA_REJECTS_WITHOUT_LOCAL_DATA; present but unreadable → SEED_UNREADABLE at start() (§4 S bullet); seed(SeedSource.none()) opts out explicitly. No fetching source is configured by default (a library never opens the network unasked); a required dataset with local data and no fetching source is V NO_FETCHING_SOURCE (below). R: every source URL (baseUrl, a pinned attachmentBaseUrl) is an absolute https URL (the scheme in any case, as JdkHttpFetcher reads it) whose host is a DNS name or an IP literal (java.net.URI's server authority, so a name with an underscore is refused: public CAs issue no certificate for one, and the fetch would fail its host check), no userinfo, no query or fragment (the client appends each request's path to it) and any port from 1 to 65535 or none, read by java.net.URI, else build() throws, its message naming the field and the rule, never the URL or any part of it (a rejected URL may carry credentials) (NSC blocks cleartext on API 28+, the JVM does not; `RevoktBuilderTest`).
    logger = RevoktLoggers.jul()                        // RevoktLogger; default auto-detected (§3)
    policy = RevoktPolicy.DEFAULT                       // or STRICT; RevoktPolicy.DEFAULT.newBuilder().rule(Rule.NO_SCTS, REJECT).exempt(Rule.NO_SCTS, …).staleness(Dataset.CRLITE, Staleness.ofMillis(3.days.inWholeMilliseconds, null))
    enforcement = Enforcement.ENFORCE
    initialDataWait(2.seconds)                                // Java: initialDataWait(java.time.Duration) / initialDataWaitMillis(long); default 2 s on the JVM; on Android RevoktLimits.INITIAL_DATA_WAIT_<CHANNEL>, measured (§5.1); a deadline in whole milliseconds, truncated toward zero, and both forms throw IllegalArgumentException for any negative duration (a sub-millisecond one included), an infinite one, and one beyond Long milliseconds
    ioDispatcher = Dispatchers.IO                       // fetch I/O; Java: ioExecutor(Executor). The loader dispatcher is internal, single-parallelism. The dispatcher or executor must not run tasks inline (Dispatchers.Unconfined, Executor { it.run() }, Guava's directExecutor()): an inline one runs each fetch on the loader thread, which blocks before the per-fetch timeout (FetchRequest.timeoutMillis) can be applied
    limits { maxFilterBytes = 32L shl 20; maxTrustManagers = 64 }   // download and record caps (MAX_FILTER_BYTES, MAX_JSON_BYTES, MAX_X5U_BYTES, MAX_CHANGESET_RECORDS, the four public RevoktLimits members; M2 adds MAX_CRX_BYTES as maxCrxBytes and MAX_PRELOAD_RECORDS as maxPreloadRecords) are overridable upward only (R: a lower value throws IllegalArgumentException from build()); maxTrustManagers [0.3] in both directions, ≥ 1; walker budgets are internal constants. MAX_FILTER_BYTES also caps SIGNED bodies (§5.1 limits table)
    http = OkHttpFetcher(baseClient)                     // an HttpFetcher, over the platform's TLS and trust manager or the base client's; default on the JVM: JdkHttpFetcher (ProxySelector.getDefault() and a per-connection HttpURLConnection.setAuthenticator that answers RequestorType.PROXY only, JDK 9+, so a trusted intercepting proxy cannot harvest default credentials; a 401/407 is FAILED; revokt configures no proxy; Basic auth to an HTTPS tunnel is disabled by the JDK unless jdk.http.auth.tunneling.disabledSchemes is cleared; proxy-authenticated fleets use OkHttpFetcher with proxyAuthenticator; setInstanceFollowRedirects(false); setUseCaches(false); https only; every handshake over HttpsURLConnection.getDefaultSSLSocketFactory(), read at each fetch; the host is matched against the peer certificate by HttpsURLConnection after every handshake, resumed ones included, with a per-connection hostname verifier that refuses any mismatch, so neither a global HttpsURLConnection.setDefaultHostnameVerifier nor a session another connection cached turns the check off, and a default factory whose sockets come with an endpoint identification algorithm already set, which would skip that check, is refused; it sends Accept-Encoding: gzip whatever the request's headers say, inflates a gzip body under maxBodyBytes and drops Content-Encoding and Content-Length from the response it returns, and any other Content-Encoding throws; timeoutMillis is its connect and read timeout and the deadline of the whole fetch, at which a daemon thread of that fetch closes the connection, so a proxy's answer to CONNECT, a handshake, headers or a body that trickle in or never end, or a peer that blocks its writes, cannot hold it (TLS is always layered over a plain socket, whose close never waits for a blocked write as an SSLSocket's does), and the fetch throws SocketTimeoutException (`JdkHttpFetcherDeadlineTest`; a host name lookup, which nothing can cut short, is the resolver's to bound); an interrupt seen before connecting or between body reads disconnects and throws InterruptedIOException; it sends Connection: close and disconnects after each fetch, so no connection outlives its fetch where the server honours the header; a JVM default CookieHandler and the JDK's transparent Negotiate or NTLM answer to a 401 have no per-connection switch, and stay residuals). Default on Android (AndroidPlatformTrust): OkHttpFetcher over a fresh OkHttpClient() when revokt-okhttp resolves (detected by class name), else AndroidHttpFetcher from revokt-android (HttpURLConnection.setAuthenticator does not exist in Android's libcore, so JdkHttpFetcher is never used there; the OkHttp fetcher is preferred for §10 residual 12). OkHttp: the base client's TLS and hostnameVerifier are kept (R: the verifier must be OkHttp's default, or the one `.revokt(…)` sets, which makes the same check; `OkHttpFetcherBuildTest`; a fetch over such a base client throws IOException too, so a fetcher that reaches build() wrapped in another fails closed), and a network interceptor matches the host against the leaf certificate with OkHttp's default verifier before each request is written, whatever verifier the call ended up with, and followRedirects(false), followSslRedirects(false), authenticator(NONE), cookieJar(NO_COOKIES) and cache(null) are forced (§7.1 "redirects are never followed" holds at the transport); proxy, proxyAuthenticator, dns, interceptors and certificatePinner are inherited and consumer-owned: application and network interceptors see every revokt request, so the consumer must not attach credential-adding interceptors to the base client (the README warns); on OkHttp 5 an application interceptor can also replace the call's settings (Interceptor.Chain.withCache, withCookieJar, withSslSocketFactory and the other with* overrides), and apart from the hostname recheck and the unanswered 401 and 407 above, which run after any override, those are consumer-owned too (the README warns); https only; a 401 or 407 from the server is returned with its status and headers and no body, stopped by a last network interceptor before OkHttp's authenticators see it, and so is a proxy's 407 to the CONNECT that the base client's proxyAuthenticator does not answer; any Accept-Encoding in the request is dropped, so OkHttp asks for gzip and inflates, the body is read under maxBodyBytes after inflating, a body still marked gzip is inflated under it too, and any other Content-Encoding throws; timeoutMillis is the call timeout, which bounds the body read too, and an interrupt seen before the call or between body reads throws InterruptedIOException (`OkHttpFetcherTest`). With remoteSettings(MozillaRemoteSettings.DEFAULT) the fetcher contacts firefox.settings.services.mozilla.com and hosts under cdn.mozilla.net, today firefox-settings-attachments.cdn.mozilla.net and content-signature-2.cdn.mozilla.net (the NSC and egress allowlist, §7.1)
    // JdkHttpFetcher, OkHttpFetcher and KtorHttpFetcher share the public type CheckedHttpFetcher, whose one member, build()'s check, is @RevoktInternalApi: Kotlin infers that type for `if (a) OkHttpFetcher(c) else JdkHttpFetcher()`, so using it needs no opt-in
    // R [0.3]: build() throws IllegalArgumentException for a fetcher behind a revokt trust manager: an OkHttp base client whose x509TrustManager is a RevoktTrustManager, or an OkHttp base client or JdkHttpFetcher over a revokt socket factory (.revokt(...)'s, sslContext()'s; `JdkHttpFetcherLockoutTest`; Ktor: ktor.md); the feed waits on the data it produces, and a revoked feed host would stop its own fetches (§10 "No self-lockout")
}
revokt.start(); revokt.close()                          // Revokt : AutoCloseable; Java entry Revokt.builder(); DSL vars carry @get:JvmSynthetic @set:JvmSynthetic; idempotent; lifecycle CREATED → STARTED → CLOSED (§5.1). [0.3] start() returns Unit, its diagnostics only on state (RevoktState.diagnostics and warnings, `RevoktStateTest`). start() throws IllegalStateException on a validate() ERROR, SEED_CHANNEL_MISMATCH, a consumer trust manager's pre-start anchor snapshot build failure, a second instance on the same storage identity in this process, a call from a thread holding the factory lock, or, under ENFORCE with outcome(NO_DATA) == REJECT, SEED_UNREADABLE when the seed is the only local data source of a required dataset, CRLITE or (from a seedFormat 2 seed) ONECRL (verified synchronously inside start() in that configuration, §4 S bullet); stays CREATED and may be retried. close() on the loader thread or from a thread holding the factory lock throws IllegalStateException (listener executors are never the loader; syncAsync(), resetStoredDataAsync() and readyFuture() are completed by `ioExecutor.execute { future.complete(v) }` / `completeExceptionally(t)`, the Java 8 shape (never `CompletableFuture.completeAsync`, `orTimeout` or any other API-31+ member: minSdk is 28, core-library desugaring does not cover them, and an API-28 instrumented fixture plus an Android Lint `NewApi` check on a minSdk-28 consumer of revokt-jsse guard it), so dependent stages never run on the loader; each call returns a fresh dependent future (`internal.thenApply { it }`), so a consumer's cancel()/complete() cannot corrupt readiness; close() completes a pending syncAsync()/resetStoredDataAsync() exceptionally as it does readyFuture()); a start() whose loader join observes CLOSED returns normally on a CLOSED instance whose readyFuture() has failed
fun startAsync(): CompletableFuture<Void>   // [0.3] start() on revokt's own start thread, a daemon `revokt-start-<build sequence>` that a call in CREATED with no attempt in flight starts, never the caller's or a pool's, so it returns at once, the Android main thread included (`RevoktStartAsyncTest`, `RevoktStartAsyncMainThreadTest`, `AndroidWiringStrictModeTest`); start()'s caller checks run on the calling thread first: from start()'s own thread or a thread holding the factory lock, a future failed at once with start()'s IllegalStateException and no thread; completed on ioExecutor as syncAsync() is, normally when start() returns and exceptionally with what start() throws (SEED_CHANNEL_MISMATCH, IllegalStateException("closed") when close() cancelled the sole-seed decode), logged once at WARN and never through the default uncaught-exception handler; every call while an attempt is in flight, concurrent first calls included, gets a future of that attempt; in STARTED a completed future, after close() a failed one, and no thread, also while close() waits for an attempt that itself ends normally; what constructing or starting the thread throws fails the future, and a later call starts afresh; an attempt has ended before its failure is logged, and a call from the logger gets that failure, with no attempt; close() meets the attempt as it meets a blocking start() (one during its join completes it normally) and then waits for the start thread, which holds nothing by then, to end; a get() from the only thread of a single-thread ioExecutor deadlocks, as for syncAsync() (`RevoktStartAsyncTest`)
suspend fun Revokt.awaitReady(); fun readyFuture(): CompletableFuture<Void>          // completes when RevoktState.ready first becomes true; no internal deadline; close() completes it exceptionally with IllegalStateException("closed") and the suspend form throws CancellationException, unless a ready state was published by the time close() completes the readiness futures (§5.1), whichever thread published it and whatever replaced it: the future then completes normally (`ReadinessPublicationTest`)
fun interface Revokt.Provider { fun revokt(): Revokt }       // may return a CREATED or STARTED instance (the WorkManager worker starts a CREATED one itself, §3; a CLOSED one is Result.failure()); a direct sync() in CREATED or CLOSED throws IllegalStateException
suspend fun Revokt.sync(): SyncResult; fun syncAsync(): CompletableFuture<SyncResult>; fun syncBlocking(): SyncResult   // an explicit call is never gated (§5.1 "The due-time gate"; `SyncGateTest`); with no fetching source configured, sync() re-opens the seed source and loads it under the seed-load rule (§6.5): a seed newer than the live generation installs, INSTALLED (an air-gapped refresh: replace the seed artifact, call sync(); the watermark is never lowered while a generation is live), and a stored generation the adopt scan adopts is served, INSTALLED with its id; beside a pointer that cannot be trusted, a served generation not older than the seed is re-pointed to, UNCHANGED; else UNCHANGED, with only the attempt and the success written to updater.json and no generation, blob or pointer; either way it is a completed attempt (§8 STALE gate, datasetLastAttemptAtMillis); a seed that opens no archive or does not load, one for another channel included, is FAILED with SEED_UNREADABLE: no generation is installed, updater.json and the pointer are untouched, and the live generation is kept, logged and never a RevoktState warning (`CrliteRuntimeSeedSyncTest`); a call that arrives while a sync is queued or running, the start task's first sync included, gets that sync's SyncResult and queues no sync of its own (`RevoktSyncTest`); a sync that throws before it ends is FAILED with INTERNAL_ERROR and the throwable as its cause, while a throw after it ended (logging its result, opening the STALE gate, computing the next poll) keeps its result, and the next sync is in 15 min (`CrliteRuntimeSyncResultTest` "an unresolved store read fails a sync with STORE_FAILED, and a fatal re-read with INTERNAL_ERROR", "a throw after the sync ended keeps its result, and the next sync is in 15 min"); a call whose sync never ran (its clock read threw, or the start task's store step threw a fatal error) completes with that throwable, a clock's InterruptedException wrapped in IllegalStateException since the caller was not interrupted (`RevoktSyncTest` "a sync whose clock throws fails the call with that throwable, and an interrupted clock with an ISE", "a call joined to a start task whose first sync never ran fails with the clock's throwable", "a call joined to a start task whose clock was interrupted fails with an ISE, as a later sync's does"; `CrliteRuntimeSyncResultTest` "a start task whose store step throws a fatal error runs no first sync and says why"); a completion the I/O executor throws on, or would run inline on the loader, runs on the common pool (`RevoktSyncTest` "a dispatcher that throws on dispatch still completes the call, off the loader, and is logged", "an inline io dispatcher never runs a caller's stages on the loader"); syncBlocking() on the loader thread throws IllegalStateException instead of waiting for itself (`RevoktSyncTest` "syncBlocking on the loader thread throws instead of waiting for itself"), and an interrupt throws InterruptedException and leaves the sync running (`RevoktSyncTest` "an interrupted syncBlocking throws InterruptedException and leaves the sync running"); close() fails a pending call of every form with IllegalStateException("closed"), the suspend sync() included (`RevoktSyncTest` "close with a pending syncAsync completes it exceptionally")
suspend fun resetStoredData(); fun resetStoredDataBlocking(); fun resetStoredDataAsync(): CompletableFuture<Void>   // STARTED only; runs on the loader after any in-flight install; deletes every key names() lists except store.version (never `.lock`; updater.json included: the rollback watermark restarts from the seed's timestamp, or from zero with SeedSource.none(), §10) while the published generation stays served (DataState.pending stays false while a generation is published), re-runs the loader start task (the seed) as with no generation loaded, into a private reference, and swaps old → new atomically (generationEpoch++ then): that swap, at CRLITE's publish and before its pointer flip, is the reset's commit; a delete that throws, or a re-run left unresolved before the commit, keeps the live generation and fails the call (`ResetStoredDataTest`), and so does a swap that throws, whether evaluations can read the new snapshot by then (it stays served) or not (the old one stays; `OneGenerationTest`); only when no local source yields a generation does it publish the empty snapshot (generationEpoch++); an evaluation that read the old snapshot finishes on the old generation, whose answers a reset does not end (step 7 never queries without a generation); a concurrent handshake is never NO_DATA while the previous generation existed; schedules the first sync before completing; anchor snapshots keep their anchors untouched, and [M2] a reset that leaves no `INTERMEDIATES` generation unpublishes the preload set, every index republished with none under a new `AnchorSnapshot.id` (§7.4)
var revokt.enforcement: Enforcement                     // @Volatile, read once per handshake (that one value drives step 0, step 4 and RevoktEvent.enforcement); the enforcement and policy setters serialise under one lock and validate the (enforcement, policy) pair that will be published; the enforcement and the (policy, policyEpoch) pair are published together as one @Volatile holder, which a handshake reads once, so its event never carries a combination no setter published (`RevoktSettersTest` "a handshake's event never carries an (enforcement, policyEpoch) pair that was never published"); either setter called from start()'s own thread throws IllegalStateException (`RevoktSettersTest` "a setter called on start()'s own thread throws IllegalStateException"); start() reads the holder again just before its flip, and a setter call from another thread that changed whether the seed loads synchronously (§4 S bullet) makes start() throw IllegalStateException, the instance staying CREATED (`RevoktSettersTest` "a setter call during start() that changes the sole-seed decision makes start() throw, and it stays CREATED"); setter runs validate(); throws IllegalStateException with the same messages; allowed in any lifecycle state, takes effect at the next handshake in STARTED; in STARTED a flip to ENFORCE with outcome(NO_DATA) == REJECT and a required dataset whose DataState has generationId == null, pending == false and a SEED_UNREADABLE/STORE_UNREADABLE warning for its sole local source is refused with ERROR NO_DATA_AT_FLIP (V bullet below); while pending == true the flip is accepted
var revokt.policy: RevoktPolicy                         // runtime-replaceable with the enforcement setter's contract (runs validate(enforcement), throws on ERROR, any lifecycle state, next handshake); it turns one rule off at runtime, a non-exemptable one too, except that under ENFORCE an EVIDENCE rule the preset rejects cannot be lowered (EVIDENCE_LOWERED_BELOW_PRESET below), so for those the switch is enforcement; under pkixFallback(false) the setter also runs build()'s R check and throws IllegalStateException for a policy whose outcome(NO_ISSUER) == ALLOW, under every enforcement, leaving the policy and policyEpoch unchanged (`RevoktSettersTest` "under pkixFallback(false) a policy allowing NO_ISSUER is refused under any enforcement"); the setter runs the NO_DATA_AT_FLIP check against (current enforcement, new policy) and is refused under the same conditions; the setter recomputes and publishes RevoktState.ready (awaitReady() must not hang after a change that empties requiredDatasets); flow step 0's needsData is recomputed at the next handshake; the setter publishes (policy, policyEpoch) as one @Volatile pair, read once per handshake (at flow step 0 when it runs, else at step 2) and threaded through steps 3, 7, 8, the exemptions, like enforcement; policyEpoch (public on RevoktEvent; process-local, not stable across processes, like AnchorSnapshot.id) lets OBSERVE would-rejects be attributed across policy changes
var revokt.shadowPolicy: RevoktPolicy?                  // builder shadowPolicy(p) too; default null. The measurement path from DEFAULT to STRICT (or to a new rule's REJECT) without OBSERVE: on every evaluation, after the enforced verdict is final, decision steps 7–8 are re-run under the shadow policy over the same path status, CRLite results and generation snapshot (no second walk, no second engine query; when either policy has a distrust condition the two can report different paths, so the path rules run again for the shadow, §4.1 "In the shadow"; the shadow policy's own requiredDatasets, staleness map, outcomes and exemptions apply; a throwing shadow exemption is not exempt plus a shadow-only EngineError), yielding RevoktEvent.shadowVerdict and RevoktCounters.shadowWouldRejects: Map<Rule, Long> keyed by the shadow verdict's rule; the shadow never throws, never waits (step 0 is the enforced policy's) and never changes the enforced verdict; shadowPolicy is published and read once at flow step 0 or 2 beside the policy pair, threaded through step 3a; the setter takes the same lock as the two setters; the shadow is validated under OBSERVE semantics (its diagnostics are WARNINGs, never thrown and never copied to RevoktState.diagnostics, logged at WARN through RevoktLogger by the setter: a shadow must be measurable on a fleet that has not yet shipped the seed STRICT would require); the shadow runs under ENFORCE and OBSERVE (not OFF, where steps 2–4 do not run), after the enforced catch boundary has closed, under its own boundary (§5.5), and touches nothing but shadowWouldRejects and RevoktEvent.shadowVerdict (never fired, exempted, the per-dataset maps or event priority); it computes its own data rules from the same generation snapshot under its own requiredDatasets and staleness map
fun revokt.validate(enforcement: Enforcement): List<PolicyDiagnostic>   // the setter throws iff any ERROR; validateOrThrow(enforcement) for Java, IllegalStateException iff any ERROR; the configuration's codes first, in the order the V bullets below list them, then the policy's own, then IO_DISPATCHER_UNCONFINED (`RevoktValidateTest`)
fun revokt.counters(): RevoktCounters                       // cheap snapshot; counters monotonic since build() for unevaluated, since start() for every other
val revokt.state: StateFlow<RevoktState>                // slow-changing fields only; Java: RevoktListener.onStateChanged. CREATED until start(); published by start() once its lock is released, by the loader once the start task's store step has installed or served what it could (before the first sync's fetches) and at each sync's end (before the sync() calls that joined it complete, so a caller reads its result on state), and by close() once it is done; a start task that ends within initialDataWait has published its final state when start() returns; a publish reads no clock of its own, its ages and time-based conditions are at the step's clock reading (`RevoktStateTest`, `CrliteRuntimeStateTest`)
fun addListener(listener: RevoktListener, executor: Executor); fun removeListener(listener: RevoktListener)   // a listener already registered (the same instance, ===) makes addListener a no-op, so nothing is delivered or counted twice, and one removeListener removes it (`RevoktListenerTest`)
val revokt.trustManager: RevoktTrustManager               // the single memoised instance over platformTrust.defaultDelegate(); the delegate is captured at build(), the RevoktTrustManager is created on the first read of this property or the first null-delegate wiring (lazily, under the factory lock; in STARTED with its snapshot), so a seed-only configuration over an empty default trust store starts (fixture (h)) and throws only once something asks for the instance; created in `STARTED`, it takes the snapshot `start()` built over that delegate when there is one, so it and `Evaluator.evaluate` walk against one snapshot
fun revokt.trustManager(delegate: X509TrustManager): RevoktTrustManager   // RevoktTrustManager is a final class extending X509ExtendedTrustManager. In STARTED builds the anchor snapshot synchronously inside the factory lock (§5.1 "Anchor snapshot"); a plain delegate (JVM) → IllegalArgumentException; a throwing getAcceptedIssuers() or an empty anchor set → IllegalStateException; nothing registered in either case
val revokt.evaluator: Evaluator; fun Revokt.Builder.pkixFallback(enabled: Boolean): Builder   // default true; Evaluator.evaluate walks against revokt.trustManager's anchor snapshot (created lazily as above; one @Volatile read at entry, its id reported as anchorSnapshotId); outside STARTED it throws IllegalStateException (there is no step 1 to fall back to)
class SeedSource private constructor(…) { companion object { fun none(): SeedSource } }   // jvmMain; internal open(): okio.Source? (Okio never appears in a public signature)
// jvmMain: fun interface SeedOpener { @Throws(IOException::class) fun open(): java.io.InputStream? }   // one functional type, usable from Java as a lambda; the companion also has @JvmStatic fun of(opener: SeedOpener): SeedSource /* asset packs, a downloaded seed; re-opened on every start task and sync() seed re-check; wrapped into okio internally */, @JvmStatic fun fromResource(path: String): SeedSource and @JvmStatic fun bundled(): SeedSource /* resolve through SeedSource::class.java.classLoader, then the thread context loader, in that order (app servers) */
// jvmMain: object JvmSeedSource { @JvmStatic fun fromPath(path: java.nio.file.Path): SeedSource }   // mirrors JvmStorage
class MozillaRemoteSettings private constructor(…) { class Builder private constructor() /* from newBuilder() */ { fun baseUrl(url: String): Builder; fun bucket(name: String): Builder /* security-state */; fun collection(dataset: Dataset, name: String): Builder /* cert-revocations; M2: onecrl for ONECRL, onecrl.md §2; intermediates for INTERMEDIATES, §7.4; M3: ct-logs for CT_LOGS, §7.6 */; fun attachmentBaseUrl(url: String?): Builder /* default null: read from the server root's capabilities.attachments.base_url once per sync; a value pins it, §7.1 */; fun allowedDomains(domains: Set<String>): Builder /* default cdn.mozilla.net; a host is allowed when it equals a domain or ends with '.' and one, §7.1 */; fun x5uHostRewrite(from: String, to: String): Builder /* applied to the parsed x5u URI host before the allowedDomains check; domains and rewrite targets are compared exactly, ASCII case included; makes a byte-for-byte reverse proxy of the three Mozilla hosts a supported mirror, §7.1. MozillaRemoteSettings.Builder.build() throws IllegalArgumentException when collection() names a dataset other than CRLITE, ONECRL, INTERMEDIATES and CT_LOGS, the ones a Remote Settings sync reads, when no root is pinned or a pin is not 32 bytes, when allowedDomains does not allow `to`, when an allowedDomains entry is a single label (such as `net`, which would allow a whole top-level domain), and when an allowedDomains entry, or either side of an x5uHostRewrite, is not a host name in the grammar X5uUrl checks at fetch time: labels of 1 to 63 ASCII letters, digits and '-' that start and end with a letter or digit, separated by single dots, a name of at most 253 characters, no trailing dot, and a last label that starts with a letter (so no IP literal, and java.net.URI reads the host); upper case is allowed, since comparison is exact; so build() and the fetch-time check accept the same set  */; fun pinnedRootSpkiSha256s(hashes: Collection<ByteArray>): Builder /* compared by content; at least one, 32 bytes each */; fun userAgent(ua: String): Builder; fun sourceId(id: String): Builder /* default "mozilla-remote-settings"; the updater.json key */; fun build(): MozillaRemoteSettings }; companion object { @JvmField val DEFAULT: MozillaRemoteSettings }; fun newBuilder(): Builder }   // a configuration input with no public getters (the engine reads it; upki's fetch_url is private too), so a mirror is DEFAULT.newBuilder() plus its overrides; the content signature is read from metadata.signatures[], each entry's signature, x5u and mode (an entry is tried when its mode is absent, null or "p384ecdsa", and skipped for any other value; the algorithm is never derived from it); metadata.signature is not read (§7.1)
@JvmOverloads fun revokt.sslContext(delegate: X509TrustManager? = null, keyManagers: Array<KeyManager>? = null): SSLContext
fun RevoktTrustManager.status(): TrustManagerStatus; suspend fun RevoktTrustManager.awaitReady(); fun RevoktTrustManager.readyFuture(): CompletableFuture<Void>   // = the owning Revokt's; kept so a binding that holds only the trust manager can wait
fun RevoktTrustManager.refreshAnchors(): CompletableFuture<Void>   // rebuilds the anchor snapshot on the loader (rate-limited by ANCHOR_REFRESH_MIN_INTERVAL; a failed rebuild keeps the snapshot); for delegates that reload their trust store
@JvmOverloads fun OkHttpClient.Builder.revokt(revokt: Revokt, delegate: X509TrustManager? = null): OkHttpClient.Builder   // a null delegate on every binding resolves to revokt.trustManager, the single memoised instance over platformTrust.defaultDelegate() (captured once per Revokt at build(); on Android ApplicationConfig holds exactly one RootTrustManager per process, so a default trust manager obtained through TrustManagerFactory and passed explicitly is === the captured delegate and resolves to the same instance, counting once); only distinct explicit delegates create further instances, so the cap counts delegates, not clients. Call it last on the builder: a later sslSocketFactory(...) from a debug-proxy or pinning module silently replaces it (evaluations and unevaluated both stay 0); withRevokt(client) is the terminal form. Replaces OkHttp's default hostnameVerifier with one that makes the same check, so that no two hosts share a connection (§5.1 "Shared connections")
@JvmOverloads fun Revokt.nettySslContext(delegate: X509TrustManager? = null, keyManagers: Array<KeyManager>? = null, applicationProtocols: List<String> = emptyList()): SslContext   // a JdkSslContext over a context as sslContext(delegate, keyManagers) makes it, so §8 "Resumed sessions" holds, but a new one at each call, in no memo, so that it resumes no session another client accepted (trust-managers.md); every engine has endpointIdentificationAlgorithm HTTPS, which Netty leaves off for an SSLContext it is given, so one made without a peer host fails its handshake; the delegate makes that check, so an explicit one must pass the engine on; the protocols are offered through ALPN, and none of them picked is accepted (`RevoktNettyTest`, on Netty 4.1 and 4.2; with h2, `GrpcNettyTest`)
fun OkHttpClient.withRevokt(revokt: Revokt): OkHttpClient; fun OkHttpClient.revoktTrustManager(): RevoktTrustManager?   // the client's x509TrustManager when it is revokt's and its socket factory is one .revokt(…) wired over that same instance, else null; for a startup assertion
class EvaluationRequest private constructor(…) { class Builder {
    fun presented(chain: List<ByteArray>): Builder            // leaf first, as sent; walked (decision steps 2–6)
    fun verifiedPath(path: List<ByteArray>): Builder  // one platform-verified path, leaf → anchor (upki's single webpki VerifiedPath), at most MAX_DEPTH + 1 (17) certificates (MAX_DEPTH is internal; build()'s message states the number), trusted without re-verification; source = PLATFORM; the walk is skipped; it is both the reported path and the exemptions' chain; a one-certificate path is FOUND under its own key and skips step 3's keyability check only when its leaf is an anchor by bytes in the snapshot read at entry (step 2's rule), else its leaf is gated like any leaf
    fun tlsScts(list: ByteArray?): Builder   // [M3] the SCT list of the TLS extension, as received (§5.6), copied. Empty: the client asked and the server sent none. Null, the default: not observed (§5.7, row 9). The three stay apart through newBuilder() and equals (`EvaluationRequestTest`)
    fun host(host: String?): Builder; fun nowMillis(nowMillis: Long): Builder; fun build(): EvaluationRequest } }   // at least one of presented/verifiedPath; build() also throws IllegalArgumentException when presented is set and empty, verifiedPath is set and empty, verifiedPath holds more than MAX_DEPTH + 1 certificates, tlsScts holds more than 65,537 bytes, or both are set and verifiedPath's first certificate is not byte-equal to presented[0]; with both set the verified path wins and the walk is skipped; chainSource is derived. A Merkle Tree Certificate is an X.509 certificate and takes no member of its own (§5.1 "MTC path")
sealed interface Evaluator { fun evaluate(request: EvaluationRequest): Verdict }   // sealed, never consumer-implemented, so members can be added; not named `Engine`, so it cannot collide with RevocationEngine
@Throws(CertificateException::class) @JvmOverloads fun Revokt.evaluate(chain: List<X509Certificate>, host: String? = null, delegate: X509TrustManager? = null): Verdict   // never waits; always runs step 1 (a null delegate resolves to platformTrust.defaultDelegate()) as `delegate.checkServerTrusted(chain.toTypedArray(), "UNKNOWN")`, the 2-arg call with SunJSSE's own TLS 1.3 authType (a signature-capable key-usage check, no endpoint identification since there is no peer; Conscrypt only requires a non-empty authType), host being used for host' only, so the certificate is not checked to be for it, which the KDoc says first; a step-1 reject propagates the delegate's CertificateException unchanged, no Verdict (the annotation is what lets a Java caller catch it); with a delegate it uses (and if needed creates, counting toward MAX_TRUST_MANAGERS) the registry instance for that delegate; resolving the delegate's instance, and its throws (a plain delegate's IllegalArgumentException, the cap's and the snapshot's IllegalStateException), precede step 1, and a caller that evaluates repeatedly with a delegate holds trustManager(delegate) while it does, since the registry holds its instances weakly (`RevoktEvaluateTest` "with a delegate it creates the registry instance, counting toward the cap"); Evaluator.evaluate advances no RevoktCounters counter and emits no event, while Revokt.evaluate counts, emits and runs the shadow as a handshake does (`RevoktCountersTest`); in `CREATED`, after `close()` and under `OFF` there is no verdict: once step 1 returned it counts `unevaluated[reason]` as a handshake does and throws `IllegalStateException` (`RevoktEvaluateTest` "outside STARTED and under OFF step 1 runs, unevaluated counts its reason, and there is no verdict")
// Raw DER in EvaluationRequest is presumed to come from a platform-accepted chain; PARSE_FAILED on caller-fabricated bytes is the caller's to police (§9.2)
```

**Status, event and rule model, defined once.** `Verdict` is the policy result independent of
`Enforcement`; `Rejected` means "policy says reject"; only the trust manager decides whether to throw.

```kotlin
/** closed. EVIDENCE: a verified positive finding against the chain (revoked, listed, distrusted, CT policy verified and not met).
 *  UNEVALUABLE: revokt could not evaluate this chain. NON_ANSWER: a layer ran and had nothing to say. DATA_QUALITY: about the data, not the chain. */
enum class RuleClass { EVIDENCE, UNEVALUABLE, NON_ANSWER, DATA_QUALITY }
/** One-to-one with the §8 table, the policy builder, RevoktCounters counters and RevoktEvent; a unit test asserts it. Growable.
 *  Invariant: declaration order is precedence; rules are grouped by class; a new rule is appended at the end of its class group.
 *  ordinal is not stable across minors: persist name. ruleClass, layer and exemptable are frozen within a major (exemptable may change false → true). */
enum class Rule(val ruleClass: RuleClass, val layer: Layer?, val exemptable: Boolean) {   // RuleClass.* and Layer.* are imported; constants below are unqualified for brevity
    REVOKED(EVIDENCE, CRLITE, false),                                   /* M2: DENYLIST(EVIDENCE, DENYLIST, false), ONECRL(EVIDENCE, ONECRL, true), CRLSET(EVIDENCE, CRLSET, false), in that order (onecrl.md §1); M4: DISTRUST_AFTER(EVIDENCE, DISTRUST_AFTER, true) after them; M3: CT_NOT_MET(EVIDENCE, CT, true) after DISTRUST_AFTER (§5.7); M4: DISTRUST_AFTER_UNCHECKED(UNEVALUABLE, DISTRUST_AFTER, true) at the end of its class (§4.2) */
    PATH_BUDGET_EXCEEDED(UNEVALUABLE, PATH, false), NO_DATA(UNEVALUABLE, null, true), ENGINE_ERROR(UNEVALUABLE, null, false),
    PARSE_FAILED(UNEVALUABLE, PATH, false), NO_ISSUER(UNEVALUABLE, PATH, true), NOT_DER(UNEVALUABLE, PATH, false),
    NOT_ENROLLED(NON_ANSWER, CRLITE, true), NO_SCTS(NON_ANSWER, CRLITE, true), NOT_COVERED(NON_ANSWER, CRLITE, false),
                                                                        /* M2: ISSUER_UNKNOWN_TO_MOZILLA(NON_ANSWER, CRLITE, true), §7.4; M5: MTC_UNCHECKED(NON_ANSWER, null, true), §5.1 "MTC path"; M3: CT_UNVERIFIED(NON_ANSWER, CT, true), then CT_LIST_UNUSABLE(NON_ANSWER, CT, true), §5.7 */
    STALE(DATA_QUALITY, null, true);   // Rule.NO_DATA is driven by requiredDatasets, never by CrliteQueryResult.NO_DATA. The two data rules (NO_DATA, STALE) are exemptable: under STRICT a feed outage must not take down traffic under a private anchor the operator already exempted from CRLite; ExemptionContext carries path.anchorCertSha256 and host for the data rules too (the walk still runs)
                                                                        /* §4.1: DISTRUST_CONDITION(EVIDENCE, null, true) after CRLSET, DISTRUST_CONDITION_UNCHECKED(UNEVALUABLE, null, false) after NOT_DER */
    companion object { @JvmField val PRECEDENCE: List<Rule> = entries }                 // declaration order; a test asserts entries == entries.sortedBy { it.ruleClass }
}
enum class Outcome { ALLOW, REJECT }                     // closed
enum class Enforcement { ENFORCE, OBSERVE, OFF }         // closed. OFF: platform only; steps 2–4 do not run; no events; evaluations does not advance, unevaluated[OFF] does
enum class Severity { WARNING, ERROR }                   // closed
enum class DiagnosticCode /* a configuration diagnostic, one per V bullet, and per S bullet that reads the configuration, whose producer is built */ { EXEMPTION_ON_EVIDENCE_RULE, STALE_REJECTS_WITHOUT_THRESHOLD, EXEMPT_ON_ALLOW, BUDGET_ALLOWS, EVIDENCE_LOWERED_BELOW_PRESET, STALENESS_CLEARED_FOR_REQUIRED_DATASET, NO_DATA_REJECTS_WITHOUT_LOCAL_DATA, NO_REQUIRED_DATASETS, IN_MEMORY_STORE_WITH_FETCHING_SOURCE, FORMAT_UNSUPPORTED, NO_FETCHING_SOURCE, IO_DISPATCHER_UNCONFINED, SEED_PAST_REJECT_THRESHOLD, UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP, RULE_FLIPPED_THIS_MINOR, NO_DATA_AT_FLIP, STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION, NO_REVOCATION_SOURCE, CONDITION_ON_PLAIN_DELEGATE, CT_REJECTS_WITHOUT_LIST }   // growable; a bullet's code joins its enum when its producer is built
enum class WarningCode /* a runtime condition, found by a sync, the seed load or the store, not by reading the configuration */ { CAP_NEAR_LIMIT, SEED_UNREADABLE, SEED_CHANNEL_MISMATCH, STORE_UNREADABLE, STORE_MIGRATED, STORE_NEWER_LAYOUT, STORE_LOCKED }   // growable; a bullet's code joins its enum when its producer is built; internal in 0.2 with RevoktWarning, SyncResult, SyncOutcome and SyncStopReason, public from 0.3, which sync() returns (§11)
enum class EngineErrorProducer { BOUNDARY, ENGINE, EXEMPTION }   // growable; exactly these three in M1
enum class Layer { PATH, CRLITE }                        // growable; M2: DENYLIST (L1), ONECRL, CRLSET (L2) (onecrl.md §4); M3: CT (L4); M4: DISTRUST_AFTER (L5)
enum class Dataset { CRLITE /* M2: INTERMEDIATES, ONECRL, CRLSET, DENYLIST; M3: CT_LOGS; M4: DISTRUST_AFTER */ }   // growable; the freshness rule per dataset and source is §7.2 prose
enum class Freshness { RECORD_LAST_MODIFIED, SEED_SIGNED_TIME /* M2: LAST_VERIFIED_POLL, NOT_AFTER (crlset.md), ARTIFACT_DATE (§7.2) */ }   // growable; what a generation's sourceTimestamp means; a value joins when its producer is built
enum class PathStatus { FOUND, NO_ISSUER, PATH_BUDGET_EXCEEDED, PARSE_FAILED, NOT_WALKED, NOT_DER }   // growable
enum class PathReason(val status: PathStatus) { NO_CANDIDATE, ALL_CANDIDATES_INVALID, UNANCHORED, UNSUPPORTED_ALGORITHM, PLATFORM_ONLY /* NO_ISSUER */, STRUCTURE, OVERSIZE, PRODUCER_UNKEYABLE /* PARSE_FAILED */, EXPLORATION_BUDGET /* the walk's work budget spent, or the step-3 presented cut */, FALLBACK_LIMIT /* a completed NotFound over FALLBACK_MAX_PRESENTED, §5.1 step 6 */ /* PATH_BUDGET_EXCEEDED */ }   // growable; the union of NoIssuerReason, ParseReason and the walk's budget; Finding.Path.reason
internal enum class ParseReason { STRUCTURE, OVERSIZE, PRODUCER_UNKEYABLE }   // internal, with NoIssuerReason, KeyabilityClause and TerminalKind: the DEBUG line's vocabulary, which no public member carries (PathReason is the one public reason type); growable; why the leaf is PARSE_FAILED, reported as the PathReason of its name (§5.1 step 3, §9.2 D8)
internal enum class KeyabilityClause { HEADER, TBS_SHAPE, INTEGER, OID, NAME, TIME, KEY, EXTENSION }   // growable; the first failing §9.2 keyability clause, K1 to K8 in order; on the DEBUG line ⇔ reason == PRODUCER_UNKEYABLE
internal enum class TerminalKind { ANCHOR /* M2: PRELOAD */ }   // growable; the reported path's terminal (§5.1 invariant)
internal enum class NoIssuerReason { NO_CANDIDATE, ALL_CANDIDATES_INVALID, UNANCHORED, UNSUPPORTED_ALGORITHM, PLATFORM_ONLY }   // growable; the walker's reason (walkerReason on the DEBUG line); a NO_ISSUER path reports the PathReason of its name
enum class FallbackReason { SKIPPED /* presented chain over FALLBACK_MAX_PRESENTED, fallback enabled */, DISABLED /* pkixFallback(false), or the walker-only harness's disabled path */, FAILED /* ran and found no path: build returned null or threw */ }   // growable; why decision step 6 evaluated no fallback path (§5.1)
enum class RevoktLifecycle { CREATED, STARTED, CLOSED }   // closed; commonMain; public with RevoktState from 0.3 (@RevoktInternalApi in 0.2, revokt-jsse's lifecycle)
enum class ChainSource { PLATFORM, RECONSTRUCTED }   // growable; a value joins when its producer is built; PLATFORM: a platform-verified chain, §5.1 decision step 4 or EvaluationRequest.verifiedPath; M2: MIXED (paths from both a PLATFORM chain and the re-walk)
enum class SyncOutcome { INSTALLED, UNCHANGED, SKIPPED /* stopped short of an install, and not a feed failure */, FAILED /* a feed failure (§7.1) */ }   // growable; a SKIPPED or FAILED sync carries its SyncStopReason
enum class SyncStopReason(val outcome: SyncOutcome) { BACKOFF, ROLLBACK_REFUSED /* the two SKIPPED codes */, CHANGESET_FETCH, CHANGESET_MALFORMED, TOO_MANY_RECORDS, NO_SIGNATURE, X5U_URL, X5U_FETCH, X5U_CHAIN, CLOCK_SKEW, SIGNATURE_INVALID, SCHEMA_REJECTED, INDEX_INCONSISTENT, ATTACHMENT_BASE, ATTACHMENT_OVER_CAP, ATTACHMENT_FETCH, ATTACHMENT_MISMATCH, FILTER_UNREADABLE, FORMAT_UNSUPPORTED, ENGINE_FAILED, STORE_FAILED, INTERNAL_ERROR, SEED_UNREADABLE /* FAILED */ /* M2: UPDATE_CHECK, CRX_FETCH, CRX_INVALID, CRLSET_MALFORMED (FAILED; crlset.md) */ }   // growable; why a SKIPPED or FAILED sync stopped, one code per step a sync can stop at, so the code says where; BACKOFF = under a persisted backoffUntilMillis, nothing fetched; ROLLBACK_REFUSED = the verified <ts> below the floor (§7.1); *_FETCH = that fetch failed: the fetcher threw or returned null, a timeout, a status other than 200 (or a 304 to an unconditional request), a body over its cap, or a header or query value that cannot be sent (CHANGESET_FETCH covers monitor/changes and the changeset, X5U_FETCH the x5u, ATTACHMENT_FETCH a body, a mirror file's included, §7.3); CHANGESET_MALFORMED = monitor/changes or the changeset is not the JSON envelope, or monitor/changes does not list the collection once; TOO_MANY_RECORDS = over MAX_CHANGESET_RECORDS; NO_SIGNATURE = metadata.signatures[] gives nothing to verify (none, none tried, a null entry reached); X5U_URL = the x5u URL breaks a §7.1 rule, nothing fetched; X5U_CHAIN = any x5u PEM or chain failure other than validity; CLOCK_SKEW = an x5u link outside its validity window at the local clock (§7.1); SIGNATURE_INVALID = the content signature, or a payload with no canonical form; SCHEMA_REJECTED = a verified changeset whose records fail the collection schema; INDEX_INCONSISTENT = not exactly one full filter, two names that collide, or a built index over 1 MiB (§3.2, §6.5); ATTACHMENT_BASE = the server root's attachment base, its fetch included; ATTACHMENT_OVER_CAP = a signed record over MAX_FILTER_BYTES, before any body; ATTACHMENT_MISMATCH = a body whose size or SHA-256 differs from the signed record's or the manifest's (§7.3); FILTER_UNREADABLE = a placed filter that does not decode (§6.3); FORMAT_UNSUPPORTED = a placed filter in an encoding the engine does not list (§3.2); ENGINE_FAILED = the engine's prepare threw, or returned a generation of another id; STORE_FAILED = a store read, write or pointer flip failed (§6.5); INTERNAL_ERROR = any other throwable the loader caught; SEED_UNREADABLE = with no fetching source, sync()'s seed re-check found a seed that opens no archive or does not load (§4 sync); each producing bullet names its code, and a bullet's code joins the enum when its producer is built

/** jvmMain. Time fields are stored as millis. Java: *Millis properties and java.time.Duration accessors/factories (API 28+). Kotlin: kotlin.time.Duration via @JvmSynthetic extensions. No inline value class on the surface. commonMain sees only an internal PolicyTable these compile to. The split stays: the rules evaluate in commonMain over PolicyForm and PolicyTable, which carry no java.time, while RevoktPolicy's java.time surface needs jvmMain; merging them would move the rules out of commonMain. */
class Staleness private constructor(…) { val staleAfterMillis: Long; val fireStaleAfterMillis: Long?   // staleAfter: loud threshold only (DataState.stale). fireStaleAfter: the only threshold at which Rule.STALE fires; null = STALE never fires for this dataset
    fun staleAfter(): java.time.Duration; fun fireStaleAfter(): java.time.Duration?
    companion object { @JvmStatic fun ofMillis(staleAfter: Long, fireStaleAfter: Long?): Staleness; @JvmStatic fun of(staleAfter: java.time.Duration, fireStaleAfter: java.time.Duration?): Staleness } }
class PolicyDiagnostic private constructor(…) { val code: DiagnosticCode; val severity: Severity; val rule: Rule?; val dataset: Dataset?; val message: String }   // tests and consumers match on code, never on message
class RevoktWarning private constructor(…) { val code: WarningCode; val dataset: Dataset?; val message: String }   // a runtime warning, on SyncResult.warnings, the seed load and RevoktState.warnings; tests and consumers match on code, never on message
class RevoktPolicy private constructor(…) {           // newBuilder() on any policy, keeping the preset it derives from; no from-scratch builder; companion object { @JvmField val DEFAULT; @JvmField val STRICT }; fun exemption(rule: Rule): Exemption?
    fun outcome(rule: Rule): Outcome; val requiredDatasets: Set<Dataset>; fun staleness(dataset: Dataset): Staleness?
    val signedSourceFailingAfterMillis: Long   // plus a java.time accessor
    val distrustCondition: DistrustCondition?            // §4.1; null in both presets
    class Builder {                                      // every method returns Builder; build() returns RevoktPolicy and runs the build()-time checks below; every duration and millis argument, Staleness's factories' included, follows initialDataWait's rule: whole milliseconds, truncated toward zero, and IllegalArgumentException for any negative one (a sub-millisecond one included), an infinite one, and one beyond Long milliseconds
        fun rule(rule: Rule, outcome: Outcome): Builder                       //
        fun exempt(rule: Rule, exemption: Exemption): Builder                 // a second call for the same rule replaces the first; clearExemption(rule)
        fun distrustWhen(condition: DistrustCondition?): Builder              // §4.1; replaces the condition the builder holds, null removes it; a derived policy keeps its own; no preset has one and it reads no dataset (`RevoktPolicyTest`)
        fun requiredDatasets(set: Set<Dataset>): Builder
        fun staleness(dataset: Dataset, s: Staleness): Builder; fun clearStaleness(dataset: Dataset): Builder   // clearing a required dataset's entry → validate() WARNING STALENESS_CLEARED_FOR_REQUIRED_DATASET
        fun fireStaleAfter(dataset: Dataset, d: java.time.Duration?): Builder; fun fireStaleAfterMillis(dataset: Dataset, millis: Long?): Builder   // null clears only the fire threshold; the loud flag stays; on a dataset with no entry, creates one with staleAfter = fireStaleAfter
        fun signedSourceFailingAfter(d: java.time.Duration): Builder; fun signedSourceFailingAfterMillis(millis: Long): Builder
        fun build(): RevoktPolicy }                       // Kotlin: kotlin.time.Duration overloads as @JvmSynthetic extensions
}
sealed interface Verdict {
    val firedRules: Set<Rule>                            // every rule that fired, whatever its outcome; iterates in Rule.PRECEDENCE order (an ordered set sorted by Rule.PRECEDENCE; a LinkedHashSet in commonMain)
    val rejectingRule: Rule?                             // Rejected: first fired, non-exempted REJECT rule in Rule.PRECEDENCE. Accepted: null
    val findings: List<Finding>; val elapsedNanos: Long   // generationEpoch is a Long incremented at every generation publish, @RevoktInternalApi (evaluation diagnostic; not stable across processes) and, like elapsedNanos, not part of equality, hashing or toString
    val path: Finding.Path                               // non-null; status NOT_WALKED when the engine did not reach the walk (catch boundary)
    val crlite: Finding.Crlite?                          // the first Finding.Crlite with result REVOKED in issuerSpkiSha256s order, on NO_ISSUER in presented order; else the finding for issuerSpkiSha256s[0]; else null
    val dataStates: Map<Dataset, Finding.DataState>      // an entry for every required dataset and every dataset consulted; generationId == null ⇔ no generation; Rule.NO_DATA fires only when the dataset is required and not pending. Computed before the catch boundary: present on every verdict, ENGINE_ERROR included
    class Accepted private constructor(…) : Verdict { class Builder { … } }
    class Rejected private constructor(…) : Verdict { override val rejectingRule: Rule; class Builder { … } }   // non-null narrowing; Java getRejectingRule() is @NotNull on Rejected
}
abstract class Finding private constructor() {   // not sealed, since a subtype may be added in a minor: a `when` expression needs `else`, and a `when` statement without one passes over the subtypes it does not name; the private constructor keeps every other subtype out
    class Path : Finding() { val status: PathStatus; val source: ChainSource
        val reason: PathReason?                          // non-null ⇔ status ∈ {NO_ISSUER, PARSE_FAILED, PATH_BUDGET_EXCEEDED}, and reason.status == status; the reported reason, after decide's UNSUPPORTED_ALGORITHM label or PLATFORM_ONLY promotion
        val issuerSpkiSha256s: List<ByteArray>           // the leaf-issuer keys evaluated, first the reported path's: in M1 at most one, the key of the walk's first path, of step 2's anchor leaf or a PLATFORM chain, else of the fallback path; M2's re-walk adds the keys of the paths it completes, each distinct key once; empty on NO_ISSUER, whose REVOKED Finding.Crlite names its key itself (§5.1 step 7 "With no path"); empty for a PRODUCER_UNKEYABLE leaf, whose paths (M2, §5.1 step 3) are tested by L1/L2 and never queried; kept, and not queried, on an MTC path (M5, §5.1)
        val anchorCertSha256: ByteArray? }                   // SHA-256 of the reported path's anchor DER; null when the reported path is empty or (M2) terminalKind == PRELOAD
    // The rest of how the walk reached the path is not public: each evaluation writes one DEBUG line (RevoktLogger) naming these fields, and the tests read them from the decision:
    //   walkerReason: NoIssuerReason? — the walker's own reason before any UNSUPPORTED_ALGORITHM label or PLATFORM_ONLY promotion; set on every walk NotFound, whatever the reported status (so a fallback Found after UNANCHORED still carries it), null otherwise
    //   keyabilityClause: KeyabilityClause? — non-null ⇔ reason == PRODUCER_UNKEYABLE (§9.2 K1–K8), or (M2) the leaf is outside the profile and steps 4–6 gave PATH_BUDGET_EXCEEDED or NOT_DER (§5.1 step 3), or (M5) it is outside the profile and FOUND on an MTC path; derClause: DerClause? — non-null ⇔ NOT_DER (§9.2)
    //   terminalKind: TerminalKind? — null when the reported path is empty; else ANCHOR in M1; M2: PRELOAD for a preload-only path (a terminal of last resort), where anchorCertSha256 is null
    //   rewalkEnd (M2) — whether the re-walk completed or spent its budget, which demotes the first walk's Found only when no path is in date (onecrl.md §4 "In date")
    //   anchorSnapshotId: Long — id of the snapshot read once at flow step 2 (Evaluator.evaluate: at its entry) and consumed at decision step 1; 0 when none was consulted (Evaluator.evaluate with a verifiedPath of two or more certificates, presented also set or not, where neither a distrust condition nor the distrust dates are in force and no source provides CT_LOGS: the condition and CT read the snapshot for the root's origin, the dates to place the root (§4.2); a compiled exemption that asks for the root (§4.3) places it with the same snapshot after the decision and leaves the 0; a one-certificate verifiedPath always consults the snapshot read at entry, for step 2's anchor test; an evaluation that reached no decision logs the id it would have consulted); the walker harness assigns ids to its fixture snapshots
    //   usedFallback: Boolean — true whenever a fallback path was evaluated, Found or Budget
    //   pathsFound: Int — 1 when the decision found a path (step 2, the walk, or the fallback after a walk NotFound), else 0; M2: the number of distinct paths found, the first walk's and those the re-walk completes, compared by their certificates' DER (onecrl.md §4)
    //   reportedPathSha256s — DER hashes leaf → terminal of the reported path: the walk's path, else the fallback path (on a walk Budget too, with terminalKind and anchorCertSha256 following it, so issuerSpkiSha256s[0] stays the reported path's key), else empty
    //   candidatesDropped: Int — presented or platform-built certificates the parser rejected and the walker never saw (§9.2 issuer corpus); also RevoktCounters.candidatesDropped
    //   walkStats — verifications (verifier calls) and candidatesExplored (the work budget's count): the walker's counters
    class Crlite : Finding() { val result: CrliteQueryResult; val issuerSpkiSha256: ByteArray?; val coverageEndMillis: Long? }
    class DataState : Finding() { val dataset: Dataset; val generationId: String?   // "<changeset timestamp>/<last applied record id>", the last filter in buildIndex placement order (the full, then deltas by (effectiveTimestamp, id)); seed: seed id; M2 ONECRL and INTERMEDIATES: "<changeset timestamp>", their seed's too (onecrl.md §2, §7.4); M3 CT_LOGS: "<changeset timestamp>"; null ⇔ no generation
        val freshness: Freshness?; val fromSeed: Boolean; val sourceTimestampMillis: Long?; val ageMillis: Long?   // now − sourceTimestampMillis, clamped at 0 when the signed timestamp is ahead of the local clock (§7.1: no rule reads the local clock against signed data)
        val pending: Boolean                             // true until the loader's start task installs a generation for this dataset or ends (the seed step, then the first sync when a fetching source is configured, §5.1; in-process; the §8 STALE gate is the persisted one); false at the end of the start task whatever it found, a fetching source configured or not (`CrliteRuntimePollTest` "with no seed pending holds through the first sync"); Rule.NO_DATA never fires while pending (§5.1 overload table)
        val seedFormat: Int?                             // when fromSeed
        val stale: Boolean                               // loud flag: ageMillis > staleAfter
        val firedRules: Set<Rule>                        // the data rules that fired for this dataset: NO_DATA, STALE }
    /* M2: class PathHit : Finding() { val rule: Rule; val dataset: Dataset; val certSha256: ByteArray; val onReportedPath: Boolean; val recordId: String? }  // one per (rule, certificate, record), onecrl.md §4; M4: certSha256 == anchorCertSha256 */
    class DistrustedCertificate : Finding() { val certSha256: ByteArray; val key: KeyAlgorithm?; val isIssuer: Boolean; val onReportedPath: Boolean; val restedOnUnknown: Boolean }   // §4.1 "On a path"
    /* M3: class Ct : Finding() { val status: CtStatus; val unjudged: Set<CtUnjudged> }  // §5.7 "The decision"; absent when CT has no say; unjudged: why SCTs that could count were not judged, whatever the status. enum class CtStatus { MET, NOT_MET, LIST_UNUSABLE, SCT_NOT_JUDGED, TLS_SCTS_NOT_OBSERVED }, enum class CtUnjudged { LOG_KEY, ISSUER, BUDGET, VERIFIER }, both growable */
    class UnsupportedAlgorithm : Finding() { val oid: String; val where: Layer; val outcomeDepended: Boolean }
    class VerifierError : Finding() { val oid: String; val message: String; val where: Layer /* PATH, or [M3] CT (§5.7) */ }   // a verifier or algorithm failure only: oid is the signature algorithm whose verification failed; never the PKIX fallback, which is FallbackNotUsed
    class FallbackNotUsed : Finding() { val reason: FallbackReason }   // exactly one ⇔ the step-5 walk ended NotFound or Budget and usedFallback == false (§5.1 decision step 6); named "not used" because a FAILED fallback did run
    class AlgorithmIdMismatch : Finding() { val certIndex: Int }
    class EngineError : Finding() { val message: String; val producer: EngineErrorProducer; val engineName: String? /* the engine's RevocationEngine.name (§3.2) when producer == ENGINE, so never null there: "kotlin" and "upki" for the two shipped engines */ }
    class Exempted : Finding() { val rule: Rule }
}
class PresentedChain private constructor(…) { val size: Int; fun der(i: Int): ByteArray; fun parsed(i: Int): Boolean; fun subject(i: Int): ByteArray; fun issuer(i: Int): ByteArray; fun spkiSha256(i: Int): ByteArray /* SHA-256 of the SPKI TLV */; fun serial(i: Int): ByteArray /* rawSerial: INTEGER content bytes as encoded, sign byte and leading zeros preserved */; fun dnsNames(i: Int): List<String> }   // every presented certificate in presented order, so index i is AlgorithmIdMismatch.certIndex's (for a verifiedPath, that path, each certificate the parser reads parsed; only the leaf when the path is NOT_DER, and none when the leaf does not parse); an entry revokt did not parse keeps its raw der(i), has parsed(i) false, and empty subject, issuer, spkiSha256 and serial and an empty dnsNames, so nothing matches it; equality is by each entry's bytes and parsed flag; ByteArray getters return copies; an index outside 0 until size throws IndexOutOfBoundsException
fun interface Exemption { fun isExempt(context: ExemptionContext): Boolean   // pure; runs after policy mapping for fired REJECT rules on exemptable rules; a throw = not exempt + Finding.EngineError(EXEMPTION)
    companion object {                                                        // shipped helpers, commonMain, in the same file as Exemption (a companion cannot straddle source sets; they need only ByteArray, String and okio.ByteString); the enterprise-CA and §5.2-gap cases without hand-written lambdas
        @JvmStatic fun anchorCertIn(sha256s: Collection<ByteArray>): Exemption   // copied into a Set<okio.ByteString> at construction; matches context.path.anchorCertSha256 by content, the anchor of the reported path (null for every rule when that path is not in date, onecrl.md §4 "Exemptions"; reportedPathSha256s; M1: the first path found in §5.1's candidate order, as Firefox applies its anchor-dependent rules to the one chain it built)
        @JvmStatic fun hostIn(hosts: Collection<String>): Exemption          // each entry normalised as host' (§5.1 flow step 2); matches context.host, the host of the handshake (§5.1 "Shared connections"); an entry that is not ASCII (pass the A-label), is empty after normalisation, starts with '.' or holds a '*' throws IllegalArgumentException when the exemption is made; an empty or null context.host never matches
        @JvmStatic fun hostSuffixIn(suffixes: Collection<String>): Exemption // host' equals a suffix or ends with "." + suffix; private CAs serve many subdomains; entries normalised and checked as for hostIn
        @JvmStatic fun platformOnly(): Exemption } }                         // context.path.reason == PLATFORM_ONLY; a null host or anchorCertSha256 never matches hostIn/anchorCertIn
class CompiledExemption private constructor(…) : Exemption    // §4.3: the same questions in CEL, as a text an app loads
// Exemptions.kt, @file:JvmName("Exemptions"): infix fun Exemption.and(other: Exemption): Exemption; infix fun Exemption.or(other: Exemption): Exemption   // Java: Exemptions.and(a, b). CEL's && and ||: short-circuiting but commutative; the side that decides the result wins whatever the other side did (true or broken = broken or true = exempt; false and broken = broken and false = not exempt), and its partner's throw is absorbed and not recorded; with no deciding side the first throw propagates and is recorded as not exempt plus the EXEMPTION engine error (when both throw, the left operand's); a fatal error (§5.5's catch rule) propagates at once; the outcome and findings never depend on operand order
class ExemptionContext private constructor(…) { val rule: Rule; val chain: PresentedChain; val path: Finding.Path; val host: String? /* normalised */; val nowMillis: Long; val dataStates: Map<Dataset, Finding.DataState> }   // growable: new evidence lands as new nullable properties; internal builder
@RevoktInternalApi class AnchorSnapshot private constructor(…) { val id: Long /* process-local counter, like generationEpoch; not stable across processes */; val sha256: ByteArray /* SHA-256 of the distinct anchor DERs as read (§5.3), sorted as unsigned bytes and concatenated, so neither the platform's order nor a duplicate changes it; stable */; val anchors: List<ByteArray> /* each anchor's getEncoded() (§5.3), in the platform's order, duplicates and anchors the parser rejects kept (the index drops them), an anchor whose getEncoded() throws left out; the PKIX fallback re-parses them */; internal val createdMillis: Long; @RevoktInternalApi val preloadGenerationId: String? /* the INTERMEDIATES generation the index holds; an INTERMEDIATES install republishes every live index, its anchors unchanged, and advances id (§7.4) */ }   // as PathBuilderFallback, its one consumer (§3), which can keep what it parsed under id and sha256
class SyncResult private constructor(…) { val outcome: SyncOutcome; val atMillis: Long; val installed: Map<Dataset, String> /* each dataset this sync installed, with the installed generation's id */; val sourceId: String? /* the source the outcome is about */; /* M2: val dataset: Dataset?, the dataset outcome and stopReason come from, §7.1 "Datasets in one sync" */ val stopReason: SyncStopReason? /* why a SKIPPED or FAILED sync stopped; set exactly for those outcomes, and a code of that outcome */; val httpStatus: Int? /* the last response status when a fetch was involved */; val cause: Throwable? /* the fetcher's or loader's throwable; not persisted, not part of equality or toString */; val warnings: List<RevoktWarning> /* CAP_NEAR_LIMIT */ }   // internal in 0.2, public from 0.3 with sync() (§11, #221)
class RevoktEvent private constructor(…) { val sequence: Long; val atMillis: Long; val policyEpoch: Long; val host: String?; val chainSha256: ByteArray; val leafSerial: ByteArray? /* rawSerial */; val verdict: Verdict; val shadowVerdict: Verdict? /* null when no shadowPolicy is set, and when the enforced evaluate threw before the shadow ran */; val enforcement: Enforcement; val origin: EvaluationOrigin /* verdict is Rejected && enforcement == ENFORCE && origin == TRUST_MANAGER is a trust manager's refusal, which normally fails a connection (not an exact count: Android's 3-arg overload can run again for an open one, §5.1, and an app can call the trust manager itself); Revokt.evaluate returns the verdict and refuses nothing (`RevoktEvaluateTest` "an event says whether a trust manager or a call of evaluate asked, and evaluate checks no host") */ }   // toString prints every field, host and leafSerial included, and its KDoc warns of it
enum class EvaluationOrigin { TRUST_MANAGER, DIRECT }   // growable; DIRECT is Revokt.evaluate. The counters take both and do not tell them apart
interface RevoktListener { fun onVerdict(event: RevoktEvent); fun onStateChanged(state: RevoktState) {} }   // second method has a default body; Java alternative to the state flow, delivered as it is: conflated and distinct, so a slow listener gets the latest state and may skip intermediate ones (`RevoktListenerTest`)
class RevoktCounters private constructor(…) {            // snapshot; counters monotonic since build() for unevaluated, since start() for every other; maps zero-filled over Rule.entries
    val evaluations: Long; val rejects: Map<Rule, Long> /* ENFORCE only */; val wouldRejects: Map<Rule, Long> /* OBSERVE only */; val shadowWouldRejects: Map<Rule, Long> /* the shadow policy's Rejected verdicts by rule, under ENFORCE and OBSERVE */; val fired: Map<Rule, Long>; val exempted: Map<Rule, Long>
    val noData: Map<Dataset, Long>; val stale: Map<Dataset, Long> /* loud flag seen */; val noIssuer: Map<PathReason, Long> /* fired[NO_ISSUER] keyed by the reported (promoted) reason, zero-filled over the NO_ISSUER reasons */; val parseFailed: Map<PathReason, Long> /* fired[PARSE_FAILED] split by reason, zero-filled over the PARSE_FAILED reasons */; val chainSources: Map<ChainSource, Long>; val fallbackUsed: Long
    val verifierErrors: Long /* Finding.VerifierError only; FallbackNotUsed is not counted */; val candidatesDropped: Long; val storeFailures: Long; val trustManagerCount: Int; val droppedEvents: Long; val droppedRejectedEvents: Long; val listenerFailures: Long
    val unevaluated: Map<UnevaluatedReason, Long>        // handshakes and Revokt.evaluate calls that passed flow step 1 and did not reach step 2, by reason, on every trust manager; such a Revokt.evaluate call then throws, having no verdict; the one counter group that still advances in CREATED, after close() and under OFF, so an operator can tell "no traffic" from "not checking"
    val dataWaits: Long; val dataWaitTimeouts: Long; val dataWaitNanosTotal: Long   // flow step 0: a wait counts only when it blocked (the data not ready and dataDeadline ahead), and an interrupted wait counts as a wait, not a timeout (`ReadinessTest` "a handshake after dataDeadline does not wait", "an interrupted handshake thread gets CertificateException(interrupted) with no verdict")
    val evaluationsWhilePending: Map<Dataset, Long> }               // verdicts whose dataStates[d].pending was true, accepted or rejected; one verdict can count for several datasets; handshakes and Revokt.evaluate count, Evaluator.evaluate and shadow verdicts do not (`LiveCountersTest`, `ReadinessTest` "the SSLEngine and 2-arg overloads never wait, and evaluationsWhilePending counts their verdicts")
enum class UnevaluatedReason { NOT_STARTED, CLOSED, OFF }   // growable
// Each eligible trust-manager or Revokt.evaluate evaluation counts and emits (§5.1 steps 3a and 3b); Evaluator.evaluate does neither. ByteArray getters return copies; Verdict.firedRules is an unmodifiable view.
class TrustManagerStatus private constructor(…) { val anchorCount: Int; val anchorSnapshotId: Long?; val anchorSnapshotAgeMillis: Long?; val anchorRefreshFailures: Long; val lastAnchorRefreshFailedAtMillis: Long? /* a failed refreshAnchors() rebuild is a status, not only a WARN log line */ }   // null only while the owning Revokt is CREATED or CLOSED (flow step 1 only); non-null for every instance that can go past flow step 1
class RevoktState private constructor(…) { val lifecycle: RevoktLifecycle /* top-level enum in commonMain (RevoktState is an engine output type; Revokt lives in revokt-jsse): CREATED, STARTED, CLOSED; named to avoid androidx.lifecycle.Lifecycle */; val storageFallback: Boolean /* running on inMemory() for the life of the process instead of the configured storage (the lock held by another process, ownership, direct boot, STORE_NEWER_LAYOUT under IN_MEMORY); never retried, §3 */; val ready: Boolean /* lifecycle == STARTED && every required dataset has a generation (true at once when requiredDatasets is empty); anchor snapshots exist before any handshake can go past flow step 1 (§5.1 "Anchor snapshot") and play no part */; val enforcement: Enforcement
    val dataStates: Map<Dataset, Finding.DataState>      // an entry for every configured or required dataset; fromSeed and freshness say where the generation came from
    val unsupportedOids: Set<String>; val signedSourceFailing: Boolean; val signedSourceFailingSinceMillis: Long?
    val lastSync: SyncResult?; val nextSyncAtMillis: Long?; val warnings: List<RevoktWarning>; val diagnostics: List<PolicyDiagnostic> }   // consumers match on code, never on message. signedSourceFailingSinceMillis is, while signedSourceFailing, the time of the last verified data it is failing since (the source's lastVerifiedAtMillis, else seedInstalledAtMillis; null when nothing verified), and null otherwise; before the instance's first sync both are read from the stored updater.json files at the start task's store step, with the highest consecutiveFailures any of them holds (§7.1) and the time of the first, CRLITE's then the source's other datasets' in sync order, that has either of those times (`OneCrlSeedRuntimeTest` "at start the failing source's time is CRLite's, else the next dataset's whose file has one"), so they survive a restart whose first sync the due-time gate skips (`CrliteRuntimeStateTest` "a restart whose first sync the gate skips still has signedSourceFailing, since the last verified data"); nextSyncAtMillis is the scheduled sync's wall-clock time, null when nothing polls, outside STARTED and when the clock threw at the reschedule. `warnings` (the WarningCode conditions) and `diagnostics` (the configuration WARNINGs in effect) are the conditions currently true, recomputed on every publish, and empty outside STARTED: session-sticky codes stay until close() (warnings SEED_UNREADABLE, SEED_CHANNEL_MISMATCH, STORE_MIGRATED, STORE_NEWER_LAYOUT, STORE_UNREADABLE, STORE_LOCKED, one per code and dataset, the store's with no dataset; the diagnostic SEED_PAST_REJECT_THRESHOLD, from the served seed generation's age measured once, at the clock of the step that takes its <ts>, so no later clock reading raises it, under the policy published at each publish, so a policy setter call raises or clears it (`CrliteRuntimeStartTest` "SEED_PAST_REJECT_THRESHOLD follows the published policy at the age the step measured")); the last sync's CAP_NEAR_LIMIT warnings follow the sticky ones until a sync that raises none; cleared codes leave when their condition does (the diagnostics NO_FETCHING_SOURCE, RULE_FLIPPED_THIS_MINOR, UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP and every other V or S WARNING that is a function of the published (enforcement, policy) pair, copied in by start() and the two setters, when a later pair no longer emits it); NOT_STARTED is never on it (it is the unevaluated counter). dataStates[…].ageMillis is frozen at publish time, compute a live age from sourceTimestampMillis
```

Growable enums are labelled above; closed ones are `Outcome`, `Enforcement`, `RuleClass`,
`Severity`, `RevoktLifecycle`, `VerifyResult`, `LogLevel`. `RevoktLimits`' public members are the four caps the builder raises (`MAX_FILTER_BYTES`, `MAX_JSON_BYTES`, `MAX_X5U_BYTES`, `MAX_CHANGESET_RECORDS`; M2 adds `MAX_CRX_BYTES`, crlset.md, and `MAX_PRELOAD_RECORDS`, §7.4), `@JvmField val`, never `const val`; every other §5.1 limit is internal, and a limit no built feature reads is not declared (#221). Members
shown as extensions are declared as members (except the binding extensions on `OkHttpClient`/`OkHttpClient.Builder`, which are top-level in their artifact under `@file:JvmName("RevoktOkHttp")`), `suspend` members are `@JvmSynthetic`, and every file
holding public top-level `kotlin.time` extensions carries `@file:JvmName`. Interface members with bodies are default
methods for Java implementers: `-jvm-default=enable` is the Kotlin compiler's default at the build's Kotlin version, and
build-logic does not override it.
`RevoktCertificateException : CertificateException` carries the `Verdict.Rejected` as `@Transient val verdict: Verdict.Rejected?` (null only after deserialisation) and a
`CertPathValidatorException` as its immediate cause whose reason is a **per-rule constant** in the
`revokt-engine` jvmMain `Rule → BasicReason` map (`java.security.cert` is not commonMain; in `revokt-engine`, not `revokt-jsse`, so the 0.1 golden fixture can assert it), total
over `Rule.entries`, part of the golden fixture tuple and asserted for every rule by the §9 `Rule` test: `BasicReason.REVOKED` for `REVOKED` and (M2)
`ONECRL`, `CRLSET`, `DENYLIST`; `BasicReason.UNSPECIFIED` for (M3) `CT_NOT_MET` and (M4) `DISTRUST_AFTER`;
`BasicReason.UNDETERMINED_REVOCATION_STATUS` for every `UNEVALUABLE`, `NON_ANSWER` and
`DATA_QUALITY` rule; a rule added in a minor declares its reason with its row. So a `NO_DATA`,
budget, CT, distrust or `STRICT` rejection is never triaged as a revocation.

**Status-to-rule mappings** (functions; a unit test asserts them):

| `PathStatus` | fires |
|---|---|
| `FOUND`, `NOT_WALKED` | nothing |
| `NO_ISSUER` (any reason, including `PLATFORM_ONLY`) | `NO_ISSUER` |
| `PATH_BUDGET_EXCEEDED`, `PARSE_FAILED`, `NOT_DER` | the same-named rule |

| `CrliteQueryResult` | fires |
|---|---|
| `REVOKED`, `NOT_COVERED`, `NOT_ENROLLED`, `NO_SCTS` | the same-named rule; [M2] `NOT_ENROLLED` for a key outside the preload keys fires `ISSUER_UNKNOWN_TO_MOZILLA` instead (§7.4) |
| `NOT_REVOKED` | nothing |
| `NO_DATA` | nothing when `dataStates[dataset].generationId == null` (step 7 does not query an engine for such a dataset; the finding is synthesised; the §3.2 precedence puts `NO_DATA` before `NO_SCTS`, so an engine with no generation never answers `NO_SCTS`); `ENGINE_ERROR` with producer `ENGINE` and `engineName` when a generation is published (`Rule.NO_DATA` itself is driven by `requiredDatasets`, never by the engine result) |
| `ENGINE_ERROR` | `ENGINE_ERROR` with producer `ENGINE` |

**Key aggregation (L3, M1)** at step 8: if any evaluated key is `REVOKED`, `REVOKED` fires; otherwise
every evaluated key's non-answer or `ENGINE_ERROR` fires (conservative; only adversarial chains have
a second verifying key). On `Budget` and on `NO_ISSUER` (§5.1 step 7 "With no path"), only `REVOKED` fires from CRLite. **Path aggregation (L1/L2 at
M2, [onecrl.md §4](onecrl.md#4-the-l1l2-path-layer); L5 at M4)**: the path-level evidence rules
(`DENYLIST`, `ONECRL`, `CRLSET`, `DISTRUST_CONDITION` as §4.1 "On a path" says, `DISTRUST_AFTER` as §4.2 says) fire only when **every** found path, after the
exhaustive re-walk, carries a hit of one of them (Chrome's builder discards a path that fails and keeps searching;
a clean alternative path, one in date with no such hit, is an allow; a path the walk built is in date when every certificate above the leaf but an anchor is inside its validity period at the evaluation's clock read, and when no aggregated path is, a hit on any found path or presented certificate fires (onecrl.md §4 "In date"); **a `PRELOAD`-terminal path is never the clean alternative**: when any `ANCHOR`-terminal path exists, `PRELOAD` paths are excluded from this aggregation (they stay in `issuerSpkiSha256s` for L3), and only when no `ANCHOR` path exists is the rule evaluated over the `PRELOAD` paths (for `DISTRUST_AFTER`, which is per anchor, a `PRELOAD`-only outcome is `DISTRUST_AFTER_UNCHECKED`, §4.2), so a retired-root certificate in Mozilla's preload cannot shadow a OneCRL hit on the live anchor); every hit is a `Finding.PathHit` (`onReportedPath` says whether it lies on `Verdict.path`), and a hit on a non-reported path fires no rule by itself;
when they fire, `Verdict.path` is the first hit path, one in date before any other, and the rules fired are those with a hit on it, otherwise `Verdict.path` is the first clean path. **The
re-walk** runs only after a `Found` (a `PLATFORM` path included: a hit on it runs decision step 5
as the re-walk, and the verdict's `source` is `MIXED` when the paths found include one from the walk besides the platform's (`ChainSource`); on `Evaluator.evaluate` with a `verifiedPath`, and for a fallback path, there is no re-walk and the rules are evaluated over that path alone) and only when the first path is not in date, or has a hit and none on the leaf, which is on every path; it
reuses the first walk's memo under its own fresh budgets; while an aggregated path is in date a `Budget` on the re-walk **never demotes**
the first walk's `Found`: the rule is evaluated over the paths found so far (the hit path plus any
clean path the re-walk completed), whether the re-walk completed is recorded as `rewalkEnd` on the evaluation's `DEBUG` line,
and `PATH_BUDGET_EXCEEDED` fires from the re-walk only when it spent its budget with no aggregated path in date and not only the CT log list started it (else only from decide's steps 3 to 6); the §9.1 properties cover the re-walk and the preload from 0.4 (test-plan.md §9.1 P9). **Data
rules (`NO_DATA`, `STALE`)** are map lookups over the generation snapshot taken at
flow step 2, computed **before** the catch boundary and merged into every verdict,
`ENGINE_ERROR` included.

**Growability contract.** `newBuilder()` works on any policy and keeps the preset it derives from, so every policy
derives from a preset. A `Rule` added in a minor
takes the preset's table value in every derived policy; **every post-1.0 rule that will be `REJECT`
in any preset, `STRICT` included, ships `ALLOW` in that preset for one minor and flips in the next
with a release note** (rules introduced before 1.0, every M2 row among them, are the 0.4 → 1.0 transition and the only exception, [onecrl.md §5](onecrl.md#5-the-policy-rows-and-the-04--10-transition)); preset
rows for rules present at the major's x.0, `Rule.layer`, `Rule.ruleClass` and `Rule.exemptable`
(except false → true) are frozen within a major, the single `ALLOW → REJECT` flip permitted by the
one-minor rule being the only change to a preset row (the release note must say that a consumer
skipping the `ALLOW` minor sees the flip without warning); a new `Dataset` never joins a preset's `requiredDatasets` or staleness map
within a major; `fired` contains every rule including ones a custom policy never set; `ordinal` is
not stable, persist `name`. **Enforced by a golden fixture** `(rule, class, layer, exemptable, emptyPath, basicReason,
introducedIn, flippedIn, DEFAULT outcome, STRICT outcome, requiredDatasets, staleness map,
three time fields, precedence)` whose CI diff accepts only: a new rule with
`ALLOW` when `introducedIn == current minor` (before 1.0 also with `REJECT` and `flippedIn` null, [onecrl.md §5](onecrl.md#5-the-policy-rows-and-the-04--10-transition)); a preset outcome `ALLOW → REJECT` when
`introducedIn == current minor − 1` and `flippedIn` is null, setting `flippedIn = current minor`
(at most once per rule and preset); `exemptable` false → true; existing precedence entries
remaining a subsequence.

**`build()`, `validate(enforcement)` and `start()`**
- V `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`: `requiredDatasets.isNotEmpty() && outcome(NO_DATA) == REJECT && no local data source` (a seed, a bundled denylist or its distrust dates):
  a `WARNING` under `OBSERVE`, an `ERROR` under `ENFORCE`, emitted once per required dataset with no
  local source (`PolicyDiagnostic.dataset` set); the setter throws iff any `ERROR`;
  `validate(enforcement)` returns the diagnostics. A seed is the local source of `CRLITE`, and of `ONECRL` when its
  `seed.json` names `seedFormat` 2 ([onecrl.md §2](onecrl.md#2-onecrl)): until `start()` has read the header any seed
  counts for `ONECRL`, and from that read only a header naming `seedFormat` 2 does, for the life of the instance (a seed
  that opens no archive or whose header does not read is none; a `start()` that throws forgets its read, so its retry,
  over a repaired seed too, reads the header again); `start()` evaluates the code for `ONECRL` again right
  after its header read, before any decode, and throws on its `ERROR` as on step 1's (`OneCrlSeedSourceTest`). With `requiredDatasets` empty, `NO_DATA` can never
  fire and readiness never waits for data; V `NO_REQUIRED_DATASETS`: a CRLite source configured and
  `CRLITE ∉ requiredDatasets` → `WARNING` (data loss would be silent). V `NO_REVOCATION_SOURCE`: no `CRLITE`, `ONECRL`, `CRLSET` or `DENYLIST`
  source, local or fetching, and `requiredDatasets` empty or `outcome(NO_DATA) == ALLOW` → `WARNING` under every
  enforcement (no certificate is checked unless the store already holds data, and no rule says so; `RevoktValidateTest`). V `IN_MEMORY_STORE_WITH_FETCHING_SOURCE`:
  an in-memory store, the default or an explicit `RevoktStorage.inMemory()`, with a fetching source → `WARNING` under
  every enforcement (a full re-download per restart, no crash recovery); a `JvmStorage.directory(…)` store never fires it
  (`RevoktValidateTest`).
  V `FORMAT_UNSUPPORTED`: a `remoteSettings` source while `V3 ∉ revocationEngine.formats` → `WARNING` under
  `OBSERVE`, `ERROR` under `ENFORCE` (Mozilla serves v3; the Kotlin and upki engines both list it, so it fires only for
  another engine injected through the internal seam; every `validate()` uses the `formats` read at `build()`; `PolicyDiagnostic.dataset` = `CRLITE`). V `NO_FETCHING_SOURCE`: a required dataset with a local data source and no fetching source → `WARNING` under both enforcements (a seed changes only through `sync()`'s seed re-check, §4; a denylist changes only with a new instance, onecrl.md §3).
- **Under `Enforcement.OFF` every V diagnostic is a `WARNING`**, so an `ERROR` can never block the switch
  to the kill switch; this binds every `ERROR`-capable V code, the ones `validate()` adds in `revokt-jsse` included.
- Each bullet names its code and the call that emits it. A code is a `DiagnosticCode` (on `PolicyDiagnostic`) when it reads the configuration: every V code, and the S codes `SEED_PAST_REJECT_THRESHOLD`, `UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP` and `RULE_FLIPPED_THIS_MINOR`; it is a `WarningCode` (on `RevoktWarning`) when it reports the store's or the seed's state: `SEED_UNREADABLE`, `SEED_CHANNEL_MISMATCH`, `STORE_UNREADABLE`, `STORE_MIGRATED`, `STORE_NEWER_LAYOUT` and `STORE_LOCKED`, and the sync's `CAP_NEAR_LIMIT`. The enums list the codes whose producer is built; a bullet's code joins its enum when its producer is built. **B** = `RevoktPolicy.Builder`
  method throws `IllegalArgumentException`; **R** = `Revokt.Builder.build()` throws `IllegalArgumentException`; **V** = `validate(enforcement)` returns it (the setter and
  `start()` throw `IllegalStateException` iff any `ERROR`); **S** = `start()` appends it to
  `RevoktState.warnings`, or to `RevoktState.diagnostics` for a `DiagnosticCode`.
- B: `fireStaleAfter < staleAfter` for any dataset.
- V `STALE_REJECTS_WITHOUT_THRESHOLD`: `outcome(STALE) == REJECT` and no dataset has a
  `fireStaleAfter` → `WARNING` (the rule can never fire).
- S `SEED_PAST_REJECT_THRESHOLD`: `outcome(STALE) == REJECT` and the seed already past a dataset's
  `fireStaleAfter` → `WARNING`, one per dataset (`PolicyDiagnostic.dataset` set), for each dataset a seed carries
  (`CRLITE`, and `ONECRL` from a `seedFormat` 2 seed, measured from its OneCRL part's signed `<ts>`,
  `OneCrlSoleSeedTest`). The seed is that dataset's seed generation the instance serves once the start task's store step
  ends: one this start installed, or one an earlier process stored that the recovery chain loads as `live`, as
  `previous` or by adopting it (§6.5), so a restart reports it as a first start does, measured from that generation's
  signed `<ts>`; a synced generation the step ends on reports none, even after the step served a seed generation first
  (`CrliteRuntimeStartTest` "a restart serving a stored seed generation past fireStaleAfter reports
  SEED_PAST_REJECT_THRESHOLD", "a restart reports SEED_PAST_REJECT_THRESHOLD from a stored seed generation the chain
  reaches as previous", "… from an adopted stored seed generation, at its own ts"; `CrliteRuntimePollTest` "a restart
  serving a seed previous, then adopting a synced generation, reports no seed age").
- B: `exempt()` on a non-exemptable rule. V `EXEMPT_ON_ALLOW`: exemption on a rule whose outcome is
  `ALLOW` → `WARNING`.
- V `EVIDENCE_LOWERED_BELOW_PRESET`: `outcome(rule) == ALLOW && preset.outcome(rule) == REJECT` for
  an `EVIDENCE` rule, where `preset` is the one `newBuilder()` derived from → `WARNING` under
  `OBSERVE`; under `ENFORCE` a `WARNING` in the minor in which the preset row flipped
  (`flippedIn == current minor`) and an `ERROR` from the following minor, so an explicit `ALLOW`
  written during the grace minor (the consumer who watched `fired[rule]`, the only signal an `ALLOW`
  row gives, since `wouldRejects` cannot show it) is loud for one more minor instead of fatal; a row
  `REJECT` since the major's x.0 (`flippedIn == null`) is an `ERROR` under `ENFORCE` at once; the message
  names the two supported routes (derive from `DEFAULT` and raise the other rows, or exempt per anchor).
  V `EXEMPTION_ON_EVIDENCE_RULE`: any exemption registered on an `EVIDENCE` rule → `WARNING` (a constant-true
  exemption is `ALLOW` by another name). A
  preset's own `ALLOW` rows (a new evidence rule in its one-minor grace) never fire it: **every preset passes `validate(ENFORCE)` with no `ERROR` at every
  release** (a §9 test).
- S `UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP`: `outcome(NO_ISSUER) == REJECT && unsupportedOids() ∩ classicalOids ≠ ∅` → `WARNING`; `classicalOids` = RSA PKCS#1 with SHA-256/384/512, ECDSA P-256/P-384 with SHA-2, Ed25519, as the startup probe names them in its signature, key and curve tables (`sha256/384/512WithRSAEncryption`, `rsaEncryption`, `ecdsa-with-SHA256/384/512`, `id-ecPublicKey`, P-256, P-384, Ed25519).
- S `RULE_FLIPPED_THIS_MINOR`: for every rule with `flippedIn == current minor` whose outcome in the consumer's policy is `REJECT` by inheritance (the policy and the preset it derives from both reject it; an explicit `REJECT` equal to the preset's counts, since it enforces the flipped rule all the same) → `WARNING` on `RevoktState.diagnostics` (a runtime signal that this build enforces a newly flipped rule; a rule in its grace minor is visible only in `fired`).
- V `NO_DATA_AT_FLIP` (the one state-dependent V code): in `STARTED`, `validate(ENFORCE)` (the enforcement setter, and the policy setter against the current enforcement) returns `ERROR` when `outcome(NO_DATA) == REJECT` and a required dataset has `generationId == null`, `pending == false` and a `SEED_UNREADABLE`/`STORE_UNREADABLE` warning for its sole local source (for `ONECRL`, a seed fault of the whole archive, which is reported once as `CRLITE`'s, counts as its own, onecrl.md §2); while `pending == true` the flip is accepted and the dataset becomes `NO_DATA` if the start task finds nothing, which `validate()` cannot see.
- V `STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION`: `outcome(NO_ISSUER) == REJECT` on `AndroidPlatformTrust` with no `NO_ISSUER` exemption → `WARNING` citing the §5.2 gap.
- V `CONDITION_ON_PLAIN_DELEGATE`: the policy has a distrust condition (§4.1) and, on `AndroidPlatformTrust`, the delegate of a live
  trust manager is plain (android.md): it does not name the path it verified, so a chain revokt cannot complete is
  `DISTRUST_CONDITION_UNCHECKED` → `WARNING`, for a shadow policy too. It is found when a setter or `validate()` runs after the trust manager
  is made (`AndroidPlatformTrustTest`).
- V `CT_REJECTS_WITHOUT_LIST` [M3]: `CT_NOT_MET`, `CT_UNVERIFIED` or `CT_LIST_UNUSABLE` rejects and no source provides `CT_LOGS` → `WARNING`
  (`PolicyDiagnostic.dataset` = `CT_LOGS`), for a shadow policy too: none of the three can fire (§5.7 "The decision", row 4; `RevoktValidateTest`).
- V `BUDGET_ALLOWS`: `outcome(PATH_BUDGET_EXCEEDED) == ALLOW` → `WARNING` (re-opens the stuffing evasion).
- V `IO_DISPATCHER_UNCONFINED`: `ioDispatcher` is exactly
  `Dispatchers.Unconfined` → `WARNING` under both enforcements (fetches would run on the loader thread, defeating the
  per-fetch timeout, §4). Other inline executors are covered by §4's sentence only.
- R: `outcome(NO_ISSUER) == ALLOW` with the PKIX fallback disabled (§5.1 decision step 6: the fallback is load-bearing).
- (not a diagnostic) [0.3] An empty anchor set, a throwing `getAcceptedIssuers()` or a failed index build throws `IllegalStateException` from `trustManager(delegate)` in `STARTED` and from `start()` for consumer trust managers created in `CREATED`, on both platforms (§5.1 "Anchor snapshot"). In 0.2 the anchor snapshot build throws it, `start()` succeeds and `Evaluator.evaluate` throws it until an index exists (§11).
- S `SEED_UNREADABLE` / `SEED_CHANNEL_MISMATCH` / `STORE_UNREADABLE` / `STORE_MIGRATED` / `STORE_NEWER_LAYOUT` (per §6.5) / `STORE_LOCKED` (§3: another process holds the store lock); S→`ERROR` thrown by `start()` under `ENFORCE` with `outcome(NO_DATA) == REJECT` when the seed is the only local data source of a required dataset and is unreadable (a dataset that is not required never produces `NO_DATA`, so its seed's failure is a warning, `FakeRevoktTest`, `RevoktLifecycleTest`): **in that configuration, and only when the synchronous read of the pointer and its `live` generation file (§6.5 Load's steps 1 and 2) finds no stored generation (first run, a rebuild, corruption), the seed's verification, `index.bin` rebuild, `prepare` and publish run synchronously inside `start()` on the calling thread, before the flip and before any loader task exists (the one exception to "loader dispatcher only"; a `prepare` failure is `SEED_UNREADABLE` and throws here; the factory lock is released around this work, §5.1 lifecycle)**; with a pointer and `live` that pass Load's steps 1 and 2 (§6.5) the loader decodes it as §5.1 states (falling to `previous`, then the seed, so a readable store masks a bad seed and the common cold start never decodes on the calling thread), otherwise on the loader task (a loud failure in `CREATED`, platform-only, instead of a silent reject-all); when the start task's store step then leaves no generation (that `live` fails Load's step 3 or 4 on the loader and the seed does not install either, or a store read throws there and the read stays unresolved), `start()` has already returned and does not throw: `NO_DATA` rejects every handshake until a generation installs, and the condition is logged at `ERROR` naming `SEED_UNREADABLE` and `NO_DATA`, except while the loader thread is interrupted (`close()` stopping it) (`CrliteRuntimeStartTest` "a sole-seed start whose live fails step 3 beside a seed that does not verify logs SEED_UNREADABLE", "a sole-seed start whose store read throws on the loader logs SEED_UNREADABLE, unless it is interrupted"); [0.3] with `state` it is `SEED_UNREADABLE` on `RevoktState.warnings` beside `generationId == null` and `pending == false` for the dataset, the triple `NO_DATA_AT_FLIP` reads (`RevoktStateTest`). **The same holds for `ONECRL`, whose local source is a
  `seedFormat` 2 seed's part** (onecrl.md §2): with `ONECRL` required in that configuration, a seed that opens no archive
  or whose header does not read throws `SEED_UNREADABLE` at the header, and when the `ONECRL` store's pointer and `live`
  do not pass Load's steps 1 and 2, the part's store step (the seed-load rule on `onecrl/all/`) runs inside `start()`
  on the calling thread, from the read the start task's parts then share, and throws `SEED_UNREADABLE` when it leaves no
  `ONECRL` generation; the part's writes (its generation file, pointer and `updater.json`) and `CRLITE`'s publish
  are one commit unit: `close()`'s cancellation or the read's fatal slot, seen before the unit's first write is
  admitted, stops all of it, leaving the `ONECRL` pointer and `updater.json` as they were and `CRLITE` unpublished
  (§5.1 outcome (i)), and once a write is admitted the cancellation stops no later one, and `start()` throws `closed`
  with the data committed (outcome (ii)); after a write of the unit that fails, the cancellation wins again: nothing more
  is written and `CRLITE` stays unpublished, and the next start recovers from the leading part of the unit's writes that
  is left on disk (store.md "Crash recovery at `start()`" and "Seed-load rule"); the start task's store step and `resetStoredData()`'s re-run have the same unit, ended there by the reset's
  swap, so a reset whose unit `close()`'s interrupt broke keeps the old generations and fails (`FirstFatalStepTest`,
  `OneCrlSeedCommitTest`, `OneCrlSeedInterruptTest`); the header's result, the archive the load
  continues from and the decode's read belong to that `start()` attempt alone, and a `start()` that throws drops them
  whole, keeping any generation it published; when `CRLITE`'s seed decodes there too, the part writes between its `prepare` and its publish,
  which carries both, else it publishes alone and `CRLITE`'s part stays the start task's; a start task that leaves
  no `ONECRL` generation in that configuration is logged and kept as `SEED_UNREADABLE` with `dataset = ONECRL`, as for
  `CRLITE` (`OneCrlSoleSeedTest`, `OneCrlSeedSourceTest`); `STORE_UNREADABLE` never throws (§6.5); a seed
  channel mismatch is an `ERROR` thrown synchronously by `start()` on both platforms (the `seed.json`
  header is read synchronously).
- `NOT_STARTED` is not a warning: a trust manager or `sslContext()` obtained before `start()` runs step 1 only until `start()` and counts `unevaluated[NOT_STARTED]` (creating trust managers before `start()` is the recommended main-thread pattern, so it cannot be a stuck alert).
- R `CHANNEL_UNSET`: no `channel` configured while a CRLite source (a seed included, the default `bundled()` too) is; `build()`'s message starts with the name, and `DiagnosticCode` has no R name, since no `PolicyDiagnostic` could carry one. R `PLATFORM_TRUST_MISMATCH`: Android runtime with a non-Android `platformTrust`; an Android runtime (also for auto-detection and R `CIO_ON_ANDROID`) is one where `android.os.Build` resolves with `Build.VERSION.SDK_INT > 0`, which Robolectric passes and a plain JVM fails (`AndroidPlatformTrustTest`). R `STORAGE_UNSET`: `AndroidPlatformTrust` with no explicit `storage` (§3). R `CIO_ON_ANDROID`: on an Android runtime, `http` is `revokt-ktor-core`'s fetcher over a client whose engine is Ktor's CIO engine (§5.4; `KtorCioRefusalTest`).
- Runtime warnings on `SyncResult.warnings` (`WarningCode`): `CAP_NEAR_LIMIT` (a body or record count above half the `RevoktLimits` constant, not the overridden value, the signed size notwithstanding; the §9 live check warns on it). Why a sync stopped is its `SyncStopReason`, never a warning: `SCHEMA_REJECTED` (a verified changeset whose records fail the collection schema), `ATTACHMENT_OVER_CAP` (a signed record over the cap, §5.1 limits table), `INDEX_INCONSISTENT` (§3.2's over-cap built index and §6.5's index-name collision), `FORMAT_UNSUPPORTED` (§3.2). `SyncResult.stopReason`, `httpStatus` and `cause` say where and why without parsing `message`.

### 4.1 Distrust conditions

A `DistrustCondition` says which certificates on a path are distrusted, by their keys. An app writes it in CEL; `revokt-cel` compiles it to
a table; the engine reads the table with no CEL dependency. A policy takes one with `RevoktPolicy.Builder.distrustWhen`. The
engine holds no condition of its own, and a policy without one never fires the two rules below.

```kotlin
// revokt-engine, commonMain
class DistrustCondition private constructor(…) { fun toJson(): String; companion object { @JvmStatic fun parse(json: String): DistrustCondition } }   // equals and hashCode below; toString() shows the expression
enum class KeyAlgorithm { RSA, EC_P256, EC_P384, EC_P521, EC_OTHER, EC_UNNAMED, ED25519, ED448, ML_DSA, SLH_DSA, UNKNOWN }   // growable
// revokt-cel
object RevoktCel { @JvmStatic fun compileDistrustCondition(expression: String): DistrustCondition }
```

**The facts**, asked about each certificate on a path. `facts` version 1 has these:

| Fact | Type | Value |
|---|---|---|
| `cert.key` | string | the `KeyAlgorithm` name of the certificate's public key |
| `cert.isIssuer` | bool | true for every certificate on the path but the first |
| `root.isSystem` | bool | whether the platform ships the path's root |
| `cert.spkiSha256` | string | the SHA-256 of the certificate's whole `SubjectPublicKeyInfo` as encoded, in 64 lowercase hex digits |
| `cert.rsaBits` | int | the significant bits of an RSA key's modulus; a key of another algorithm has none |
| `leaf.notBefore` | timestamp | the start of the validity of the path's first certificate |
| `leaf.lifetimeSeconds` | int | that certificate's `notAfter` minus its `notBefore`, in seconds |
| `root.spkiSha256` | string | `cert.spkiSha256` of the path's root |
| `host.dns` | string | the DNS name the app connects to |

A key hash names one encoding of a key, whatever certificate it is in. The same key in another encoding, an RSA key without its NULL
parameters for one, has another hash. A reissued or cross-signed certificate is matched only when it has the key in the same bytes, so
an author lists the hash of each one known (`GuideExamplesTest`).

**`cert.rsaBits`** is read from every key whose `KeyAlgorithm` is `RSA`, whichever of its four identifiers it has (`RsaBitsTest`). The key is
a BIT STRING with no unused bits that holds an `RSAPublicKey` and nothing else: a SEQUENCE of two INTEGERs, lengths and
values minimal, the first one, the modulus, above zero. The length of any other is unknown.

**The leaf's times** are whole seconds. A path has a leaf only if it is strict DER (§9.2), so its times have seconds, `Z` and a date from
1970 on. The CA writes `notBefore`, and can write an earlier day than the one it signed on. RFC 5280 counts both end seconds as valid, so a
certificate valid for N seconds has a `leaf.lifetimeSeconds` of N - 1.

**The host** is host' (§5.1 flow step 2), which the client's TLS stack or the caller gives, never a certificate (`HostNameTest`,
`ConditionHostTest`). `dnsWithin(host.dns, "corp.example")` is true for `corp.example` and for every name that ends in `.corp.example`.

| host' | `host.dns` |
|---|---|
| ASCII labels of `a` to `z`, `0` to `9`, `-` and `_`, each 1 to 63 long, 253 characters in all with the dots, the last label not a number (digits alone, or `0x` with only hex digits or nothing after it) | that name |
| an IP address: four decimal numbers from 0 to 255 without leading zeros, or RFC 4291's text of an IPv6 address, which can be in `[` and `]` and have a zone of letters, digits and `-._~` after `%` | known to be no DNS name: equal to no name, within no suffix |
| none, or anything else, such as `api.example.com:443`, `1.2.3` or a name that is not ASCII | unknown |

- A condition and an exemption read one host' and match suffixes alike: for a name of the first row, `host.dns == "a.example"` is
  `hostIn(["a.example"])` and `dnsWithin(host.dns, "corp.example")` is `hostSuffixIn(["corp.example"])`. They differ in three ways (`HostNameTest`).
  No host never matches an exemption, and is any host for a condition: each is the strict side. Text that is no DNS name, an IP address too, is
  compared by the helpers as it was listed, where a condition knows that an address is no name and takes any other text for any host. And
  the helpers normalise their entries, where a condition refuses a name that is not in the form of the first row. A compiled exemption (§4.3)
  reads the host as a condition does, and takes the other side where it is unknown.
- The name in `dnsWithin` has at most 250 characters. Below it 1,482 labels of one or two characters still fit, and below a shorter one at least
  56,354, so a text of 16 KiB cannot list all the names within a suffix, and no table has an answer for a name that cannot exist. A longer name is
  refused, by `parse` too: `==` says the same but for a few names.
- A handshake that names no host has an unknown one: the 2-argument `checkServerTrusted`, which Ktor's CIO engine calls, a socket that is not an
  `SSLSocket`, an `SSLEngine` made without a peer host, and `Revokt.evaluate` or an `EvaluationRequest` without `host`. There a condition on the
  host distrusts what it would distrust for any host, and `restedOnUnknown` says so. So under CIO `host.dns == "api.example.com" && …` holds for every server.
- **A condition on the host judges a handshake, not a request.** With revokt's bindings every host has its own; §5.1 "Shared connections" says where not.
- A condition on the host and the root judges the path revokt found. The JVM, and Android's plain delegate, do not say which root they
  used (§10 residual 20).

**`KeyAlgorithm`** is read from the `SubjectPublicKeyInfo`, never from a signature algorithm (`KeyAlgorithmTest`,
`KeyAlgorithmJdkTest`):

| The key's `AlgorithmIdentifier` | `KeyAlgorithm` |
|---|---|
| `id-ecPublicKey`, `id-ecDH` or `id-ecMQV`, and a named curve | the curve's name, or `EC_OTHER` for a valid OID that is not P-256, P-384 or P-521 |
| one of those three with explicit parameters, NULL or none | `EC_UNNAMED` |
| `rsaEncryption`, `id-RSASSA-PSS`, or one of two others that the JDK reads as an RSA key: `pkcs-1` (`1.2.840.113549.1.1`) and X.509's `rsa` (`2.5.8.1.1`) | `RSA` |
| Ed25519; Ed448; ML-DSA-44, 65 or 87; one of the 12 SLH-DSA sets | `ED25519`; `ED448`; `ML_DSA`; `SLH_DSA` |
| any other valid OID, an arc over 2^63 included | `UNKNOWN` |
| a malformed OID, malformed EC parameters, or trailing data | none: the key is unreadable |

Explicit parameters are well-formed when they have the ASN.1 structure of RFC 3279's `ECParameters`: the fields of it, of
`FieldID` and of `Curve`, each with its tag. No value is checked, and the field's own parameters, which RFC 3279 leaves to
the field type, are one element of any tag, unread: such a key is `EC_UNNAMED` whatever they hold. An OID is malformed when
it is empty, ends inside an arc or has an arc with a leading `80` octet.

**Unknown values.** Where revokt cannot tell a fact's value it tries every value the fact can have, and distrusts the certificate when
the condition is true for one of them:

| Unknown | Tried |
|---|---|
| the curve of an `EC_UNNAMED` key | every `EC_*` name |
| the algorithm of a certificate that was read and whose key's algorithm was not | every `KeyAlgorithm` |
| whether the platform ships the root | both values |
| the RSA length, of an RSA key whose modulus was not read and of a key whose algorithm was not | every length |
| a time of the leaf that was not read, and a lifetime below zero | every time, every lifetime |
| the root's key, where the path's last certificate is not known to be its root (§4.2 "A full test") or was not read | every key |
| the host, where there is none or it is neither a DNS name nor an IP address | every DNS name, and none |

With more than one unknown fact every combination is tried. A fact has one value in the whole condition, never one for each comparison, so a P-256 key
written out in full is distrusted by `cert.key == "EC_P256"` and by its negation, and nothing is distrusted by
`cert.key == "EC_P256" && cert.key != "EC_P256"`. The key's hash is always known, since it is of the bytes. An author cannot ask whether
a value is known (`DistrustConditionTest`; `DistrustConditionFuzzTest`, over generated tables; `ConditionValuesTest`, on paths).

**Where a root comes from.** The anchor snapshot (§5.1) carries an index of the roots the platform ships, read from
`PlatformTrust.systemAnchors()`, so the question can be asked of any certificate a path ends at, in the snapshot or not
(`AnchorOriginTest`). Every build reads them, whatever the policy and the sources, so a condition set later finds the same answer as one
set at the start (`ConditionEvidenceTest`). A delegate can go on trusting a root the platform has since dropped, as the JDK's does after an
upgrade in place, and that is not an added root: one that an earlier read of the instance named is `UNKNOWN` once a read does not
name it, and after one read that failed or was not complete, no snapshot built from then on, for the life of the
instance, has an `ADDED` root (`ConditionEvidenceTest`, `AnchorOriginTest`). Reads are one at a time, so each finds what the ones before it named. A root the platform dropped
between the making of the delegate and the first read does look added: nothing says that it was shipped. An evaluation reads one snapshot, so a refresh while it
runs does not change its answer (`EvaluatorTest`).

The cost of such a read is that a private CA the user added then stays `UNKNOWN` until the app makes a new instance, in practice until its process
restarts, and a condition on shipped roots distrusts that CA's keys as it does a shipped root's (`ConditionEvidenceTest`).
Only an exemption of the CA's anchor from `DISTRUST_CONDITION` helps.

| Origin | `root.isSystem` | When |
|---|---|---|
| `SYSTEM` | true | the root is one the platform ships |
| `ADDED` | false | it is not and never was in this instance, it is an anchor of the snapshot, and the platform read every root it ships, at every build of this instance up to the snapshot's |
| `UNKNOWN` | both are tried | anything else: the path's last certificate is not known to be its root (§4.2 "A full test"), the certificate is neither, the platform shipped it before, at the snapshot's build or an earlier one `systemAnchors()` was null, threw or named no root, `complete` was false or one of its roots could not be read, or the path's last certificate cannot be read or is a preload certificate |

A root is matched by its canonical subject (`PlatformTrust.canonicalSubject`, else the subject's bytes) and its exact public
key, not by its bytes as a whole: Android can report the server's copy of a root it ships. A last certificate in neither place can
be a path without its root, a root shipped since the snapshot, a Merkle Tree Certificate authority the list does not name, or an
anchor of one `<domain-config>`, so it is not taken for an added root (`ConditionPlatformAttackTest`, `ConditionAttackRouteTest`). The
cost: a condition on shipped roots can reject a private CA trusted for one domain alone, until the app exempts its anchor from
`DISTRUST_CONDITION`; and where a `<domain-config>` trusts an intermediate, which is not self-signed, a condition on issuers gives
`DISTRUST_CONDITION_UNCHECKED`, which no exemption lifts, and one on the root's key takes that root for any, so it can be `DISTRUST_CONDITION`. On the JVM the shipped roots are the
entries of `${java.home}/lib/security/cacerts` whose alias carries the JDK's ` [jdk` mark (`JvmPlatformTrustTest`); on
Android, [android.md](android.md)'s. Neither depends on the delegate, nor on any dataset revokt loads. A rebuild of the snapshot
publishes a change in the shipped roots alone (`RefreshAnchorsTest`).

**On a path** (`ConditionPathTest`, `ConditionUncheckedTest`; `ConditionPropertyTest`, over generated chains; `ConditionEvidenceTest`, over
the JDK's trust manager and TLS). The condition is a path rule beside L1 and L2, asked about every path they test
([onecrl.md](onecrl.md) §4), and also when neither has a generation. Two rules report it (§8):

- **`DISTRUST_CONDITION`** fires when the condition distrusts a certificate on `Verdict.path`. Each certificate it distrusts, on any path found,
  is one `Finding.DistrustedCertificate`, with `onReportedPath` true when that answer was given on `Verdict.path`: one
  intermediate can be distrusted under a root the platform ships and not under one the user added. Its `key` is null when the
  algorithm could not be read. `restedOnUnknown` is true when a value tried would have spared the certificate: on `Verdict.path` if it
  is distrusted there, else on the first path it is distrusted on.
- **`DISTRUST_CONDITION_UNCHECKED`** fires unless `Verdict.path` was tested in full, and the path it replaced too where the dates moved it (§4.2). It is set from the start and only such a test clears it, so
  no path, whatever the status, an unreadable certificate, and a throw before the test is complete all leave it set. A throw after it, in
  a CRLite query for example, is `ENGINE_ERROR` alone: the condition was asked, and its answer stands. For
  revocation `DEFAULT` allows what it could not evaluate; here a forger chooses the chain's shape.

**A full test** is of an aggregated path in date (onecrl.md §4 "In date") on which every position has an answer. A certificate that
cannot be read could be anything, and so could the issuers missing above a preload certificate, or above the last certificate of a
path the platform or the caller named when it is not known to be the root (§4.2 "A full test"): its own issuer can be the distrusted
one. The test is full all the same when no value of any `cert.*` fact is distrusted in that position, under what is known of the leaf and the root. So on such a path a condition on
the leaf alone is tested in full, and one on issuers is not. A distrusted certificate stands beside what could not be tested, and
both rules then fire. A leaf that is itself an anchor is asked about as a leaf. What divides the two rules is whether a finding can
name the certificate: one that was read, with a key that was not, is a hit of `DISTRUST_CONDITION`.

**Which path is reported.** A path with a distrusted certificate is not clean, so aggregation and the re-walk are those of
onecrl.md §4, with these differences:

- Between paths in date with no hit, the first one tested in full is reported before any other. One the condition could not be
  asked about in full is still reported before one with a hit: an unknown answer never moves the report to a path OneCRL lists.
- The re-walk also runs when a certificate on the first path cannot be read, and when that path's last certificate is not known to be
  its root, if the condition can distrust one there. It does not run for a preload certificate's missing issuers alone: the first walk
  has shown that no path reaches an anchor.
- A distrusted leaf ends the search, as a listed one does, only when the condition distrusts it under every root, shipped or not and
  whatever its key, each taken alone.
- With no aggregated path in date, `DISTRUST_CONDITION` fires for `Verdict.path` alone, not for a hit on any path, and `DISTRUST_CONDITION_UNCHECKED` fires,
  also when a path that is not aggregated is reported for its L1 or L2 hit and is itself in date and tested in full.
- With no path at all nothing presented is tested with the condition: a certificate on no path is not evidence, and
  `DISTRUST_CONDITION_UNCHECKED` fires already.
- The search among certificates that are not strict DER reads L1 and L2 only. When it takes the reported path away, a `DISTRUST_CONDITION` that
  fired stays, its findings marked off the path, and `DISTRUST_CONDITION_UNCHECKED` fires.

`DISTRUST_CONDITION` is exemptable by any predicate passed to an explicit `exempt()`, and the exemption covers the
whole condition for that anchor or host. As for an L1 or L2 rule, it sees no anchor when `Verdict.path` is not in date.
`DISTRUST_CONDITION_UNCHECKED` is not exemptable; a consumer that prefers to connect sets its outcome to `ALLOW`.

**On Android** (`ConditionPlatformPathTest`, `ConditionPlatformAttackTest`; `ConditionRouteTest`, through a trust manager;
`AlternativePathDeviceTest`, on Conscrypt). The platform may refuse a path revokt built, by its algorithm constraints, or because
a `<domain-config>` gives the host other anchors, and a server chooses what revokt can build. So when the policy has a
condition and the delegate names its path (android.md "Another path"), only a path the platform verified for this host answers the
condition, whatever route it came by:

- The path decision step 4 took from the platform is one. Any other is put to the platform: a path besides the first, and a first
  path that is the walk's, the PKIX fallback's or an anchor leaf, because step 4 failed, had no host', or set the platform's
  path aside as not strict DER.
- revokt passes the path's certificates to `platformTrust.verifiedChain(delegate, …, host')`. The answer must be the same path, each
  certificate equal by bytes, but for the root, which may be another certificate with the same canonical subject and key. A throw,
  or any other answer, is a refusal, and so is none from a delegate that named a path, or threw, for the presented chain. With
  no host' the question is put at no host; there is no retry.
- A first path the platform refuses stays reported, and `DISTRUST_CONDITION_UNCHECKED` fires, beside `DISTRUST_CONDITION` when the path has a distrusted
  certificate: an exemption of `DISTRUST_CONDITION` for that path's anchor does not accept the chain. It is asked about only when it is
  reported and tested in full. A path that ends at a preload certificate is always refused, since the platform's goes on to a root.
- Of the other paths the first in date, clean, tested in full and of the kind the re-walk stops at is asked about, and no other. One
  the platform refuses, and any not asked about, is not aggregated: the first path's hit stands. Their issuer keys are still
  queried, their hits are findings, and with no path in date their L1 and L2 hits fire as onecrl.md §4 says. Such a path never
  answers the condition, also when it is reported for its L1 or L2 hit and that rule is allowed or exempt.
- So there are at most two questions per policy with a condition, and the policy and the shadow policy share the answer for a path
  both ask about.
- This holds for an L1 or L2 hit too, under such a policy. Without a condition or the distrust dates (§4.2) nothing is asked, and any path the walk
  built counts.
- A chain the platform accepts only with what `verifiedChain` does not give it is rejected: the CT gap where the retry at no host
  fails too (android.md "The CT gap").
- A delegate that names no path, and the JVM, have nothing to ask: there the path stands as the walker built it (§10
  residual 20).

**In the shadow** (`ShadowConditionTest`, `ConditionPropertyTest`). When `policy` or `shadowPolicy` has a condition, each chooses its own
path: the shadow runs the path rules again from the walk's own decision, before any re-walk, under its own condition and a
fresh re-walk budget, and shares the walk's signature memo. It asks CRLite only about a leaf-issuer key the enforced
verdict did not ask about, on the same generation. `shadowVerdict` is the verdict its policy would give alone, so
`shadowWouldRejects` counts what turning the condition on would reject. With no condition on either side the path is the same,
and nothing runs twice. A throw inside the shadow leaves `DISTRUST_CONDITION_UNCHECKED` set beside `ENGINE_ERROR` when it has a condition
(`ShadowEvaluateTest`).

**The language** is CEL's `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `? :`, parentheses, and list, string, bool and
whole-number literals, `timestamp("…")` of a string literal, and `dnsWithin(host.dns, "…")`, whose first argument is that fact and whose
second is a string literal. A fact that is not a bool stands only there, directly beside a literal, on either
side of a comparison, or before `in` and a list of literals, and a literal that is not a bool stands only there. So each literal is checked
against the fact beside it, and two such facts are never compared. Two bool facts can be: `cert.isIssuer == root.isSystem`. `<`, `<=`, `>`
and `>=` compare numbers and times only.

| Beside | A literal is |
|---|---|
| `cert.key` | a `KeyAlgorithm` name |
| `cert.spkiSha256`, `root.spkiSha256` | 64 lowercase hex digits |
| `cert.rsaBits`, `leaf.lifetimeSeconds` | a whole number, 0 or more |
| `host.dns`, in `dnsWithin` too | a DNS name in the form of the first row of "The host": lowercase, with no trailing dot, `*`, port or IP address |
| `leaf.notBefore` | `timestamp("2026-12-31T23:59:59Z")`: a real date from 1970 to 9999, whole seconds, `Z` |

A condition whose answer for a key that is not RSA depends on `cert.rsaBits` is refused. `cert.key == "RSA" &&` before the
comparison is the simplest way to avoid that, and any expression with such answers will do.

`RevoktCel.compileDistrustCondition` throws `IllegalArgumentException` (`RevoktCelTest`) for an expression that is over 4 KiB of UTF-8; that
does not parse or type-check to bool, a misspelt fact included; that uses anything else, macros, other functions and a list of
mixed types included; that is nested over 250 levels deep, a fact, a literal, a list and `timestamp` each being one; whose literal is not
in the form of the fact beside it; whose evaluation fails for a value; that has over 16,384 combinations; or whose compiled form `parse`
refuses. The combinations are counted before the table is made as small as it can be, over the facts the expression uses: a bool has 2 values, `cert.key` 11, a hash one more
than are named, and a number or time the ranges that its literals make, each literal starting one and ending it.

**The compiled form** is JSON text:

```json
{"conditionFormat":1,"facts":1,"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"","axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}
```

- `facts` is the version of the facts and of the classification of keys the table was made with.
- `axes` holds each fact the answer depends on. A bool is `[false,true]`. A string fact has the groups of values that share their
  answers, one or more names in each. Every value no group lists is one more group, the last; the algorithm `UNKNOWN` is always in it and
  never listed. A number or time is cut into ranges, and lists where each but the first starts, which is at 0: `[2048]` is below 2048, and
  2048 and up. A time is its seconds since 1970. `host.dns` lists names, and suffixes as `*.corp.example`, which `corp.example` is within too. A
  host belongs to its own name if that is listed, else to the longest suffix listed that it is within, else to the last group.
- `distrusts` has one bit for each combination of groups, the facts in the order of the table above and the last changing fastest, as
  lowercase hex digits. The first bit is the highest of the first digit, and unused bits are 0. It holds the condition's answers as
  evaluated, before the rule for unknown values.
- **The table is the smallest one with its answers.** Groups that share all their answers are one, a name that answers as the last group
  does is not listed, two neighbouring ranges with the same answers are one, and a fact that changes nothing has no axis. Names in a group are sorted, algorithms as in `KeyAlgorithm` and
  hashes and hosts as text, and groups by their first name. A host's name or suffix is left out when the hosts that belong to it have the
  answers they would have without it. So one that answers as the last group does is listed, in a group beside it, where a suffix around it answers
  otherwise: `dnsWithin(host.dns, "corp.example") && host.dns != "a.corp.example"` has `[["*.corp.example"],["a.corp.example"]]`. So two conditions with the same answers have the same table.
- `expression` is for people. revokt never evaluates it and does not check that it matches the table.
- `toJson()` writes one line of ASCII with the members and facts in the order above, so equal text can be tested for.

`DistrustCondition.parse` throws `IllegalArgumentException` for text or a `toJson()` over 16 KiB, text §7.1's JSON parser refuses, a
missing, unknown or repeated member or fact, a member of the wrong type, a `conditionFormat` or `facts` other than 1, a value that is not
in its fact's form or is listed twice, a range that starts at 0 or out of order, an empty group, more than 16,384 combinations, a `distrusts` that does not fit the axes or sets an
unused bit, a table that is not the smallest one in its order, one whose answer for a key that is not RSA depends on `cert.rsaBits`, and a condition that distrusts nothing or everything, with
`EC_UNNAMED` taken as any curve. It reads members and facts in any order (`DistrustConditionTest`). A condition a release wrote keeps its
answers in later ones (`ConditionGoldenTest`). The format is not promised before 1.0.

Two conditions are equal when their format, `facts`, `axes` and `distrusts` are, whatever their expressions.

### 4.2 Distrust dates

Mozilla trusts some roots only for certificates issued up to a date: a browser keeps the old certificates of a CA it is
removing and refuses new ones. `DISTRUST_AFTER` holds the roots of a platform's store to those dates. They are data, not policy: the
file `/revokt/distrust.json` of the `revokt-denylist` jar ([onecrl.md §3](onecrl.md#3-the-bundled-denylist) "The distrust dates"),
the `DISTRUST_AFTER` generation. With no such generation no rule below fires, and no path is tested for them, no certificate parsed and
no question put to the platform (`DistrustPathTest`).

**On a path** (`DistrustPathTest`, `DistrustUncheckedTest`). The dates are a path rule beside L1 and L2, asked about every path they
test ([onecrl.md](onecrl.md) §4), and also when neither has a generation. Two rules report it (§8):

- **`DISTRUST_AFTER`** fires when `Verdict.path` ends at a root the file lists and the leaf's `notBefore` is after the root's date ("Which path
  counts" has one more case). Equal is
  not after. The comparison is in milliseconds, and it takes a `notBefore` that cannot be read as after; no verdict turns on either
  today, since a certificate with a fraction of a second or an unreadable time is not strict DER and fires `NOT_DER` (§9.2). The root is matched by the SHA-256 of its
  SPKI, so another certificate of the same key is the same root. Each root past its date that a found path ends at is one
  `Finding.PathHit`, with the root's `certSha256` and no `recordId`, after the L1 and L2 hits.
- **`DISTRUST_AFTER_UNCHECKED`** fires when there is a reported path, and neither it nor a clean path found was held against the dates in full
  and, where the platform can be asked, confirmed. It is set until such a
  test clears it, so a throw leaves it set. A chain with no path from the start does not fire it: the path's own rule speaks (`NO_ISSUER`, for example). Where `NOT_DER` or `PATH_BUDGET_EXCEEDED` takes the place of a path that fired it, it stays, as every rule already fired does (onecrl.md §4): else a hit hidden above that path would turn a reject into an accept under a policy that allows `NOT_DER` (`DistrustUncheckedTest`).

Only the root is tested, as Firefox, Chrome and the JDK do. A dated root that is an intermediate on the path, cross-signed by a root with
no date, is no hit. An unreadable certificate between the leaf and the root takes nothing from the answer. A leaf that is itself
the anchor is held against its own date.

**A full test** is of an aggregated path in date (onecrl.md §4 "In date"), whose leaf can be read and whose last certificate is the root
the path ends at. The walker's paths and the PKIX fallback's always end at an anchor of the snapshot. The last certificate of a path the
platform or the caller named counts as its root when it is such an anchor by canonical subject and key, or is self-signed: subject
and issuer are one name, by their bytes or in canonical form, and its own key verifies it, as with a root that one Android `<domain-config>` alone trusts. The path itself is trusted, not verified (§10 residual 20). Any other last certificate can be an issuer whose own issuer was
left out, and that one can be a dated root (`DistrustPlatformTest`). A path that ends at a preload certificate has no root to test. A hit
on a root that is known stands beside a test that is not full, of a path out of date for example, and both rules then fire. A last
certificate that is not known to be the root is no hit, whatever date its key has.

A verifier that throws there has verified nothing, so the root is not known, and `Verdict.findings` has one `Finding.VerifierError` (`NamedRootErrorTest`). It is there once, whether
a condition, the dates, a compiled exemption (§4.3) or several of them asked, and also when another path is reported in the end. The shadow shares the answer, so its verdict has the finding too, and has it alone when it
alone asked. When nobody asks nothing is verified. No rule reads the finding.

**Which path counts** (`DistrustPlatformTest`; `DistrustOracleTest`, which states this rule a second time and compares every combination
of up to three paths). A path to a root past its date is not clean, so another path to a root with no date, or a later one, lifts the
hit through the re-walk of onecrl.md §4. On Android the platform can be asked about a path, as for a condition (§4.1 "On Android"). A
path is *confirmed* when the platform named it or verified it for this host; where there is nobody to ask, every path is.

1. **The paths aggregated.** Under a condition, or once a path found ends at a root past its date, they are the first path and the
   confirmed ones. Otherwise they are those onecrl.md §4 aggregates, so a path the platform refused still lifts an L1 or L2 hit, as it
   does without the dates. The report among them is chosen as without the dates, but that a path past its date is not clean.
2. **The questions**, two per policy at most, a condition's included, and spent in this order:
   - the first path, if the platform did not name it and it is clean. When it is refused the re-walk runs, for the dates alone;
   - the first other path that is clean and in date;
   - at the end, when no confirmed path was held against the dates in full: the first path, if it is unnamed, not asked about yet and
     still reported, and then the paths in date past their root's date, in the order found.
3. **The verdict on the dates.** When a confirmed path was held in full and its root is not past its date, no other path is a hit in its
   place. When there is none, the first confirmed path past its date becomes `Verdict.path` and `DISTRUST_AFTER` fires, beside every rule that
   fired for the path it replaces and every L1, L2 and condition rule with a hit on itself. `DISTRUST_CONDITION_UNCHECKED` then fires unless both paths were tested in full. `DISTRUST_AFTER_UNCHECKED` fires unless `Verdict.path`, or a clean path, is confirmed and was held in full.
4. **With no aggregated path in date** `DISTRUST_AFTER` fires when `Verdict.path` ends at a root past its date, and also when any path found in
   date does, refused or not, as an L1 or L2 rule does there; `DISTRUST_AFTER_UNCHECKED` fires too. Otherwise an expired certificate would
   hide a dated root where the platform verifies nothing revokt asks (the CT gap).

**Certificates that are not strict DER.** The walker skips them (§5.1), so a server could write its CA certificate that way and show revokt
another path (`DistrustEvidenceTest`, over the JDK). Two rules prevent it, and either gives `NOT_DER` with the hit off the reported path:

- With no aggregated path in date, the paths are found once more with those certificates in, as onecrl.md §4 says, for the dates as for
  L1 and L2 and also when neither is loaded. One in date past its root's date is a hit; one in date that carries nothing new lets
  the decision stand. A spent budget there is `PATH_BUDGET_EXCEEDED`.
- When the platform named a path that step 4 set aside because it is not strict DER, the root of the platform's path is held against the dates, unless a
  confirmed path held in full answers for the chain: a clean one, or `Verdict.path` when it is past its date. One that the platform refused answers for nothing, also when `DISTRUST_AFTER` fires for it. A confirmed path with a hit of L1, L2 or a condition
  vouches for nothing, also when that rule is allowed or exempt: to Firefox and webpki such a path is a failed one like any other.
  It comes after the first rule and only adds: every rule fired for the path it replaces stays, also `PARSE_FAILED` and `PATH_BUDGET_EXCEEDED`, whose status `NOT_DER` replaces, and CT still judges that path (§5.7). This is about the
  rules that fire. An exemption sees the final path, with the status `NOT_DER` and no anchor, so one that reads the status can answer otherwise than it would have for the path replaced. With that status CRLite's results are aggregated as
  usual (§4 "Key aggregation"): `REVOKED` alone when there is one, else every other result's rule, which a spent budget's status would have left as findings.

So dates that touch no path found change no other rule, nor `Verdict.path`: they add `DISTRUST_AFTER_UNCHECKED` at most. A throw while the
re-walk runs for the dates alone is an `ENGINE_ERROR` like any other. What two questions leave open: when the first path and one clean path
are both refused, a path past its date that the platform would verify is not asked about, and `DISTRUST_AFTER_UNCHECKED` alone fires (§10
residual 22).

These are upper bounds. A chain whose path the platform named, clean and with a root that is known, costs no question for the dates. One whose first path it did not name costs at most one, and
a refusal at most a re-walk and one more. A named path past its date, or with another hit, costs at most two.

A preload certificate's missing root does not start the re-walk by itself; a leaf or root that cannot be read does. A condition and the dates each keep their own answer on a path.

**Exemptions.** `DISTRUST_AFTER` is exemptable by any predicate passed to an explicit `exempt()`, and applies whatever the
root's origin: a browser exempts a root the user added, but an app's own bundle of public roots looks the same here. An operator who
means it writes `exempt(Rule.DISTRUST_AFTER, Exemption.anchorCertIn(…))`. `DISTRUST_AFTER_UNCHECKED` is exemptable too, by host: it
fires where there is no anchor to vouch for. An exemption of either sees no anchor when `Verdict.path` is not in date, or
is one the platform was asked about and did not accept, or when its last certificate is not known to be the root, so a server
cannot choose the exempt anchor (`DistrustPlatformTest`).

**In the shadow.** The dates do not read the policy, so they alone never give the shadow a path of its own.

**What it costs an honest chain** (`DistrustOldStoreTest`, over the real certificates). A browser stops at its own copy of a new root; an old
platform store can lack it and reach an older, dated root that cross-signed it. CCADB has three such certificates
(`tools/distrust_cross_signs.py`, over the exports of 2026-10-25):

- SSL.com TLS RSA Root CA 2022, cross-signed by Entrust Root Certification Authority - G2, on AOSP's stores up to Android 14.
- Apple IST CA 8 - G1, an intermediate that both GeoTrust Primary Certification Authority - G2 and DigiCert Global Root G3 signed, on a
  store that holds the first, as AOSP's for Android 9 and 10 do.
- DigiCert Global Root G2, cross-signed by VeriSign Class 3 Public Primary Certification Authority - G5: AOSP's stores have held the
  DigiCert root since before Android 9, so the re-walk ends at it.

For the first two Mozilla's intermediates hold a certificate that leads to a root with no date, so with an `INTERMEDIATES` generation
the re-walk lifts the hit, on Android when the platform verifies the first clean path found. Without one, a server that sends only the certificate of the dated root is rejected (§10 residual 23).

### 4.3 Compiled exemptions

A `CompiledExemption` is an `Exemption` (§4) that an app writes in CEL and holds as text, so it can load one as data. It asks what the four
shipped helpers ask, and it runs where they do: for a fired `REJECT` rule that is exemptable, on the same `ExemptionContext`. What can be
exempted does not change: `DISTRUST_CONDITION_UNCHECKED`, `REVOKED`, `DENYLIST` and `CRLSET`, for example, cannot be (`CompiledExemptionStageTest`).

```kotlin
// revokt-engine, commonMain
class CompiledExemption private constructor(…) : Exemption { fun toJson(): String; companion object { @JvmStatic fun parse(json: String): CompiledExemption } }   // equals and hashCode by table; toString() shows the expression
// revokt-cel
object RevoktCel { @JvmStatic fun compileExemption(expression: String): CompiledExemption }
```

**The facts.** `facts` version 1 has these for an exemption, and none of a condition's others:

| Fact | Type | Value | Helper |
|---|---|---|---|
| `host.dns`, in `dnsWithin(host.dns, "corp.example")` too | string | §4.1 "The host" | `hostIn`, `hostSuffixIn` |
| `root.certSha256` | string | the SHA-256 of the DER of the root that the reported path ends at, in 64 lowercase hex digits | `anchorCertIn` |
| `path.platformOnly` | bool | whether the path's reason is `PLATFORM_ONLY` | `platformOnly()` |

**A doubt never lifts a rule.** An exemption accepts what a rule refused, so its strict side is the opposite of a condition's: with an
unknown value it lifts the rule only if it would for every value the fact can have, and with two unknown facts only if it would for every
combination (`CompiledExemptionTest`). A throw lifts nothing (§4).

| Fact | Unknown |
|---|---|
| `host.dns` | where there is no host, or it is neither a DNS name nor an IP address |
| `root.certSha256` | where `context.path.anchorCertSha256` is null, and where the path's last certificate is not known to be its root (§4.2 "A full test") |
| `path.platformOnly` | never |

- `anchorCertSha256` is null for a path that is empty or ends at a preload certificate, on one that is not in date (onecrl.md §4 "Exemptions", which
  says what that costs), and for the two rules of the dates in the other cases §4.2 "Exemptions" names. `!=` and `!` do not lift there either.
- The last certificate must be known to be the root for every rule, not only for those of the dates. So an intermediate that a
  `<domain-config>` trusts for one host cannot be exempted by `root.certSha256`, only by host. revokt works out whether it is known only
  when a compiled exemption asks.
- `NO_ISSUER` fires on an empty path, so an exemption of it that needs `root.certSha256` never lifts it.
- `root.certSha256` names one certificate. A root renewed with the same key has another hash and is not exempt.

**Beside the helpers.** Where the host is a DNS name and the root is known, a compiled exemption answers as the
helpers it is made of. Elsewhere there are two differences, and one made of the four helpers' questions with `&&` and `||` alone never lifts more
than they do (`CompiledExemptionTest`). With a negation in any form, `== false` too, it can: an IP address is outside every domain. `hostIn` and `hostSuffixIn` compare any text as it was listed, an IP address too, where a compiled exemption can
name no address and takes any other text for an unknown host, so it does not match there. And `anchorCertIn` takes the path's last certificate as
it is, for all but the rules of the dates.

**It must name something.** `compileExemption` and `parse` refuse an exemption that lifts a rule for a host and a root that are both not
listed in its table, for either value of `path.platformOnly`, and one whose table lifts nothing. The table is checked, so it does not matter how the
expression is written. It also holds combinations that no path has: `root.certSha256 == "<hash>" && path.platformOnly` is taken and never lifts a rule, since
a `PLATFORM_ONLY` path is empty. Refused are `true`, `path.platformOnly` alone, `!path.platformOnly`, `host.dns != "a.example"`,
`root.certSha256 != "<hash>"`, `!dnsWithin(host.dns, "corp.example")`, and any of them after `||`. So where host and root are both unknown no
compiled exemption lifts a rule.

What it allows is the author's to judge:

- **A wide suffix.** `dnsWithin(host.dns, "com")` names something, and lifts the rule for every host below `com`.
- **One name alone.** `host.dns == "a.example"` lifts the rule for that host under any root, and `root.certSha256 == "<hash>"` for any host
  under that root, which for a public CA's root is a large part of the web.
- **`||` where `&&` is meant.** `root.certSha256 == "<hash>" || dnsWithin(host.dns, "corp.example")` lifts it for each of the two alone.
- **A negation beside a name.** `host.dns == "a.example" && root.certSha256 != "<hash>"` lifts it for that host under every root but one,
  and under that one where the platform names a copy of it with other bytes (§10 residual 20). So `root.certSha256` belongs with `==` and `in`, never under `!=` or `!`.

**The language** is that of §4.1 without `<`, `<=`, `>`, `>=`, numbers and `timestamp`, which no fact here takes. `RevoktCel.compileExemption`
throws `IllegalArgumentException` where `compile` does, as far as a reason applies to these facts, and for an exemption that names nothing
(`RevoktCelExemptionTest`).

**The compiled form** is that of §4.1, with `exemptionFormat` for `conditionFormat` and `exempts` for `distrusts`, and the facts in the order
of the table above. `<hash>` stands for 64 digits:

```json
{"exemptionFormat":1,"facts":1,"expression":"root.certSha256 == \"<hash>\" && dnsWithin(host.dns, \"corp.example\")","axes":{"host.dns":[["*.corp.example"]],"root.certSha256":[["<hash>"]]},"exempts":"8"}
```

`CompiledExemption.parse` reads exactly what `toJson()` writes and throws `IllegalArgumentException` for anything else: for what
`DistrustCondition.parse` refuses, and for a space or an order that `toJson()` does not write. So a condition's text is no exemption, an
exemption's is no condition, and a text that was cut short is neither. An edit by hand that leaves another table in the right form is not
seen, since `expression` is not evaluated, so an app compares its text with its compiled expression in a test (`GuideConditionsTest`). A text a
release wrote keeps its answers in later ones (`ExemptionGoldenTest`). The format is not promised before 1.0.

## 5. Trust manager [M1]

### 5.1 Common flow

**Limits** (`object RevoktLimits`; walker budgets are documented constants; download and record caps are builder-overridable upward):

| Constant | Value | Meaning |
|---|---|---|
| `MAX_DEPTH` | 16 | a path holds at most `MAX_DEPTH + 1` certificates including the terminal; deeper is a dead end, not exhaustion (same convention in the reference walker) |
| `MAX_PRESENTED` / `MAX_PRESENTED_BYTES` | 64 / 1 MiB | presented certificates and their summed DER; beyond either the chain is `Budget(EXPLORATION_BUDGET)` without a walk (honest chains are under 20 KB; bounds per-handshake memory independently of `MAX_CERT_BYTES`) |
| `MAX_EXPLORED` | 256 | the walk's one work budget, as webpki's `Budget` and mozilla::pkix's `buildForwardCallBudget`: candidates explored per walk, at every depth, an anchor, a memo hit and a candidate the issuer rules refuse included, a loop not (it is skipped uncharged); the 257th is not explored and ends the walk `Budget(EXPLORATION_BUDGET)`. Each exploration makes at most one verifier call, so it bounds the verifications too |
| `FALLBACK_MAX_PRESENTED` | 8 | the PKIX fallback is skipped for longer presented chains; a `NotFound` on such a chain is `PATH_BUDGET_EXCEEDED`, never `NO_ISSUER`, whether the platform accepted it in step 1 or step 1 did not run (the walker-only harness, `Evaluator.evaluate`), and with the fallback enabled or disabled (decision step 6) |
| `CROSS_CALL_MEMO_ENTRIES` | 4,096 | per `Revokt`; the walk's signatures and [M3] those of SCTs (§5.7); `VERIFIED` only; synchronized, shared by concurrent handshake threads across trust managers |
| `ACCEPTANCE_MEMO_ENTRIES` / `ACCEPTANCE_MEMO_TTL` | 1,024 / 24 h | per trust manager; the 3-arg null-host retry memo (flow step 1), keyed (chain hash, host'), written only after a Socket/SSLEngine overload's flow step 1 returned; absolute TTL; an expired entry costs a failed lazy cleaner on a long-lived connection and buys no safety, hence long |
| `ENGINE_CLOSE_DRAIN` | 5 s | `RevocationEngine.close()` waits this long for in-flight queries (§3.2) |
| `FETCH_TIMEOUT` | 30 s | default `FetchRequest.timeoutMillis`, enforced by the engine (§3), so "a sync attempt completed" is bounded |
| `ANCHOR_REFRESH_MIN_INTERVAL` | 60 s | |
| `EVENT_RING_CAPACITY` / `REJECTED_QUEUE_CAPACITY` | 64 / 4,096 | |
| `MAX_TRUST_MANAGERS` | 16 | live instances per `Revokt`, builder-overridable in both directions, ≥ 1 (`limits { maxTrustManagers }`); live referents are counted through `WeakReference`, and before the cap throws every entry whose referent has cleared is evicted regardless of `ReferenceQueue` delivery, so a rebuilt client's dropped instance never counts |
| `MAX_CERT_BYTES` | 262144 | per-certificate DER size (measured max over the seed corpus with margin), of `getEncoded()` before any parse (§5.3, §9.2); a larger certificate is a dropped candidate (`candidatesDropped`; leaf: `PARSE_FAILED(OVERSIZE)`); §9.2 fuzzes to the cap + 1 and asserts the over-cap behaviour |
| `MAX_FILTER_BYTES`, `MAX_JSON_BYTES`, `MAX_X5U_BYTES` | 16 MiB, 4 MiB, 64 KiB | caps for **unsigned** bodies (the changeset JSON itself, x5u; a stored or seed `index.bin` is read only up to 1 MiB, §3.2); for a `SIGNED` attachment the cap is `min(attachment.size, MAX_FILTER_BYTES)` (hash and size both verified; a signed record declaring more is `SyncOutcome.FAILED` with `ATTACHMENT_OVER_CAP` and advances nothing: a 16 MiB freeze is recoverable by raising the cap, a crash loop from one bad signed record is not); enforced while inflating; bodies are fetched, verified and written **one at a time**, so heap peak is one body plus its decode |
| [M2] `MAX_CRX_BYTES` | 32 MiB | cap for a CRLSet CRX body, a stored one included, and for each archive entry while inflating, builder-overridable upward (`limits { maxCrxBytes }`); a fetched body over it is `FAILED` with `CRX_FETCH`, an entry `CRLSET_MALFORMED`, a stored file a failed load (crlset.md, `CrlSetSyncTest`, `CrlSetArchiveTest`, `CrlSetStoreTest`) |
| [M2] `MAX_PRELOAD_RECORDS` | 8,192 | record cap per `INTERMEDIATES` changeset in place of `MAX_CHANGESET_RECORDS`, builder-overridable upward (`limits { maxPreloadRecords }`); over it `TOO_MANY_RECORDS` before any body fetch; it also caps the bundle's entries (§7.4, `PreloadSchemaTest`, `PreloadBundleTest`) |
| `MAX_CHANGESET_RECORDS` | 1,024 (why: [core-rationale.md §5.1](../design/core-rationale.md#51-common-flow)) | record cap per changeset after channel filtering ([M2] `INTERMEDIATES` has its own, `MAX_PRELOAD_RECORDS`, §7.4); a changeset over it is rejected before any body fetch. There is no per-sync total, so a sync is bounded by these counts and the per-file caps, about 16 GiB from a malicious server holding a valid signature (1,024 × 16 MiB), which is accepted |
| `MAX_BACKOFF` | 24 h | cap on honoured `Backoff`/`Retry-After` and on persisted `backoffUntilMillis`; computed failure backoff ≤ the 6 h poll interval; the longest wait between two scheduled syncs |
| `POLL_INTERVAL` / `POLL_JITTER` | 6 h / 36 min | the wait after a sync that did not fail, plus a jitter uniform in `[0, POLL_JITTER)` (§5.1 "The sync schedule"; `RevoktLimitsTest`) |
| `MIN_POLL_DELAY` | 60 s | the shortest wait between two scheduled syncs, so a `Retry-After: 0` or a backoff already past never re-polls at once (§7.1) |
| `INITIAL_DATA_WAIT_COMPAT`, `INITIAL_DATA_WAIT_DEFAULT` | measured (§6.4's `INITIAL_DATA_WAIT_<CHANNEL>` rule) on Android; a fixed 2 s on the JVM (§11) | readiness deadline per channel |

The name-constraint comparisons of one walk, and of one fallback path, are bounded at 250,000, webpki's
`name_constraint_comparisons`: one per name and subtree of its form, and one more per AVA pair a directoryName comparison
compares (fixture (as), "the comparison budget shared by two candidates"; `DecideFallbackTest`). A name is never compared with a subtree of
another form, a pair that has zero comparison charges (fixture (as), "500 names, each in a subtree of its own"; `NameConstraintsTest`). A comparison reads no more of the longer of a name and a subtree than of the shorter, or the
253 octets of a DNS name (`PkixNamesTest`), and a walk checks one candidate against one certificate once, charging each path that meets it as if it were checked again (`ReconstructTest`). The bound is internal, not a `RevoktLimits` constant, and a separate unit in the walk's one
budget, as webpki counts it: spending it ends the walk `Budget(EXPLORATION_BUDGET)`, as `MAX_EXPLORED` does.

**Flow**

```
checkServerTrusted(chain, authType, socket|engine|host|none)
  1. platform.checkServerTrusted(...)                                 // authoritative; throws → done. Under OFF: return here.
     Android 3-arg overload (OkHttp's chain cleaner, which runs lazily: when a pin matches, when consumer code reads handshake.peerCertificates, or where hosts may share a connection; so seconds or minutes after the socket overload): compute chainHash and host' first; if the **acceptance memo** holds (chainHash, host') (a per-trust-manager LRU of `ACCEPTANCE_MEMO_ENTRIES` entries with the `ACCEPTANCE_MEMO_TTL` absolute TTL, written **only** at flow step 2 of a Socket or SSLEngine overload whose flow step 1 returned, never by a 3-arg call or by `Revokt.evaluate`; keyed without the anchor snapshot id, since the platform's acceptance does not depend on revokt's snapshot and the retry re-validates under the platform's current trust store, so a `refreshAnchors()` cannot empty it; live in every lifecycle state and under every `Enforcement`, since it records platform acceptance only and OkHttp's cleaner runs after `close()` for connections made before it), step 1 is the extension call with host' and, on a throw, the null-host retry of decision step 4 (that overload enforced CT with the TLS SCTs and the pins, so the retry re-validates nothing the platform has not accepted for this chain and host); otherwise step 1 is the extension call with host' only, and its returned list is this call's step-4 result. At most two platform validations of the presented chain per 3-arg call, the second only the null-host retry; the retry is never applied to a chain and host no socket or engine overload has accepted, which a direct 3-arg caller (a consumer's own `X509TrustManagerExtensions`) therefore never obtains.
  0. readiness (after step 1; waiting overloads only, under needsData): dataReady.get(max(0, dataDeadline − now)), TimeoutException = proceed; the anchor snapshot needs no wait, it exists before any handshake can go past step 1 (§5.1 "Anchor snapshot")
     needsData = requiredDatasets.isNotEmpty() && (outcome(NO_DATA) == REJECT || outcome(NO_ISSUER) == REJECT), from the (policy, policyEpoch) pair read once here when step 0 runs   // NO_ISSUER is here because from M2 the preload is data that can turn NO_ISSUER into Found
  2. gen = generationSnapshot (one @Volatile read: epoch, dataStates and, for CRLITE, the prepared generation and its coverageEnd; threaded through decide and steps 3 and 3a; every issuer key's query of this evaluation goes to that generation and to no other, §3.2 "Ownership")
     chainHash when the acceptance memo or event needs it = sha256(for each cert in order: u32be(len) ‖ DER); host' = host (argument, socket.handshakeSession.peerHost or engine.peerHost; none for the 2-arg overload, a socket that is not an SSLSocket, or a read that throws) with ASCII A–Z folded to lowercase, never Unicode case folding (RFC 4343), and one trailing dot stripped, applied once (it is not idempotent) when ExemptionContext.host is filled; an empty result is no host
     (policy, policyEpoch) = the pair step 0 read, else one @Volatile read now; threaded through steps 3, 7, 8, the exemptions
     shadowPolicy = read once beside the policy pair at step 0 or here; threaded through step 3a
     for a Socket or SSLEngine overload: acceptanceMemo.put(chainHash, host')   // flow step 1 returned, so the platform accepted this chain and host; written before any lifecycle or Enforcement check (under OFF, in CREATED and in CLOSED the write still happens right after flow step 1)
     index = trustManager.candidateIndex (the one @Volatile read of the anchor snapshot per handshake; its id is anchorSnapshotId; decision step 1 uses this reference and performs no read of its own)
     walk = decide(chain, index)                                    // decision steps 1–6, freshly on every eligible call; the VERIFIED-only signature memo is shared across calls
  3. verdict = evaluate(walk, gen, policy)                                                            // decision steps 7–8; the enforced catch boundary closes here: the verdict is final before any event work
  3a. shadowVerdict = evaluate(walk, gen, shadowPolicy) under its own boundary (the §5.5 catch rule) when set, skipped (null) when verdict carries EngineError(BOUNDARY); when either policy has a distrust condition it starts from the walk as step 2 left it, not from the enforced verdict's path (§4.1 "In the shadow")   // after the enforced boundary closed: a throw yields a shadow Verdict carrying Finding.EngineError(BOUNDARY) and never touches `verdict`; counters (`rejects`/`wouldRejects`/`fired`/`exempted`, per-dataset and per-reason maps from `verdict`; `shadowWouldRejects` from `shadowVerdict`) are applied by `apply()` here, after 3a, never inside `evaluate`. Runs on every eligible trust-manager call and in `Revokt.evaluate`; `Evaluator.evaluate` evaluates the enforced policy only, `shadowVerdict` null
  3b. emit event, all of it (the chain hash, the leaf serial, the clock read, the enqueue) under one catch, so a non-fatal throw counts listenerFailures and never reaches step 4 (`RevoktListenerTest`); each listener's drain submission (executor.execute) runs under its own try/catch; a throw (RejectedExecutionException after shutdown, or any Throwable other than a VirtualMachineError except StackOverflowError, as §5.5) counts listenerFailures, removes that listener and clears its cursor; the ring entry is untouched, so droppedEvents/droppedRejectedEvents are unaffected; nothing here changes the verdict or step 4
  4. if enforcement == ENFORCE && verdict is Rejected throw RevoktCertificateException(verdict)
```

**Decision list** (steps 1–6 are `decide`, steps 7–8 are `evaluate`; total and ordered; **every exit from steps 1–6 continues to step 7**;
`decide` and `evaluate` run inside the one catch boundary, and the walk itself never
throws: a verifier throw is `INVALID` plus `VerifierError` (also after these steps, where a rule asks for the root of a named path, §4.2 "A full test"), a `canonicalSubject` null or throw means "no
canonical match" with raw-byte and SKI matching still applied, for any verifier):
1. Use the `CandidateIndex` reference captured by the single `@Volatile` read at flow step 2 (built
   before any handshake can go past flow step 1, §5.1 "Anchor snapshot", and replaced whole by
   `refreshAnchors()`, so a handshake sees exactly one index); its id is threaded through every later step; `Evaluator.evaluate`, which has no flow step 2, performs
   that one read at its own entry. (`NOT_WALKED` is reserved for "the engine did not get here".)
2. Leaf is an anchor by bytes (compared against the index's parsed anchor byte set, so an anchor
   the parser dropped at index build never matches) → `Found([WalkPath([leaf], terminal = ANCHOR)])`, `leafKeys = {leaf.spkiHash}`.
3. Parse the leaf. Not §9.2 strict DER → `NOT_DER`, checked before step 2 (`StrictDerTest`); else unparseable → `PARSE_FAILED(STRUCTURE)`, over `MAX_CERT_BYTES` →
   `PARSE_FAILED(OVERSIZE)` (checked before the parse), and a leaf the parser marks
   `producerKeyable == false` (the conservative keyability profile of §9.2, a function of the signed `tbsCertificate` alone; D8) → `PARSE_FAILED(PRODUCER_UNKEYABLE)` with its `keyabilityClause`:
   the leaf is never queried (counters zero; why, and the D8 gap: §10 item 8).
   Walk and fallback do not run. [M2] Behind a `STRUCTURE` or `OVERSIZE` leaf L1 and L2 still test the other presented
   certificates, and when one of those is past `MAX_PRESENTED` or `MAX_PRESENTED_BYTES` the result is
   `Budget(EXPLORATION_BUDGET)`, not `PARSE_FAILED` (onecrl.md §4 "With no path"). `producerKeyable` gates the leaf only: an issuer candidate is never dropped for it.
   `presented.size > MAX_PRESENTED` or summed DER > `MAX_PRESENTED_BYTES`, both over the raw presented chain before any candidate is dropped (`MAX_PRESENTED` bounds parsing, §10) → `Budget(EXPLORATION_BUDGET)` without a walk.
   - **[M2] A `PRODUCER_UNKEYABLE` leaf is walked.** From M2 such a leaf goes on through steps 4–6 as any leaf does (the
     presented cut above included), so the L1/L2 layers test the paths found at step 8 ([onecrl.md](onecrl.md) §4;
     B139). Walk and fallback still never run for `NOT_DER`, `STRUCTURE` or `OVERSIZE`. Its status follows steps 4–6:
     - where any leaf's would be `FOUND` or `NO_ISSUER`, it is `PARSE_FAILED(PRODUCER_UNKEYABLE)`, with the path found,
       if any, as the reported path; `PARSE_FAILED` comes before `NO_ISSUER`, so `DEFAULT` still allows a gap leaf with
       no hit, and `STRICT` still rejects it;
     - where it would be `PATH_BUDGET_EXCEEDED` (the presented cut, a walk `Budget`, `FALLBACK_LIMIT`) or `NOT_DER`
       (step 6), it is that, as for any leaf. Goal 3's exception holds whatever the leaf's keyability. L1/L2 test nothing on these two statuses, which both presets reject.

     Step 7 queries no key for it, and the leaf stays "never queried". An L1/L2 hit fires its evidence rule, which
     comes before `PARSE_FAILED` in `Rule.PRECEDENCE`. In M1 nothing reads the paths, so the leaf stops here.
   - **[M5] MTC path.** A Merkle Tree Certificate (MTC, references.md "M5") names its issuer in a form Mozilla's
     producer does not read, so its leaf fails the profile. The reported path is an MTC path when all of these hold
     (`MtcPathTest`):
     - the platform or the caller verified it: it is step 4's path or a `verifiedPath`;
     - it holds exactly two certificates, the second its anchor;
     - the leaf's outer `signatureAlgorithm` and its TBS `signature` are both `id-alg-mtcProof`
       (`1.3.6.1.5.5.7.6.67`) with no parameters;
     - the anchor holds the extension `1.3.6.1.5.5.7.1.38` exactly once, marked critical. Its content is not judged,
       since the platform verified the link.

     The server chooses the leaf's algorithm, so the leaf alone is never enough: under any other anchor, or on a longer
     path, every check is as for any leaf. On an MTC path the keyability gate does not apply, so its status is
     `FOUND`. The path keeps its issuer key, step 7 queries no key, and `MTC_UNCHECKED` fires at step 8: no source revokt
     has says whether the certificate is revoked. L1, L2 and the data rules are as on any path (`MtcRevocationTest`).
     revokt cannot verify an MTC's link itself, so a path from the walk, the re-walk (onecrl.md §4) or the fallback is
     never an MTC path, whatever its certificates, and is decided as for any leaf. So is the decision when the re-walk
     reports such a path in place of the platform's (`MtcRouteTest`, `MtcRevocationTest`).
4. Android with `host' != null`: `platformTrust.verifiedChain(delegate, chain, host')` → `Found([chain'], source = PLATFORM)`;
   a `PLATFORM` chain of one certificate yields `leafKeys = {leaf.spkiHash}` as step 2 does.
   On a throw (the §5.2 CT gap): retry `verifiedChain(delegate, chain, null)` (Conscrypt's `checkCT`
   needs a host; NSC pins cannot exist without a `<domain-config>`, which already forbids the null-host
   call; step 1 has enforced both) → `Found(PLATFORM)`; only if
   that also throws continue to step 5. [§4.1 "On Android"] A policy with a distrust condition, or the distrust dates (§4.2), may put two more calls at step 8,
   about paths the platform did not name, and a shadow policy that chooses its own path, two more. **The null-host retry is available only when the
   application's network security config has no `<domain-config>`**: AOSP `RootTrustManager`
   throws `CertificateException("Domain specific configurations require that the hostname be
   provided")` on a null hostname otherwise (Appendix A); the 0.3 probe confirms behaviour per image,
   with and without a `<domain-config>`, it does not establish availability.
5. `walk = reconstruct(presented, index)`, which skips a candidate that is not strict DER (§9.2); `Found` → step 7, except that [M2] a walk whose only path ends at a preload certificate runs step 6 first (§7.4 "The walk").
6. `fallback = pathBuilder.build(presented, anchors, now)` if the fallback is enabled and `presented.size ≤ FALLBACK_MAX_PRESENTED`,
   for this decision; a `build` that returns null, throws, or returns a path decide cannot use (shorter than
   the leaf and its issuer, holding a null element, not starting with the presented leaf's bytes, not ending at an
   anchor of the index by exact bytes, holding a certificate that does not parse, or failing the issuer rules of
   "Why this is sound" below, nameConstraints and the comparison bound included; `DecideFallbackTest`) is a
   **failed** fallback. A throw is caught here
   and is never an engine error, except that every `VirtualMachineError` other than `StackOverflowError` is rethrown,
   as at §5.5's catch boundary. The decision outcomes are:
   - walk `NotFound`, or [M2] a walk whose only path is `PRELOAD`, and the fallback finds a path → `Found([fallback], usedFallback = true)`.
   - no strict-DER path, but one through a certificate that is not, step 4's or step 6's path included, and [M2] a
     `PRELOAD` path as well as an `ANCHOR` one (§7.4 "The walk") → `NOT_DER` (§9.2; `DecideTest`). [M2] A walk whose
     only path is `PRELOAD` and whose fallback found none is `NOT_DER` when an `ANCHOR` path through a certificate that is
     not strict DER exists, and `PATH_BUDGET_EXCEEDED` when the search for one spends its budget; a `PRELOAD` path through
     such a certificate leaves its strict `PRELOAD` path standing (walker fixture (au)) unless step 8 finds that it hides
     an L1/L2 hit (onecrl.md §4 "Certificates that are not strict DER"). Beside a path the platform did not confirm it can hide a dated
     root too (§4.2).
   - walk `NotFound`, the fallback was **skipped** (chain too long) and the platform accepted in
     step 1 (or step 1 did not run: the walker-only harness and `Evaluator.evaluate`) → `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)` (the walk itself completed) and `FallbackNotUsed(SKIPPED)`.
   - walk `NotFound` and the fallback failed (`FallbackNotUsed(FAILED)`): on a trust-manager binding (and `Revokt.evaluate`, which always runs step 1), **any** such walk
     `NotFound` is `NO_ISSUER(PLATFORM_ONLY)`, whatever the walk recorded: the platform trusts a chain neither revokt's
     walker nor its PKIX builder can reproduce (divergent canonicalisation, constraints, verifier or anchors). The
     walker's own reason is kept as `walkerReason` on the evaluation's `DEBUG` line, and every recorded OID in an `UnsupportedAlgorithm`
     finding. In the walker-only harness and `Evaluator.evaluate` it is `NO_ISSUER(UNSUPPORTED_ALGORITHM)` when the walk recorded an
     own signature OID (`tbsSigOid`) in `unsupportedOids()`, in mozilla::pkix's order (`CheckIssuerIndependentProperties`
     runs before `VerifySignedData`):
     - every candidate that is not an anchor, when explored, whether or not it verifies its child;
     - the leaf only once a candidate was found for it (pkix's end-entity deferral), so a leaf presented
       alone is `NO_ISSUER(NO_CANDIDATE)`.

     A candidate's key or curve OID never counts. Otherwise it is `NO_ISSUER` with the walker's reason, with no
     collapse to one error when candidates fail differently.
   - walk `Budget`: the walk carries no path (it stops at its first), so only the fallback path's issuer key is
     evaluated in step 7, **only so that `REVOKED` is reported when reachable**; the path status
     is `PATH_BUDGET_EXCEEDED(EXPLORATION_BUDGET)` regardless; `usedFallback = true` when a fallback path was evaluated.
   - **fallback disabled** (`pkixFallback(false)`, and the walker-only harness's disabled path):
     `pathBuilder.build` is never called, and step 6 gives what the branches above give when no fallback path
     exists, with `FallbackNotUsed(DISABLED)` wherever the fallback did not run because it is configured off
     (`SKIPPED` is the enabled, too-long case only). Walk `Budget` → `PATH_BUDGET_EXCEEDED`, the same
     as with the fallback enabled, with no key evaluated and `usedFallback = false`; walk
     `NotFound` with `presented.size > FALLBACK_MAX_PRESENTED` → `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)`,
     whether or not step 1 ran; any other walk `NotFound` → `NO_ISSUER`, its reason under the
     fallback-failed branch's rule. On a trust-manager binding any such walk `NotFound` is `NO_ISSUER(PLATFORM_ONLY)`,
     whatever the reason, `walkerReason` keeping the walker's reason.
   - **The fallback finding**: exactly one `Finding.FallbackNotUsed` when the walk ended `NotFound` or
     `Budget`, or [M2] found only a `PRELOAD` path, and no fallback path was evaluated (`usedFallback = false`), on every
     branch above: `DISABLED` with the fallback disabled; else `SKIPPED` when `presented.size > FALLBACK_MAX_PRESENTED`;
     else `FAILED`. A fallback path evaluated, an `ANCHOR` walk `Found`, and every exit before step 5 carry none. It never changes the path status or a
     rule.
7. Data: the data rules (`NO_DATA` for each required dataset with no generation and not `pending`,
   never with a generation installed from a seed for that dataset; `STALE`) were computed from the generation
   snapshot (read at flow step 2) before decision step 1, outside the catch boundary (a throwing consumer `Clock`: below), and are merged into every verdict whatever
   the path status or any exception. Then evaluate CRLite once per distinct leaf-issuer key (none for a `PRODUCER_UNKEYABLE` leaf, whose paths only L1, L2 and CT (§5.7) read, and none on an MTC path, step 3); `REVOKED` wins; every evaluated key
   gets a `Finding.Crlite`; on `Budget` only `REVOKED` fires a rule, other results are findings only.
   **With no path** (`NoPathCrliteTest`, fixture (np8); `NoPathPropertyTest`; `NoPathEvidenceTest`; B320): on `NO_ISSUER` no path names the leaf's issuer, so CRLite is asked about the leaf under each
   distinct key of the other presented certificates the parser reads, and a `REVOKED` counts when that key verifies the leaf's signature: `REVOKED` fires beside `NO_ISSUER`, with a
   `Finding.Crlite` for the key. Every other answer, and `REVOKED` under a key that did not sign the leaf or where the verifier cannot say, is no finding and fires nothing, so a
   chain is rejected for this only when its leaf is revoked, but for a false `REVOKED` under a second encoding of its issuer's key (§10 residual 14), as on a found path. The status, its reason and the empty `issuerSpkiSha256s` do not change. The filter is asked first, and a signature is verified only after a
   `REVOKED`: at most 7 more queries and 7 more verifications (`FALLBACK_MAX_PRESENTED` less the leaf), no verification while nothing answers `REVOKED`, and neither when a path is found. The leaf's own bytes, presented again, are skipped.
   A returned `ENGINE_ERROR`, which the built-in engine makes of an exception in a filter, is such an "other answer" and dropped. A `query` that throws is the boundary's error, as below: no exemption and no shadow runs, and the hits confirmed
   before it stand. A verifier that throws leaves its link undecided, keeps the thread's interrupt, and gives no `VerifierError` and no count in `verifierErrors`. What is verified here is not added to what L1 and L2 verified, so it changes no answer of a shadow that runs them again.
8. Rules fire from the path status, [M5] an MTC path (step 3), the CRLite results, the policy's distrust condition (§4.1 "On a path"), the distrust dates (§4.2), the CT answer for the reported path [M3] (§5.7, asked after step 7), the L1/L2 path evidence [M2] (onecrl.md §4; on `NO_ISSUER` or
   `PARSE_FAILED` with no path, over the presented certificates and the anchors that issued one, the status unchanged), the `DataState`s
   and an exemption that throws; outcomes from the policy; exemptions for fired exemptable `REJECT` rules;
   `Verdict.rejectingRule` is the first fired, non-exempted `REJECT` rule in `Rule.PRECEDENCE`; `rejects`/`wouldRejects`
   increment once on it;
   `fired` and `exempted` increment per rule.
   **Steps 7 and 8, in detail**:
   - **Engine results:** an engine `ERROR`, or a published `NO_DATA` that does not fire `ENGINE_ERROR` (another key is
     `REVOKED`, for example), is recorded in that key's `Finding.Crlite`; `Finding.EngineError(ENGINE)` is attached
     only when `ENGINE_ERROR` fires from the engine.
   - **After a boundary catch** no exemption runs: exemptions completed before it stand, and the verdict is the rules
     fired so far plus `ENGINE_ERROR(BOUNDARY)`.
   - **`Verdict.dataStates`** covers `requiredDatasets` ∪ the snapshot's configured datasets, independent of the path.
     A required dataset the snapshot lacks gets `generationId` null, so `NO_DATA` fires.
   - **A throwing consumer clock** gives `ENGINE_ERROR(BOUNDARY)`, the path `NOT_WALKED`, `ageMillis` null and
     `stale` false everywhere (no `STALE`), and [M2] no path judged in date or out of it; `NO_DATA` is still computed, and no exemption runs.
   - **`engine.query` throwing** (a breach of its never-throws contract) is caught at the boundary: producer
     `BOUNDARY`, `engineName` null. Keys answered before it keep their findings and rules, and later keys are not
     queried.
   - **No key**: a decision whose status fires no rule of its own
     (`FOUND`, `NOT_WALKED`) and that has no leaf-issuer key is the boundary's `ENGINE_ERROR`, so an empty key set is
     never a clean answer. `Evaluator.evaluate` with a `verifiedPath` whose second certificate revokt cannot parse
     reaches it: the path is `FOUND` with no key. A `PRODUCER_UNKEYABLE` leaf is not such a decision: `PARSE_FAILED`
     fires, so its empty key set is no engine error.

| Overload | Who calls it | Waits? | Before readiness |
|---|---|---|---|
| `(chain, authType, Socket)` | OkHttp, HttpsURLConnection, Ktor OkHttp/Android; Conscrypt's `ConscryptEngineSocket` forwards here | yes | waits |
| `(chain, authType, String host)` 3-arg | OkHttp's Android chain cleaner, lazily after the socket overload (flow step 1) | yes | its step 1 is flow step 1's (the acceptance memo; at most two platform validations of the presented chain, and two of paths it did not name under a distrust condition or the distrust dates, and two for a shadow that chooses its own path, §4.1, §4.2); the last validation's returned list is the call's return value and its step-4 result; declared on the final `RevoktTrustManager` in `revokt-jsse` (`revokt-android` cannot subclass it); where `verifiedChain` returns null (the JVM; an Android plain delegate, [android.md](android.md)), its flow step 1 is the delegate's 2-arg call, host' is its `host` argument, and it returns `platformTrust.cleanedChain(…)`; `isSameTrustConfiguration` is `platformTrust`'s |
| `(chain, authType, SSLEngine)` | `java.net.http`, Netty, Ktor Java | no | seed if loaded; until the start task has installed a generation or ended (the seed, then the first sync) the dataset is `pending` and `NO_DATA` does not fire (allow), so the Android seed load never rejects on a non-waiting overload; `NO_DATA` only once the start task found nothing local; the anchor snapshot always exists in `STARTED` |
| `(chain, authType)` 2-arg | Ktor CIO, casts to `X509TrustManager` | no | as above; step 5 runs via `reconstruct` |

**Lifecycle.** `RevoktLifecycle`: `CREATED → STARTED → CLOSED`; `start()` and `close()` are
idempotent; `start()` after `close()` throws. **`start()`, synchronous on both platforms** (may throw;
performs small disk reads, calls each delegate's `getAcceptedIssuers()` and takes the factory lock
and the store lock, so call it off the main thread, as `startAsync()` does, or under `StrictMode.allowThreadDiskReads`;
`seed.json` is the first, stored entry of the seed zip's central directory, §6.5, so the header read is a few small reads: the end-of-central-directory record, the central directory, then the first local header). **The
whole synchronous part runs under the factory lock of "Trust managers per delegate"** (an internal
`STARTING` flag set under the lock for its duration, released around the sole-seed decode below) and the
lifecycle flips to `STARTED` as its last step under that lock, so no `trustManager(d)` and no second
`start()` can observe a flip that is later undone (a second `start()` that finds `STARTED` under the
lock returns at once, on the JVM without joining the loader; the `STARTED` state is published and
listeners dispatched after the lock is released). First, build the anchor snapshot of every trust
manager created so far on the calling thread ("Anchor snapshot" below; `revokt.trustManager` only if
it has been created; on Android this is also the warm-up of the NSC certificate sources);
a failure throws `IllegalStateException` before any registry entry or store lock is taken. Then register `storage.identity()` in the in-process registry when non-null
(a second instance on one store throws `IllegalStateException` before any lock is taken, `StoreOpenTest`,
`RevoktStoreTest`), `storage.lock()` (the internal `StoreLockedException` → `STORE_LOCKED`, and the instance runs on
`inMemory()` for the life of the process, §3), read `store.version` (an empty store is initialised silently; lower →
`STORE_MIGRATED`, higher → `STORE_NEWER_LAYOUT`; a malformed or unreadable one, or none beside other entries →
`STORE_UNREADABLE`, §6.5); a `start()` that throws after the lock and before its loader runs releases it and
deregisters the identity; once the loader runs it owns the store, and only `close()`, after stopping the loader, releases
it (`RevoktStoreTest`), the
pointer and its `live` generation file through §6.5 Load's steps 1 and 2 (a failure → treated as no stored generation,
`storeFailures++` and no warning: the next install heals it, and `STORE_UNREADABLE` means only that the instance runs
in memory, §3; test-plan.md (e), `CrliteRuntimeStartTest`), and the `seed.json` header (`SEED_CHANNEL_MISMATCH` →
`IllegalStateException`). **When the sole-seed `ENFORCE` configuration finds no pointer and `live` that pass Load's
steps 1 and 2** (§4 S bullet) the factory lock is now released, the seed is verified, rebuilt, prepared
and published on the calling thread (more than the interpreted load on the default channel in [core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage), since the seed's
bodies are also inflated, hashed and decoded for `buildIndex`),
the lock is re-taken, snapshots are built for any trust manager created in the gap (it saw `CREATED`
and built nothing), and the flip follows; a `trustManager(d)` racing this therefore blocks only for the
lock's short holds, never for the decode. **The other two racers in the gap, stated**: a second `start()`
that finds `STARTING` under the lock waits on the lock's condition until the first completes and then
returns or throws per the first's outcome (it never registers, locks or decodes a second time, so
`prepare` stays serialised; the WorkManager worker's `start()` racing the app's is this case); it waits
uninterruptibly and keeps its interrupt, and when the first threw it throws a new `IllegalStateException` whose cause is
the first's throwable (`RevoktLifecycleTest` "fixture h a second start during the sole-seed decode ends as the first
did, with one prepare call");
`close()` that finds `STARTING` sets a cancel flag and **waits, unconditionally, until the decoding
thread has re-taken the lock and left** (the wait's duration is bounded by the decode; it is not a
timeout); `close()` never releases a store lock it did not take and never calls
`engine.close()` while a `prepare` is in flight. The three outcomes: (i) the
decoder sees the flag before the publish: it closes the prepared generation, releases the store lock,
deregisters the identity, and `start()` throws `IllegalStateException("closed")`, lifecycle `CLOSED`;
(ii) the decoder missed the flag: the publish, the pointer flip and `updater.json` complete, the
decoder re-takes the lock, sees `CLOSED`, releases the store lock
and throws the same exception; the written generation stays on disk and `close()` then clears the
reference and runs `engine.close()` in its usual order; (iii) no `close()` raced: a `start()` that
throws **after** the publish (a gap trust manager's snapshot build fails) leaves the published
generation, the written seed generation and the flipped pointer in place and the lifecycle unchanged
(`CREATED`, or `CLOSED` when `close()` raced); the retry keeps serving that generation, its start
task skips the chain, and the seed is not verified a second time (`RevoktLifecycleTest` "fixture h a gap trust manager
whose snapshot fails throws after the publish, and the retry decodes nothing"). The decoding thread is recorded: a `start()` or
`close()` from it (consumer code inside an injected engine's `prepare`, a `SeedOpener` or a verifier)
throws `IllegalStateException("re-entrant start()/close() from the start() thread")` instead of
waiting on itself. The worker maps a cancelled `start()` (`"closed"`) to `Result.failure()` like a
`CLOSED` instance. **A `start()` that throws** releases the store lock and deregisters the
identity if it had taken them, leaves the lifecycle at `CREATED` (never flipped), submits no loader
task, discards the snapshots it built in that call (no handshake can have used them: in
`CREATED` every trust manager runs step 1 only; ids are not reused), and may be called again once
the cause is fixed, when it rebuilds every pre-start instance; a pre-start instance whose delegate
keeps failing therefore fails every retry until the consumer drops it and it is collected. Then **one loader task**: load the stored generation (unless `start()` found none synchronously and installed the seed instead; deciding on each
candidate's `<ts>` against the seed's first and loading in full only the winner, §6.5 crash recovery; failure →
`previous` → nothing, each `storeFailures++`), verify and install the seed (unless `start()` already did so synchronously, §4 S bullet) under the **seed-load rule**
(§6.5: skipped beside a trusted pointer whose `live` generation is not older, a newer complete generation adopted
when no pointer can be trusted; the watermark becomes `max(watermark, seed timestamp)` taken from the verified
`records.json` beside a loaded generation, and the seed timestamp itself when none loaded, §7.1; a blob whose key exists and re-hashes to its name is never rewritten, a mismatch rewritten from the seed,
`storeFailures++`), then, when a fetching source is configured and the due-time gate (below) finds it due, the first sync in the same task (under a persisted `backoffUntilMillis` it runs at once and completes as `SKIPPED` with `BACKOFF`, setting `lastSync` and both `lastAttemptAtMillis` fields (per source and `datasetLastAttemptAtMillis`), then reschedules at the backoff), then `pending` cleared (`CrliteRuntimePollTest` "the start task installs the seed then the first sync's newer generation"). The JVM `start()`
joins that task up to `initialDataWait` (after the factory lock is released), so a slow first sync never holds `start()` past it (`RevoktPollTest` "close cancels a sync in flight"), and then returns (the
readiness future covers the rest); Android returns after the synchronous part without joining the
loader and its waiting bindings cover the gap; while `STARTED`
the loader is the only publisher of the generation reference. The loader thread is a daemon named
`revokt-loader-<build sequence>`, the sequence counting `build()`s in the process from 1, so two instances in one
process are told apart and no storage identity reaches a thread name (`RevoktLifecycleTest` "the start task runs on one
daemon loader thread named by the build sequence"). The loader runs under every `Enforcement`, `OFF` included, so a runtime flip is
immediate. An explicit `sync()` queues behind the start task and any in-flight install, ignores
the poll interval and the due-time gate, and honours `backoffUntilMillis` (`SKIPPED` with `BACKOFF`).

**The sync schedule** (#147). After each sync the loader schedules the next one on its own thread, one at a time, at a
wall-clock time on the builder's `clock`, waited as a delay on a monotonic timer (`PollScheduleTest`, `RevoktPollTest`):
- after a sync that did not fail (`INSTALLED`, `UNCHANGED`, `SKIPPED` with `ROLLBACK_REFUSED`): `now + POLL_INTERVAL +
  jitter`, the jitter uniform in `[0, POLL_JITTER)` from an internal random source, so it only lengthens the wait, or the
  source's `backoffUntilMillis` when that is later ("after a poll that did not fail the next is 6 h plus the jitter",
  "a Backoff on a poll that did not fail waits the longer of it and the interval, up to 24 h");
- after a `FAILED` sync: its `backoffUntilMillis` exactly, with no jitter (§7.1: the server's `Backoff` or `Retry-After`,
  else the computed failure backoff; "a FAILED sync waits its backoff exactly");
- after a `SKIPPED` sync with `BACKOFF`: the `backoffUntilMillis` it honoured;
- after a sync that wrote no `updater.json` (its read or its write threw, §6.5), or a sync step that threw: 15 min, the
  first failure backoff, held in memory ("a sync that wrote no updater json retries in 15 min", "a sync step that throws
  is logged and retried in 15 min");
- after a sync whose re-read leaves the start task's store read unresolved (below): §7.1's computed failure backoff over
  the consecutive re-reads that left it so, 15 min doubled per re-read up to 6 h, held in memory and reset once the read
  resolves, since each re-read decodes again what failed ("each unresolved re-read waits the failure backoff, up to 6 h,
  reset once the read resolves");
- after the start task's first sync or a scheduled sync the due-time gate skipped (below): `s + POLL_INTERVAL` plus the
  jitter, `s` being the gate's earliest success (`SyncGateTest`);
- every delay is clamped to `[MIN_POLL_DELAY, MAX_BACKOFF]`, 60 s to 24 h ("every delay is between 60 s and 24 h").

Firefox polls on a 24 h timer (`services.settings.poll_interval`) and on Push broadcasts, without jitter, and retries
no failure before the next one; upki leaves the schedule to its packager (Appendix A). `now` is the sync's own clock
read. The task catches every throwable and schedules the next sync in a `finally`; a fatal error is rethrown after that,
so the schedule never stops ("a fatal error in a scheduled sync is rethrown after the next sync is scheduled"). The
scheduled sync never re-opens the seed. **While the start task's store read is unresolved** (the seed load's read
threw, its install failed before the publish, or it found a stored generation 0.2 does not load: `Skipped`, `Adopted`),
every sync first runs the seed load again, and syncs only once that load leaves the seed live; otherwise it fetches
nothing, writes nothing, ends `FAILED` with `STORE_FAILED` and is retried after that backoff (§7.1 "no sync runs after a stored-generation read that threw until
that read resolves"; `CrliteRuntimePollTest` "an unresolved store read is re-read by the first sync, which is
refused below the watermark", "while the store read stays unresolved nothing is fetched or written"; `CrliteRuntimeSyncResultTest`
"an unresolved store read fails a sync with STORE_FAILED, and a fatal re-read with INTERNAL_ERROR"). An explicit
`sync()` during that wait re-reads at once, since the caller asked, and the wait after it doubles from it
(`CrliteRuntimeSyncResultTest` "a sync called during the unresolved re-read's wait re-reads at once").

**The due-time gate** (`SyncGateTest`). An automatic trigger (the schedule, the start task's first sync, the §3
worker, the §5.2 observer) is skipped when `now − s` is in `[0, POLL_INTERVAL − 1 h)`: `s` is the earliest
`datasetLastSuccessAtMillis` (§6.5) of the datasets synced, those of the sources that take part in a sync step
(crlset.md), `now` the sync's clock read, and 1 h the worker's flex. With no Remote Settings source they are those the
seed re-check loads, `ONECRL` among them while the last seed read carried its part ([onecrl.md §2](onecrl.md#2-onecrl);
`OneCrlSeedRuntimeTest`), so one part's success never holds off the retry of the other's failure. It
is due when `s` is absent, unreadable, after `now` or before `seedInstalledAtMillis`, while the start task's store read of such a dataset is unresolved (its re-reads are
never gated), and while the store step served no `live` generation for a dataset, until that dataset's next successful sync (its outcome
decides, not a stored success that equals `now`). The gate is read before the backoff
check. A skip fetches, writes and returns nothing (`lastSync` unchanged); the schedule waits until `s + POLL_INTERVAL`
plus the jitter, and the start task clears `pending`. The worker and the observer call the internal
`Revokt.syncIfDue(): CompletableFuture<SyncResult?>` (`@RevoktInternalApi`), with `sync()`'s state checks, joining and
completion, and `null` on a skip. Explicit syncs are never gated: one that joins a queued automatic sync lifts the gate
for it, and one that arrives after the start task's skip queues its own.

**`close()`** (never on the Android main thread, and never on the loader thread or a thread holding the factory
lock, where it throws `IllegalStateException` (`TrustManagerRegistryTest` "start and close from a thread holding the
factory lock throw"), nor on a thread with a handshake in flight, such as a listener on a direct executor, where it
throws `IllegalStateException` instead of draining itself (`RevoktLifecycleTest` "close from a thread with a handshake
in flight throws instead of waiting for itself"); it blocks): take the factory lock **only** to flip the state to `CLOSED`
(serialised with `start()`'s flip and `trustManager(d)`'s lifecycle read; a `start()` that then sees
`CLOSED` under the lock throws; a `start()` already past its flip whose loader join observes `CLOSED`
returns normally) and release it before anything else → stop scheduling (a sync that ends after the flip schedules
nothing, and a timer the loader's shutdown refuses drops the task: `RevoktPollTest` "a sync scheduled before close never
runs") → cancel the
loader and await an in-flight install (a sync waiting on a fetch ends `FAILED` at the interrupt and installs nothing; a
cancelled install never flips the pointer, closes its unpublished `PreparedGeneration` and deletes its own directory
before returning; a CRLSet install's own rule is crlset.md's, its staged CRX kept), then the loader thread's exit, so no loader thread outlives `close()` (`RevoktPollTest` "close
cancels a sync in flight, and nothing runs after it returns") → clear `pending`, so a step-0 waiter woken
next under `ENFORCE` with no data meets `NO_DATA` (`ReadinessTest` "close before the start task ran wakes a
step-0 waiter under ENFORCE to NO_DATA") → complete the internal `dataReady` future and the public `readyFuture()` (the
public one exceptionally, unless a ready state was published by then, one that a publisher already past its lifecycle
check published after the flip included: then normally, §4) → drain in-flight handshakes (a handshake thread
increments the in-flight counter **before** it reads the lifecycle state and decrements after, so the drain cannot
miss a thread that has passed the check; `RevoktLifecycleTest` "a handshake parked before its lifecycle read is in
flight, so a racing close waits for it"). The counter has two slots: a handshake counts itself in the current one, and
the drain, after the flip, makes the other slot current and waits only for the old one, so handshakes that begin after
the flip, which read `CLOSED`, never hold `close()` (`RevoktLifecycleTest` "close finishes while handshakes that began
after the flip are still in flight") → release the store lock → deregister the identity (both after the loader's
exit and before `engine.close()`, `RevoktStoreTest`; if stopping the loader throws, the lock stays held, since the loader
may still write, and a later instance in the process on that store throws for the life of the process) → clear the generation
reference → `engine.close()` (always; `Revokt`
owns the engine; a throw from it is rethrown once every other step has run, so an engine that did not close is never hidden, and a later `close()` is a no-op) → wait for the `startAsync()` start threads to end. A concurrent second `close()` returns only once
all of this is done; one called on a start thread, which the first waits for, returns once all but that wait is
(`RevoktStartAsyncTest`). **After `close()`, and in `CREATED`, every trust manager, existing ones included,
runs step 1 only**, as `OFF`, with no events and frozen counters other than `unevaluated`; `trustManager(d)` in `CLOSED`
returns such an instance. Clients that outlive `close()` therefore keep working on the platform verdict alone.
`dataDeadline` is measured from the lifecycle flip to `STARTED`, not from the call to `start()`, which may block on the store lock's try and the NSC warm-up first. Every handshake that returns after flow step 1 without reaching step 2 (in `CREATED`, after `close()` or under `OFF`) increments `RevoktCounters.unevaluated[reason]`, the one counter group that is never frozen; the lifecycle is read first, so `CREATED` counts `NOT_STARTED` and `CLOSED` counts `CLOSED` under any enforcement. A handshake whose flow step 1 threw counts nothing.

**`reconstruct`: invariant, deferral rule, termination rule and argument.**

*Invariant.* A returned path is leaf → … → terminal in which every link's signature was
`VERIFIED` by the injected verifier under the next certificate's key and whose terminal is in the
anchor snapshot by exact bytes. **M2**: a candidate found in Mozilla's signed preload by Mozilla's
bytes is a *candidate*, not a terminal: the walk continues from it toward an anchor; a preload-only
path with no anchor reachable (§7.4 "The walk") is reported with `terminalKind = PRELOAD` on the `DEBUG` line and
`anchorCertSha256 = null`, counts as `Found` for L3 CRLite, and cannot be held against the distrust dates
(`DISTRUST_AFTER_UNCHECKED`, §4.2). The leaf's
issuer keys are taken only from such paths. Platform-verified chains are trusted without re-verification.

*Deferral rule.* No candidate may be excluded because of a property it shares with another
candidate (no deduplication by key, name or key identifier; only exact byte duplicates, across
presented and store, certificates already on the current path, and loops are skipped; **an exact-byte
duplicate is yielded once, at the earliest position in the node's order: the store position for a duplicate of
an anchor, since anchors come first at every depth, and in M2 the presented position for a duplicate of a preload
certificate, since presented certificates come before the preload**). A candidate may be deferred
or capped only by its own relation to the child. A candidate is **related** when its subject equals
the child's issuer (raw bytes, or under `canonicalSubject`, which on the JVM and Android is the
platform's own `X500Principal` canonical form) or its SKI equals the child's AKI `keyIdentifier` (an
AKI carrying only the issuer-and-serial form, or an issuer without an SKI, makes the test name-only).
**Only related certificates are candidates**, at every depth, as webpki and mozilla::pkix offer only
name-matched issuers: a presented certificate that is not related to the child is never explored. Every honest
issuer is related under the platform's own canonicalisation, which is why the engine delegates canonicalisation to
the platform; on both default delegates every honest issuer is therefore related, and a delegate whose name equality
differs from `X500Principal`'s leaves its misclassified issuers to the PKIX fallback (§10 residual 1). A **loop** is a
candidate whose raw subject and raw SPKI equal those of a certificate already on the path, the leaf and the child
included (RFC 4158 §5.2, as webpki and mozilla::pkix compare); it is skipped as a certificate on the path is: it is not
explored, not charged to the budget, and does not count as a candidate for the leaf's `NoIssuerReason`.

*Termination rule.* **The first sound path ends the walk**, at every depth, the leaf included, as both references
stop: `Found` carries that one path and its leaf-issuer key (M2 re-walks exhaustively when a layer hits or the path is not in date, under the
re-walk rule of step 8: fresh budgets, shared memo, demoting the first walk's `Found` only when its budget is spent with no path in date). **The work budget is the
walk's, not a node's**: spending `MAX_EXPLORED`, or the name-constraint comparison bound, at any node aborts the whole
walk with `Budget`; only `MAX_DEPTH` is a local dead end. Since the walk stops at its first path, a `Budget` carries
no path.

*Why this is sound.* Every path member below the leaf that is not an anchor must be able to issue (fixtures (aq),
(ar)): its one basicConstraints reads `cA = TRUE` with a `pathLenConstraint` of at most 127; it is
within that `pathLenConstraint`, counting every CA between it and the leaf, self-issued ones included; it sets
`keyCertSign` when it has keyUsage; and it lists the request's purpose (`serverAuth`, or `clientAuth` for a client
certificate) when it has extKeyUsage, `anyExtendedKeyUsage` not counting. Every nameConstraints on the path, an
anchor's included, must admit each certificate below it, under mozilla::pkix's rule (`pkixnames.cpp` at Firefox
`cac25a6`, Appendix A; fixture (as)), stated in full in
[name-constraints.md](name-constraints.md).

Each rule is a dead end before the link is verified; an anchor by bytes is exempt from all but its nameConstraints.
The comparisons are bounded as Limits states (fixture (as)). An `UNSUPPORTED` link is never trusted. Why these rules
make the walk sound: [core-rationale.md §5.1](../design/core-rationale.md#51-common-flow).

The pseudocode of `reconstruct` is explanatory, not normative: [docs/design/walker-pseudocode.md](../design/walker-pseudocode.md). The code and the §9.1 properties are normative.

- **Explored** means the walker charged the candidate to the work budget and requested its verification (memo hits
  included); **verifications** counts calls into the injected verifier, at most one per exploration.
- **Cost.** Honest bound: **≤ depth + 1**; fixture (v) asserts ≤ 4 against a 200-anchor snapshot. **Worst case is
  bounded by `MAX_EXPLORED`** and ends in `Budget`, never an allow (worked examples:
  [core-rationale.md §5.1](../design/core-rationale.md#51-common-flow)). Per-candidate sub-budgets
  treated as dead ends must not be introduced: they would let a stuffed subtree starve the honest key out of a
  `Found`.
- **Findings.** `AlgorithmIdMismatch` comes once per presented certificate that `decide` parsed, which at the
  step-2, `PRODUCER_UNKEYABLE` (M1; from M2 that leaf is walked, §5.1 step 3) and `MAX_PRESENTED` exits is the leaf only; the parser computes its flag
  after NULL/absent normalisation, and `decide` derives the finding from that flag. Only `VerifierError` rides on
  the `Walk`; its `oid` is the child's TBS signature OID, `""` when the TBS AlgorithmIdentifier does
  not decode.
  `UnsupportedAlgorithm(oid, PATH, outcomeDepended)` is emitted once per OID in `Walk.unsupportedOids`
  on **every** outcome, with `outcomeDepended = (reason == UNSUPPORTED_ALGORITHM)`; fixture (n) asserts the
  `false` case on a `Found`.
- **PKIX fallback contract** (`PathBuilderFallback`; the fallback re-parses the snapshot's anchors with `CertificateFactory` once per `AnchorSnapshot.id`, memoised with the snapshot's `sha256`, a reused id with another `sha256` being a miss, and its `CollectionCertStore` holds every presented certificate the factory reads): result lists the presented leaf's exact bytes first, each
  intermediate as the bytes presented for it (its `getEncoded()` only for one the builder found elsewhere, through AIA,
  §10 item 13), and **appends the trust anchor's certificate** as the snapshot's bytes for it
  (`AnchorSnapshot.anchors`), which step 6 matches by exact bytes; the leaf must be in the `CollectionCertStore`, and a
  leaf the factory rejects, an anchor set none of which it reads, no path (`CertPathBuilderException`), the JDK's
  empty path for a leaf that is itself an anchor, and a result in which an element's issuer is not the next element's
  subject under `X500Principal` equality are null, while a presented intermediate or an anchor it rejects is left out; one base
  `PKIXBuilderParameters` per snapshot, `clone()` per call; `CertPathBuilder.getInstance("PKIX")` per
  call; `setRevocationEnabled(false)`, `setPolicyQualifiersRejected(false)`, `setDate(now)`, every other parameter the
  JDK default as SunJSSE's `PKIXValidator` leaves it (`maxPathLength` 5),
  `X509CertSelector().apply { certificate = leaf }`; Android resolves to ojluni's `SunCertPathBuilder`
  with Conscrypt doing signatures. The builder verifies every link under the platform's providers,
  so its path satisfies the invariant's intent. A returned path must end at the trust anchor's certificate, and meet
  the issuer rules and nameConstraints of "Why this is sound", which decision step 6 checks again (a builder returning
  `CertPath.getCertificates()`, which leaves the anchor out, fails there). A `verifiedPath` (`EvaluationRequest`, `decideVerified`) is trusted as the platform
  built it: no issuer rule is applied to it; `jdk.certpath.disabledAlgorithms` and provider
  divergence from the delegate fail the build, and like every failed build (null or a throw) are reported as
  `Finding.FallbackNotUsed(FAILED)` and surface as `PLATFORM_ONLY` on a walk `NotFound` at a trust-manager binding.
  Decision step 6 states when it is skipped (`FallbackNotUsed(SKIPPED)`) or disabled (`DISABLED`).

**Anchor snapshot, built where upki builds its state.** The snapshot (`getAcceptedIssuers()` plus
the `CandidateIndex` build over `platformTrust.anchors(delegate)`, i.e. `getAcceptedIssuers()`, ~10 ms for 140 anchors) exists before any handshake can go past step 1
on the trust manager, **on both platforms and regardless of the calling thread**: built synchronously
inside `start()` for every trust manager created in `CREATED` (the first synchronous step, under the
factory lock, before the registry and the store lock) and at wiring, inside the factory lock,
for a trust manager created in `STARTED`. A throw from `getAcceptedIssuers()`, a null or empty anchor set, a null
anchor, or a set none of whose anchors the parser reads (an index that could only answer `NO_ISSUER`) throws
`IllegalStateException` from `start()` (lifecycle stays `CREATED`, nothing
held, retryable) or from `trustManager(d)` (nothing registered). There is therefore no snapshot
future, no snapshot deadline and no `SNAPSHOT_UNAVAILABLE` verdict reason: a trust manager that can go
past **flow** step 1 has a snapshot (flow step 1 is the platform call; the snapshot is read at flow step 2 and decision step 1 consumes it; instances obtained in
`CREATED` before `start()` or in `CLOSED` run flow step 1 only and report null snapshot fields). **Android**: `start()`, already off the main thread, warms the NSC
certificate sources by building the pre-start snapshots, and revokt registers no trust-store-change receiver (how
the NSC sources read and cache: [core-rationale.md §5.1](../design/core-rationale.md#51-common-flow)).
`trustManager(d)` on Android runs the delegate's `getAcceptedIssuers()` under `StrictMode.allowThreadDiskReads`
**whatever the delegate and the thread** (the previous policy is restored in a `finally`; the index build runs outside
the guard); the guard hides the StrictMode report, not the read. Each build also reads the shipped roots from `AndroidCAStore` (§4.1), under the same policy, also when the delegate has its own cached. A consumer that
wants no main-thread work at all creates its trust managers before `start()`. **Rebuild**:
`refreshAnchors()` (public on `RevoktTrustManager` for delegates that reload their store; also scheduled by the walker-reason trigger of "Anchor refresh", which is how a newly installed
user CA is picked up: its first chain walks `UNANCHORED`) rebuilds on the loader and publishes the
new reference whole; a failed rebuild keeps the current snapshot, is logged at `WARN` through
`RevoktLogger`, counts `TrustManagerStatus.anchorRefreshFailures` and sets
`lastAnchorRefreshFailedAtMillis`, and is never surfaced as a verdict. After `close()` see the lifecycle paragraph: every instance runs step 1
only; refresh is disabled. **Fetches run no revokt trust manager** (§4 `HttpFetcher`, §10 "No self-lockout").

`checkClientTrusted` and `getAcceptedIssuers` delegate to the platform unchanged.

**Readiness.** One internal future per `Revokt`, `dataReady`, is completed normally once the generation snapshot that
leaves no dataset but [M3] `CT_LOGS` `pending` (§8 "Data rules are per dataset") is published, never before, so a handshake it
wakes reads that snapshot at flow step 2; by the loader at `dataDeadline` (the flip to `STARTED` plus `initialDataWait`, on the
monotonic `TimeSource`, without `orTimeout`, which is API 31+) if it is still pending, and by `close()`; it is never
completed exceptionally (`ReadinessTest`). Waiting overloads wait on it only under `needsData` (flow step 0), each for
at most `max(0, dataDeadline − now)`, so the handshake's own bound ends the wait and a fetch or install in flight on
the loader never lengthens it; step 0 does not run under `OFF`, and `OBSERVE` waits as `ENFORCE` does
(`ReadinessTest`; fixture (h)). An `InterruptedException` in the wait restores the thread's interrupt flag and throws
`CertificateException("interrupted")` with no verdict (`ReadinessTest`). The public `awaitReady()` and `readyFuture()`
wait for `RevoktState.ready`, with no deadline (§4).

**Listeners** are dispatched off the handshake thread, on each listener's executor, whose `execute` must hand the task
off without blocking: a direct executor runs listener code on the handshake thread (`RevoktListenerTest`). Events carry monotonic sequence
numbers and pass through one sequence-indexed ring of `EVENT_RING_CAPACITY`. The ring and the side queue below hold,
count toward their capacity and evict only the entries some cursor has not passed: an entry every cursor has passed is
released, so a drop counts only an event no drain had copied (`RevoktListenerTest`). An event whose verdict is `Rejected` or
carries `Finding.Exempted` has `Rejected` priority, so exempted evidence never leaves the audit stream under load; any
other event is `Accepted`. Into a full ring an `Accepted` event evicts the oldest `Accepted` one, itself when the ring
holds none, and a `Rejected`-priority event evicts the oldest `Accepted` one, each eviction counting `droppedEvents`;
when the ring holds only `Rejected`-priority events its oldest moves to a side queue of `REJECTED_QUEUE_CAPACITY`,
which when full drops its own oldest and counts `droppedRejectedEvents` (`RevoktListenerTest`). Events are enqueued,
and drops counted, only while at least one listener is registered. Both counters are global; a slow listener misses
the events evicted before it read them, and sees the gap as a sequence jump. **Drain**: each registered listener has
its own cursor, set to the current tail by `addListener`, so it sees only events enqueued after its registration, and
its own `drainScheduled` flag; `removeListener` clears its cursor, and a running drain stops at its next event. On
enqueue the handshake thread CASes each listener's flag and submits one drain task to that listener's executor (a
throwing `execute` removes the listener, flow step 3b). The task copies the pending slice (every event with
`sequence > cursor` still in the ring or the side queue, in sequence order) under the ring lock and advances the
cursor past it, which releases the slice's room, then delivers it outside the lock, each `onVerdict` under its own
try/catch: a throw, caught as flow step 3b catches, counts `listenerFailures` and the drain continues, so a cursor
never stalls. It then clears the flag, re-checks for a `tail > cursor` or a state published meanwhile and, if so,
CASes the flag again and loops, so no wake-up is lost (fixture (h) "an enqueue racing a drain's flag clear";
`RevoktListenerTest`). A fatal error from a listener call propagates, and the next drain delivers the rest of that
slice first, from the event whose call threw: delivery is at least once after a fatal error (`RevoktListenerTest`).

**Trust managers per delegate** and **Anchor refresh** are in [trust-managers.md](trust-managers.md), which this section
points to; a reference in this file to either name means that file.

**Shared connections.** revokt judges a handshake, so a request sent over another host's connection is not judged for its own host. OkHttp sends one so over
HTTP/2 when both hosts have the same address, the certificate names both, the second host's pins pass and the client's `hostnameVerifier` is OkHttp's default object
(`RealConnection.isEligible`).
- `OkHttpClient.Builder.revokt(…)` replaces that default with a verifier that makes the same check, so every host gets a handshake of its own, and each
  full handshake that revokt judges its evaluation and its event (§8 "Resumed sessions"). The host is the URL's: a `Host` header that the app sets changes nothing.
  Calls to one host still share its connection. A verifier the app set, before or after, stays and has the same effect (`RevoktOkHttpTest`, on both OkHttp lines;
  `RevoktKtorOkHttpTest`).
- Hosts share again where the app sets OkHttp's default after `.revokt(…)`, or wires `sslContext()` into a client by hand. On OkHttp 5 an application interceptor that sets
  that default with `Chain.withHostnameVerifier` does it for its calls (Appendix A). There host B inherits host A's verdict:
  `RevoktEvent.host`, `hostIn`/`hostSuffixIn`, a condition's `host.dns` and `<domain-config>` are A's (`RevoktOkHttpTest`; §10 residual 11).
- CIO shares one only with both an HTTP proxy and `pipelining`, which is off by default: a pipeline belongs to the proxy, not to a host (Appendix A). The verdict is then that
  of the first host's handshake. CIO names no host to revokt, so a policy by host does not hold there anyway (§4.1 "The host"). Without a proxy it shares none (`RevoktKtorCioTest`).
- A gRPC channel sends every call over its own connection, one with an authority of its own (`CallOptions.withAuthority`) too. gRPC over Netty then only logs that it did not check that
  authority against the certificate (Appendix A), and the verdict is that of the channel's host (`GrpcNettyTest`). Over Netty itself, which request goes over which connection is the app's choice.
- No other client shares a connection between hosts: the JDK's `HttpClient` (`JavaHttpClientTest`, `RevoktKtorJavaTest`), the JVM's
  `HttpsURLConnection` (`RevoktKtorAndroidTest`), and Android's, whose platform OkHttp speaks HTTP/1.1 only and keeps its connections by host (Appendix A).

**Deferred** ([readiness-and-store-modes.md](../design/readiness-and-store-modes.md)): read-only instances and the
storage retry. An instance that cannot use its store runs in memory for the life of the process (§3).

### 5.2 Android (`AndroidPlatformTrust`)
In [android.md](android.md), which this section points to.

### 5.3 JVM (`JvmPlatformTrust`)
- Default delegate: the default `TrustManagerFactory`'s `X509ExtendedTrustManager` (`getDefaultAlgorithm()` over the
  default trust store, the providers in their configured order: SunJSSE's on a stock JDK, as the JDK's own default
  `SSLContext` resolves it), one per `JvmPlatformTrust`. `anchors(d)` is `d.getAcceptedIssuers()`, a null array the
  empty set; `verifiedChain` is null. `requiresExtendedDelegate()` is **true**
  for every JVM binding (SunJSSE's `AbstractTrustManagerWrapper.checkAdditionalTrust` applies algorithm constraints on both the socket and the engine path and endpoint identification on the engine path; fronting a plain delegate removes them).
- `pathBuilder` is `CertPathBuilder("PKIX")`; `PlatformTrust.canonicalSubject` defaults to `X500Principal.getName(CANONICAL)`,
  which is what SunJSSE's `X500Name.equals` compares. Every M1 chain is `RECONSTRUCTED`.
- The engine reads each certificate as its `getEncoded()`, whichever provider made it, and parses it once, as it is: a
  parse failure fails the certificate, which is never read again (`PlatformReadTest`). Presented and platform-built certificates are read
  inside `decide`: the leaf first, at decision step 2; then
  step 3's `MAX_PRESENTED` and `MAX_PRESENTED_BYTES` checks over the presented encodings (`getEncoded()` sizes, no
  parse); then the others; anchors when the `AnchorSnapshot` is built (`start()`,
  `refreshAnchors()`). `chainHash`, the acceptance memo key built on it, `Cert.der` and `AnchorSnapshot.anchors` are all over
  these bytes, and the PKIX fallback returns an anchor as the snapshot's. A certificate whose `getEncoded()` throws
  has no bytes: an anchor is left out of the snapshot, and a presented certificate is read as an empty encoding (a leaf
  is `PARSE_FAILED(STRUCTURE)`, an issuer a dropped candidate). Any other throw reading a presented certificate (an
  `Error` from `getEncoded()`, a throw from the parser), short of a fatal error, drops that issuer as a candidate, and
  on the leaf is the catch boundary's `ENGINE_ERROR` (§5.5), so one bad issuer never costs the leaf its verdict.

### 5.4 Ktor engine caveats (verified against Ktor 3.6.0 source)
In [ktor.md](ktor.md), which this section points to.

### 5.5 Engine evaluation (shared)
All byte inputs come from one minimal DER parse of each certificate's `Cert.tbs` (the TBS re-encoded by the §9.2 unsigned-header rule):
`rawSerial`, `rawSpki` (complete TLV), `rawSubject`, `rawIssuer`, AKI/SKI, TBS `signature`,
`notBefore`/`notAfter` (M4's distrust-after needs them; parsed from 0.1 so the corpus covers them), the SCT list, extension byte offsets, and `producerKeyable` (§9.2 D8); the outer `signatureAlgorithm` and `signatureValue` come from the envelope under §9.2's unsigned-header rule. Structurally strict except where §9.2
follows the JDK's TBS read, semantically lenient, at least as lenient as the platforms (§9.2 differential parser oracle). The
leaf is parsed once at decision step 3; `PARSE_FAILED` applies to the leaf only; unparseable
candidates are dropped, and so is a candidate whose read or parse throws anything short of a fatal error (as webpki
and NSS skip one, §9.2 strict DER), so during path construction the boundary's `ENGINE_ERROR` comes from the leaf,
not from one dropped issuer. The platform's word on another path (§4.1) reads the root of its answer again. Step 8's L1/L2 layer [M2] tests a found path's certificates as the evaluation holds
them, those of a step-4 `PLATFORM` path or a validated fallback path included, which may be neither presented nor
anchors (onecrl.md §4). A certificate on a found path that decide could not parse, or an evidence matcher that
throws, is an incomplete check, never a clean path: the boundary's `ENGINE_ERROR` fires beside the confirmed hits,
which are the completed results of the matcher calls that returned (a call that throws contributes none of its
records), the readable certificates and the other matchers are still tested, and an unavailable certificate never
makes the next readable certificate its issuer. With no path, on `NO_ISSUER` or `PARSE_FAILED`, the layer tests every
presented certificate the parser reads, and every anchor that issued one (onecrl.md §4 "With no path"): one that does not parse is not tested, and a
matcher that throws is the same `ENGINE_ERROR`, neither hiding another certificate's hit.
SCTs: CRLite uses only `(log_id, timestamp)`; CT reads the whole SCT (§5.7). **One catch boundary**: steps 2–3
and `Evaluator.evaluate` (which throws `IllegalStateException` outside `STARTED`, §4, before any boundary) catch `Throwable` (every `VirtualMachineError` except `StackOverflowError` is rethrown; a `LinkageError` from a bad R8 config or a `StackOverflowError` is not a policy reject) into `ENGINE_ERROR`; the boundary closes at flow step 3, before event emission; **fired rules accumulate**: a throw after step 7 answered adds `ENGINE_ERROR` to the rules fired so far (`REVOKED` included) rather than replacing them, so a late failure is allow-safe by construction; `Verdict.path.status = NOT_WALKED` when
the exception preceded the walk; the data rules and `dataStates`, computed before the boundary, are
on the verdict regardless. `ENGINE_ERROR` has exactly three producers (`EngineErrorProducer`): the
catch boundary, an engine result (`CrliteQueryResult.ENGINE_ERROR`, or `NO_DATA` while a generation
is published; with `engineName`, the engine's `RevocationEngine.name`), and an exemption that throws;
each attaches `Finding.EngineError`. **Interrupts** (JVM): at every catch of consumer code (verifier,
canonicaliser, fallback, exemption, logger, a throwable's `toString`, a prepared
generation's `coverageEndMillis` read at an install) and at the boundary, a caught `InterruptedException` sets the thread's interrupt flag again. The
fetch timeout path keeps its own interrupt handling.

Layers by milestone: **[M2] L1/L2** over every path the walker (or an exhaustive re-walk) returned, every certificate on it, the anchor included ([onecrl.md §4](onecrl.md#4-the-l1l2-path-layer));
**[M1] L3 CRLite** (leaf only, per distinct issuer key); **[M3] L4 CT** (the leaf's SCTs, on the reported path, after L3; §5.7); **[M4] L5 distrust** (the root of every path L1/L2 test, §4.2).

### 5.6 SCTs and what a log signed [M3]
An **SCT** is a log's signed promise to publish a certificate (RFC 6962 §3.2). To verify one, revokt reads the list that holds it and
rebuilds the bytes the log signed. §5.7 says what each SCT is worth. CRLite keeps its own reading of the same bytes (§6.1, §9.2),
which is laxer and stays as it is.

**The list.** An SCT list is a `SignedCertificateTimestampList`: a `u16` length, then items, each a `u16` length and its bytes.
- Every length fits exactly. The list is ignored as a whole when a length does not fit, when the list or an item is empty, or when
  bytes follow the list (`SctReaderTest`).
- An item is a version 0 byte, a 32-byte log id, a `u64` timestamp, `u16`-prefixed extensions, the hash and signature algorithm
  bytes and a `u16`-prefixed signature, with nothing after it. Any other item is not decoded: it counts for nothing, and the items beside it are kept.
- **Embedded in the leaf:** the value of the leaf's SCT-list extension is exactly one OCTET STRING, in DER, that holds the list. The leaf's
  SCTs are ignored when it has two such extensions, or when the parse skipped bytes of its TBS (§9.2 "trailing elements"): then what the log signed is not certain.
- **From the TLS extension:** the list as received, without the extension's own type and length and without a DER wrapper: at most 65,537 bytes, a `u16` length and what it can count. Bytes that are no list are ignored like any other list, and the extension was still observed (`EvaluatorTest`).

**The time** is unsigned milliseconds. An SCT is from the future when its time is above `now`; a time above `Long.MAX_VALUE` always is.

**The leaf index.** A log of the static CT API (C2SP `static-ct-api`) puts the entry's index into the SCT's extensions. They are well-formed when they are
a sequence of extensions, each a type byte and `u16`-prefixed data, that fits exactly and holds exactly one `leaf_index` (type 0), of 5 bytes.
Other types are allowed. For any other log the extensions are signed over and not read.

**The signed bytes** are version 0, signature type 0, the timestamp, the entry, and the `u16`-prefixed extensions (`SctSignedDataTest`). The entry is:
- for an SCT from the TLS extension, type 0 and the leaf's DER with a `u24` length;
- for an embedded SCT, type 1, the SHA-256 of the issuer's SPKI, and the *precertificate TBS* with a `u24` length.

**The precertificate TBS** is the leaf's `Cert.tbs` (§9.2) without its SCT-list extension (`PrecertTbsTest`). All other bytes stay as they are. The lengths of the TBS, of `[3]` and
of the SEQUENCE in it are written anew, in minimal form. When no extension is left, `[3]` goes too.

### 5.7 Judging SCTs [M3]
What the SCTs of a connection are worth against the log list ([ct-logs.md](ct-logs.md)), and the rules that say so.

**Each SCT** (`SctJudgeTest`, `SctJudgeOracleTest`). There are two lists, the one embedded in the leaf and the one from the TLS extension (§5.6). Each
is read in its order, and for each item the first line that matches decides:

1. the same bytes as an earlier item of this list: **ignored**;
2. it does not decode: **ignored**;
3. its log is not in the list, which holds only the logs that count: **ignored**;
4. it is from the future, its log is `tiled` and its extensions are not well-formed with one `leaf_index`, or it is embedded and the reported
   path has one certificate, so no issuer: **ignored**;
5. its log's key is not P-256: **unjudged**, `LOG_KEY`;
6. it does not name SHA-256 (4) with ECDSA (3): **ignored**;
7. it is embedded and the issuer, the second certificate of the reported path, cannot be read: **unjudged**, `ISSUER`;
8. 32 signatures of this list were checked already: **unjudged**, `BUDGET`;
9. its signature is checked under its log's key, over the bytes of §5.6. `VERIFIED` is **good**. `INVALID` without an error is **ignored**. `UNSUPPORTED`, or a
   verifier that throws, is **unjudged**, `VERIFIER`.

An ignored SCT counts for nothing. An unjudged one could have counted, and revokt does not know. Each list has its own 32 checks, so SCTs of one cannot
use up the other's. The issuer's key hash is that of the reported path, never of another path or of a presented certificate that is not on it.

**The policy** (`CtEvidenceTest`) is Firefox's, without the rule for retired logs, whose state the list does not carry. A set of SCTs meets it when either:

- those from the TLS extension name at least 2 logs, of at least 2 operators; or
- the embedded ones name at least N logs, of at least 2 operators. N is 2 when the leaf's `notAfter` is at most 180 days (15,552,000 seconds) after its
  `notBefore`, else 3. N is also 3 when either date cannot be read or `notAfter` is before `notBefore`.

SCTs of the two lists are never added up. Two SCTs of one log name one log. Operators are the list's of today.

**What is known.** The policy is asked twice: of the good SCTs, and of the good and unjudged ones together. When only the second meets it, the SCTs were not
judged, which is neither met nor not met. So a spent budget never turns SCTs that meet the policy into SCTs that do not.

**One answer per signature.** Within one evaluation, its shadow included, a signature is checked once per SCT, delivery and, when embedded, issuer key. An answer
that was already there still counts as one of the 32, so the outcome does not depend on it.
The answers are bound to the leaf's SHA-256, and judging another leaf with them is an error (`CtEvidenceTest`).

**Across handshakes** (`SctJudgeTest`, `SctJudgeOracleTest`, `CtExpiredPathTest`). A signature that was `VERIFIED` is kept in the walk's signature memo
(§5.1 `CROSS_CALL_MEMO_ENTRIES`), and nothing else is. Its key is the SHA-256 of the log's SPKI, and that of the algorithm, the signature and the signed bytes, so another leaf, issuer, time,
delivery or log key is another question. One found there costs budget as a check does, so no answer depends on what the memo holds.
SCTs and the walk's links push each other out, the least recently used first. One judgment adds at most 32 SCTs from each list, and only real ones for its own leaf. A shadow with a path of its own is a second judgment, which checks the embedded ones again when its issuer's key differs, so one handshake adds at most 96. A server
therefore needs many certificates to empty the memo. The cost is then a first contact for the other sites, never another answer.

**The decision** (`CtLayerTest`; `CtDecisionOracleTest`, over every combination; `CertificateTransparencyTest`, over a running instance).
CT is a rule about the reported path: it reads `Verdict.path` after CRLite, under a guard of its own, and never changes which path is
reported. It runs under every policy, also one that allows its rules. The first row that matches answers:

| # | When | `Finding.Ct.status` | Fires |
|---|---|---|---|
| 1 | no reported path, or no clock. Where the root of the platform's own path took the place of a reported path (§4.2 "Certificates that are not strict DER"), that path is judged; where a spent budget or the search with loose certificates had left none before, none is | no finding | nothing |
| 2 | an MTC path (§5.1 step 3) | no finding | nothing |
| 3 | the path is in date (onecrl.md §4 "In date") and ends at an anchor whose origin is `ADDED` (§4.1) | no finding | nothing |
| 4 | no source provides `CT_LOGS` | no finding | nothing |
| 5 | no list, and `CT_LOGS` is `pending` | no finding | nothing |
| 6 | no list, or one last verified 70 days ago or more | `LIST_UNUSABLE` | `CT_LIST_UNUSABLE` |
| 7 | the good SCTs meet the policy | `MET` | nothing |
| 8 | the good and unjudged SCTs together meet it | `SCT_NOT_JUDGED` | `CT_UNVERIFIED` |
| 9 | the caller did not say which SCTs came by TLS | `TLS_SCTS_NOT_OBSERVED` | `CT_UNVERIFIED` |
| 10 | anything else | `NOT_MET` | `CT_NOT_MET` |

- **Row 3** excuses only a root known to be the user's or the app's. An `UNKNOWN` origin is judged as a shipped root is, and so is a path that
  ends at a preload certificate, or one that is out of date: a server chooses which expired certificates it sends, and with them the root.
  A public root that the app keeps in its own trust store and the platform does not ship counts as added under the same conditions (§4.1), so CT does not judge it. One the platform stops shipping
  while an instance runs is `UNKNOWN` to that instance, and added for one made later.
- **Exemptions** of the three rules see no anchor when `Verdict.path` is not in date, as for every rule (onecrl.md §4 "Exemptions"; `CtExpiredPathTest`).
  So under `STRICT` a private CA fails when the platform accepts its chain and revokt finds no path in date. Its operator then renews the intermediate,
  or the app exempts the rules by host.
- **A path in date beside an expired one:** a server may send its expired and its renewed intermediate. So when the first path is out of date, a source of `CT_LOGS`
  starts the search for one in date (onecrl.md §4 "The re-walk"), and what it finds is `Verdict.path`, whose issuer and root CT judges. The source starts it, not a usable list:
  with none, or a stale one, `CT_LIST_UNUSABLE` would reject the same private CA. The policy's outcomes do not matter, so a shadow sees the same path.
- **Row 5:** no handshake waits for the list, and until the first sync ends CT accepts. A sync that ends without a list leaves row 6 until a later one
  brings it. An app that must work without Mozilla's server allows `CT_LIST_UNUSABLE`, and then whoever blocks the sync switches CT off for it.
- **Row 8:** a server that sends more than 32 SCTs can turn `CT_NOT_MET` into `CT_UNVERIFIED`, never into `MET`.
- **Row 9:** revokt's trust managers get no SCT bytes through the interfaces they implement, so `CT_NOT_MET` never fires there. A caller with a TLS stack that shows them gives them to
  `EvaluationRequest.Builder.tlsScts` (`EvaluatorTest`; `TlsSctsTest`, over a server that sends its SCTs only so). [trust-managers.md](trust-managers.md) "The SCTs of the TLS extension" says which stacks do.
- `Finding.Ct` carries the reasons of the unjudged SCTs whatever its status. Beside it, each different failure of the verifier is one finding with
  `where = CT`: `UnsupportedAlgorithm`, whose `outcomeDepended` is true exactly for `SCT_NOT_JUDGED`, or `VerifierError`. Any other throw is `ENGINE_ERROR` (§5.5) beside the rules
  already fired, the hash of the leaf included, which is made only when CT judges.

**The shadow** (`CtShadowTest`). A shadow policy that reports the enforced path reuses its answer. One that chooses its own path (§4.1) is
answered for that path, with the signatures already checked, those of embedded SCTs only under the same issuer key.

## 6. CRLite engine [M1]

### 6.1 Inputs
`issuerSpkiHash` = SHA-256 of a path-verified issuer's `rawSpki` (the complete SPKI TLV, as Mozilla's
producer takes `RawSubjectPublicKeyInfo`); `serial` = `rawSerial` (INTEGER content bytes as encoded,
as the producer takes `asn1.RawValue.Bytes` from the TBS, Appendix A); SCTs = the union, over every
extension with OID `1.3.6.1.4.1.11129.2.4.2`, of the items its list keeps under §9.2; `key` = `SHA-256(issuerSpkiHash ‖ serial)`; one covered SCT suffices.

### 6.2 Query (exact port; W = 4)
```
a[i] = littleEndianU64(key[8i .. 8i+8]) for i in 0..3;  a[0] |= 1
query(m) = Equation(s = (a[3].toULong() % max(1, m).toULong()).toLong(), a)
eval(eq, z: LongArray): limb = s/64; sh = s%64; r = 0
  for i in limb until min(z.size − 1, limb + 4):            // z.size includes the pad word
     t = z[i] ushr sh; if (sh != 0) t = t or (z[i+1] shl (64 - sh))   // columns padded with one zero word
     r = r xor (t and a[i - limb])
  return r.countOneBits() and 1
query(q): if q.scts.isEmpty(): return NO_SCTS   // revokt's parser passes an empty list when no SCT extension's list parses under §9.2 (§3.2, §6.1; §10 item 7); never reaches a filter
perFilter(filter, key, scts):
  if no (log, ts) in scts is within filter.coverage: return NotCovering
  meta = filter.index[issuerSpkiHash] ?: return NotEnrolled
  member = if (meta.approxM == 0) false else
              (0 until meta.rank).all { eval(query(meta.approxM).shift(meta.approxOffset), approx[it]) == 0 } &&
              eval(query(meta.exactM).shift(meta.exactOffset), exact) == 0 &&
              meta.exceptions.none { it contentEquals serial }
  return if (member xor meta.inverted) Revoked else Good
aggregate over filters that are not NotCovering (C2SP step 3):
  none covering → NOT_COVERED; any Revoked → REVOKED; else any Good → NOT_REVOKED; else NOT_ENROLLED
```
The `sh != 0` guard is load-bearing. `approx` is `Array<LongArray>`. Exact port of `clubcard` 0.3.4 and `clubcard-crlite` 0.6.2: `shift(o)` adds `o` to `s`; coverage is `low ≤ ts ≤ high`, unsigned; every delta file is a filter with its own coverage and index and enters the aggregate.

### 6.3 Filter decoding
Detect the encoding from the 2-byte prefix `[version, reserved0 = 0]`:
- **v4 (C2SP, big-endian):** `CRLiteCoverage` (`u16` n × {`[32]` logId, `u64` low, `u64` high}),
  `ClubcardIndex` (`u32` n × {`[32]` issuerSpkiHash, `u32` approx_m, `u8` rank, `u32` approx_offset,
  `u32` exact_m, `u32` exact_offset, `u8` inverted, `u16` n × {`u8` len, serial}}),
  approx filter (`u8` columns × {`u32` words, BE `u64`…}), exact filter (one column). Reject trailing bytes (as `clubcard-crlite`'s `Clubcard::read` does).
- **v3 (bincode 1.x, little-endian fixint, `u64` lengths):** coverage map (`u64` n × {`[32]`,
  `u64` low, `u64` high}), `()` (0 bytes), index map (`u64` n × {`u64` len + key bytes,
  `u64` approx_m, `u64` exact_m, `u64` rank, `u64` approx_offset, `u64` exact_offset, `u8` inverted,
  `u64` n × {`u64` len + bytes}}), approx (`u64` n × {`u64` len + LE `u64`…}), exact (`u64` len + LE `u64`…).
- **Decode strictness, stated per rule** (decode-only; a violation is `SyncOutcome.FAILED`, never a verdict): v3 trailing bytes are accepted (bincode 1.x legacy `deserialize` allows them), v4 trailing bytes rejected; a row window past the end of a column reads as zero (C2SP lets a builder omit trailing all-zero words; `Equation::eval` bounds the same way), so `offset + 256 > 64·words` is **not** rejected; `rank > columns` is rejected at `prepare()` (unchecked by `clubcard-crlite`, where it panics → upki `ENGINE_ERROR`); `inverted ∉ {0, 1}` is rejected (C2SP MUST; `clubcard-crlite` reads `!= 0`); a v3 filter is held to v4's ranges:
`approx_m`, `exact_m` and both offsets fit `u32`, the rank and the column count fit `u8` (≤ 255),
and no other v4 limit is imposed on v3; the sorted-index and distinct-log-id MUSTs are checked. The resulting decode-only asymmetries against upki are recorded in the cross-engine suite as `FAILED`-vs-loaded, never as verdict classes.
- **No coverage rule at install**: a filter's coverage is compared neither with the changeset's signed `<ts>` nor
  with the live generation's coverage, as neither Firefox nor upki compares them; what installs is decided by the
  rollback guard on the signed `<ts>` alone (§7.1).

**Hardening**: every length and offset checked before allocation with an explicit allocation budget
per decoder; filenames validated against `^(?!\.{1,2}$)[A-Za-z0-9._-]{1,64}$` (today's attachment names are 31 characters; a three-digit daily index must not fail the rule; a name longer than C2SP's 32 bytes is renamed in `index.bin`, §6.5) and never a reserved name (`index.bin`, `meta.json`, `records.json`, `current`, `updater.json`, `store.version`, `.lock`; `index.bin` among them since a filter of that name cannot sit beside the index in a C2SP image; a mirror's manifest names are compared with them ignoring ASCII case, §7.3); downloads capped at `min(attachment.size, MAX_FILTER_BYTES)` for signed bodies and at the per-kind fixed cap for unsigned bodies (§5.1 limits).

### 6.4 Filter storage
`LongArray` columns padded with one zero word in an immutable `Generation`. No mmap.

Resident sizes per channel, the `start()` load times measured on ART, and what bounds them are in
[core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage); `StoreLoadTimeTest` measures the same
shapes on HotSpot.

**Baseline Profile** (`revokt-android`, `src/main/baseline-prof.txt`): what `start()` and a process's first handshakes
run, as rules for whole packages: the decoder, seed and store loading, signature verification, the TBS parser, the
walker, `evaluate` and the trust manager. The packages `engine.fetch`, `engine.crlset`, `jsse.fetch` and `android.fetch`
are left out, and so are the OkHttp and Ktor bindings; a class about fetching or CRLSets in a profiled package is in it. The
app's build puts the profile in the APK, and `androidx.profileinstaller`, which is `api`, hands it to ART where the installer
of the app did not. Every package is in the profile or left out by name (`BaselineProfileTest`).

`INITIAL_DATA_WAIT_<CHANNEL>` from a physical ARM device at API
28 without a profile, including the `start()` anchor build, with a ceiling; on the JVM both constants
are a fixed 2 s.

### 6.5 Store, persistence and seeds

The store over `RevoktStorage`'s key space (§3), its layout (`store.version`, blobs, generation files, the `current`
pointer and `updater.json`), Load, the order of an install, prune, crash recovery at `start()` and the seed-load rule
with its adopt scan are normative in [store.md](store.md).

**Seed archive** and **the writer**: the archive's entries and their names, the entry caps, the zip the loader
reads, `seed.json`, the engine rules a seed is loaded under, the archive `buildSeed` writes and the `seedFormat` the weekly job publishes are normative in
[seed-archive.md](seed-archive.md), which also defines `buildIndex(records, channel)`.

`DataState.fromSeed`, `ageMillis`, `stale` and `seedFormat` are loud. **Seed artifacts declare no code dependency** (in 0.2 they have no POM at all, §7.2): the floor lives in `seed.json` (`engineFloor`, enforced at load by [seed-archive.md](seed-archive.md)'s engine rules; why no POM dependency: [core-rationale.md §6.5](../design/core-rationale.md#65-store-persistence-and-seeds)). Every code artifact's Gradle module metadata depends on `revokt-bom` as an aligning platform, so a single-artifact bump aligns the set.

## 7. Data sources

| Sources | Integrity | Authenticity |
|---|---|---|
| Mozilla Remote Settings (CRLite [M1]; intermediates, OneCRL [M2]; ct-logs [M3]); seeds [M1] | signed record hash | Mozilla content-signature roots |
| Chrome CRLSet [M2], opt-in ([crlset.md](crlset.md)) | CRX3 proofs over the archive | the pinned CRLSet key and Google's CRX3 publisher key |
| denylist artifact [M2], with NSS's distrust dates [M4] | reproducible from public inputs pinned by commit and checksum, attested | project-attested, availability-only |

### 7.1 Mozilla Remote Settings protocol and verification [M1]
All constants live in `MozillaRemoteSettings` (per source, overridable), including the pinned root
SPKI hash set and the three fields read from each `metadata.signatures[]` entry (`signature`, `x5u`, `mode`). `MozillaRemoteSettings.Builder` exposes `baseUrl`, `attachmentBaseUrl` and `allowedDomains` (§4). **Hosts:** `allowedDomains` (default `cdn.mozilla.net`, Mozilla's CDN) governs every host revokt takes from unsigned input: a host is allowed when it equals a domain or ends with `.` and a domain, on a label boundary, so `evilcdn.mozilla.net` is not; domains and rewrite targets are compared exactly, ASCII case included. It applies to an `x5u` host after the rewrite and to the server's attachment base. Firefox checks neither host; the rule stays because the server root response is unsigned, and it is what keeps a compromised settings host from pointing clients at arbitrary hosts, while integrity rests on the pinned root and the signed hashes. **The attachment base:** `attachmentBaseUrl` is null by default, and the base is then the server root's `capabilities.attachments.base_url`, as Firefox reads it: `GET <baseUrl>/` once per sync, only before the first attachment the sync fetches (a sync that fetches none makes no such request), under `MAX_JSON_BYTES`, never persisted. The value must be a string read by the x5u URL grammar ([x5u-chain.md](x5u-chain.md); `https://` in lowercase, no userinfo, a DNS host name, no port or port 443), with no path or a path of `pchar`s and `/` and no query or fragment, and a host `allowedDomains` allows; Mozilla's is `https://firefox-settings-attachments.cdn.mozilla.net/` (Appendix A). Anything else, a failed fetch included, is `SyncOutcome.FAILED` with `ATTACHMENT_BASE`, a feed failure that advances nothing, with no fallback to a built-in URL. A configured `attachmentBaseUrl` pins the base: it is not fetched and not checked against `allowedDomains`. **a private mirror that serves the changeset, attachment and x5u bytes unchanged (a byte-for-byte reverse proxy of the three Mozilla hosts) with the builder's `baseUrl` and a pinned `attachmentBaseUrl` pointing at it, `allowedDomains` holding the mirror host, and `x5uHostRewrite("content-signature-2.cdn.mozilla.net", mirrorHost)` (`attachment.location` is relative, so `attachmentBaseUrl` suffices, and pinned because a byte-for-byte proxy serves Mozilla's `base_url`; the rewrite is applied to the parsed x5u URI host before the `allowedDomains` check, so no JSON is rewritten on the wire; x5u is outside the signed payload; the https-only, port-443 and no-userinfo rules apply to the mirror host too), verifies and installs as `SIGNED` under the default `sourceId`, so the delta path carries over (`_since` is the served generation's own `<ts>`, §7.1, and the watermark is per dataset and channel and carries over whatever the `sourceId`, §6.5); this is the supported offline-fleet path** (`c2spMirror` is bootstrap-only and never updates a seeded client, §7.3). Base `https://firefox.settings.services.mozilla.com/v1` (the Kinto API, Firefox's own `services.settings.server`; `/v2`, a distinct newer server that was hours old at verification, serves the same changeset shape and is the documented alternative value of `MozillaRemoteSettings.baseUrl`; both verified 2026-10-22, Appendix A);
only `monitor/changes` and per-collection `changeset`; `_expected` mandatory; a delta poll sends `_since=<ts>`
bare in the changeset query, as Firefox does, where `<ts>` is the served
generation's own, read from the file that is the merge base (§6.5), **only while that file loads, its `<ts>` is the live
generation's `sourceTimestampMillis`, and the pointer names it as `live`**, and otherwise fetches the whole collection
(beside a pointer that does not name the served generation, a flip that failed or a malformed pointer, the whole
collection's `UNCHANGED` re-flips or heal-installs it, §6.5); the `updater.json` cursor is never sent, so after a
fallback (the seed or `previous` live while the cursor names a newer generation) a 304 speaks for the generation served,
and the first sync after a seed install is a delta from the seed's `<ts>` (`CrliteRuntimePollTest` "after a seed
fallback the seed's ts is sent, never the cursor", "the first sync after a seed install sends the seed's ts with no
If-None-Match", "a served file whose ts is not the snapshot's sends no _since"); the quoted `If-None-Match: "<ts>"` (§3)
is sent beside it only while `updater.json`'s cursor and watermark are at or past `<ts>`, so an unsigned 304 never stands
in for §6.5's repair, which an `UNCHANGED` writes only from a changeset that verified (`CrliteDeltaSyncTest` "a cursor
older than the live generation sends its ts with no If-None-Match", `CrliteDeltaBaseTest` "with no cursor the served ts
is sent with no If-None-Match", `StoreCrashTest` row 4); Firefox's `_since` is its local data's own timestamp, the
dump's after a dump import, and upki sends `If-Modified-Since` only when its local manifest reads (Appendix A);
`User-Agent`; gzip;
honour `Backoff` and `Retry-After` up to `MAX_BACKOFF` (24 h; transport headers are unsigned), on every response, 2xx included (revokt's own rule, stricter than Firefox, which keeps `Backoff` only from a `/changes` response that is not a server error and carries the expected JSON, and never reads `Retry-After`; Appendix A): a response with such a header waits the header, a failure too even when that is shorter than its computed backoff; a success without one clears `backoffUntilMillis`; a failure without one waits the computed failure backoff, 15 min × 2^(n − 1) for the n-th consecutive feed failure, capped at the 6 h poll interval; poll at most every 6 h with jitter: `POLL_INTERVAL` plus a jitter in `[0, POLL_JITTER)`
after a poll that did not fail, while a failure waits its backoff, which may be shorter (§5.1 "The sync schedule"); no
wait between two syncs is shorter than `MIN_POLL_DELAY` (60 s), so a `503` with `Retry-After: 0` cannot loop the loader
(Firefox's update timer waits at least 120 s between two fires, Appendix A; `PollScheduleTest` "every delay is between
60 s and 24 h, so a Retry-After of 0 cannot loop the loader"). **Feed failures**: every `FAILED` sync, whatever its `SyncStopReason` (`FORMAT_UNSUPPORTED`, which a placed full or delta in an encoding the engine does not list gives, the previous generation staying live (§6.5), `CLOCK_SKEW` and `STORE_FAILED` included), advances `consecutiveFailures` and takes the failure backoff, except a `STORE_FAILED` sync whose read of `updater.json` threw, which writes nothing (§6.5); a `SKIPPED` sync is not a feed failure: `ROLLBACK_REFUSED` and `BACKOFF` leave the count unchanged; every successful poll resets it to 0: `INSTALLED` and `UNCHANGED`, by a 304 or by a timestamp match. **Verify** every collection
state (`"Content-Signature:\0"` + canonical JSON of `{"data": records sorted by id (deleted removed),
"last_modified": "<ts>"}`; merge `_since` tombstones first; reset-and-retry once, as Firefox retries an `InvalidSignatureError` from scratch (Appendix A): a `_since` changeset whose changes do not merge with the stored records (a change with no string `id`), or whose last tried entry fails the content signature, or that has no entry to try (`metadata.signatures` empty, every entry skipped, or a `null` element reached), is fetched once more as the whole collection, which must verify, and an x5u failure (its fetch, PEM, chain or validity) is never retried, since the sync holds one x5u result per URL and the retry would fail the same way; the whole collection is never fetched twice; canonical JSON per `canonical_json` 0.7.0 escape rules, over integers only: a number is an integer within `u64` (or `i64` when negative, `-0` excluded), as serde_json classifies it, and any other number (a fraction, an exponent, or an integer outside that range) has no canonical form, so a payload holding one is refused (`RECORDS`: `FAILED` with `SIGNATURE_INVALID`) and never serialised; a record's `deleted` reads such a number as zero exactly when every mantissa digit is `0`; pinned by the §9 differential test; the `signature` field is unpadded base64url of the raw pair r‖s, two equal halves of any non-empty even length (a pair of the wrong size for the leaf's key fails verification), the leaf on any EC curve the floor admits (Firefox parity; P-384 today), converted to DER and verified as `SHA384withECDSA`). **`<ts>`** is the value the verified payload was built from: a live sync builds it from the changeset envelope's `timestamp`, as Firefox's `RemoteSettingsClient` does, so that value is signed exactly when verification succeeds; a seed's is the one inside `records.json`. The unsigned value is `monitor/changes`' `last_modified`, used only as `_expected`. **`metadata.signatures[]` is read, as Firefox reads it**: the array must be non-empty; the first 4 entries are tried, in array order, and any after them are never read (Firefox tries every entry; the cap bounds the `x5u` fetches one changeset can cause); a changeset with no entry tried (every entry skipped, for example for a missing `signature`) is `SyncOutcome.FAILED` with `NO_SIGNATURE`, since it concerns signature metadata, not records; so is a JSON `null` element that the loop reaches, as Firefox's destructuring throws on it (an earlier entry that verifies is accepted first); each tried entry's `x5u` is fetched and validated under the pinned chain (§7.1 "x5u chain"), an `x5u` URL already fetched and validated in the same sync being reused, not fetched again, and one whose fetch or validation failed not being retried by a later entry in the same sync; the first entry that verifies is accepted, and the records installed are exactly the records it verified, at the `<ts>` it verified; an entry with no `signature` or `x5u`, an empty string included (Firefox's `!x5u || !signature`), or whose `mode` is present and not the string `p384ecdsa`, is skipped (an absent or `null` `mode` is tried, as Firefox's `mode && mode !== "p384ecdsa"` reads it; a non-string or `""` `mode`, which Firefox tries when it is falsy, is skipped: revokt verifies P-384 only, so an unknown mode gains nothing); any failure of a tried entry, a failed `x5u` fetch included, moves on to the next entry (Firefox leaves the loop when the fetch itself is rejected, Appendix A); when none verifies, the last tried entry's failure is the outcome (Firefox throws its first error): a failed `x5u` fetch is `X5U_FETCH` (and an x5u URL [x5u-chain.md](x5u-chain.md)'s grammar refuses `X5U_URL`), a validity failure `CLOCK_SKEW`, every other PEM or chain failure (`NOT_PINNED`, `EKU` and `SAN` included) `X5U_CHAIN`, and a content-signature failure `SIGNATURE_INVALID`, each `FAILED`; `metadata.signature` is not read (Appendix A). **The signed
payload does not bind the collection id**, and every security-state collection shares a signer, so
before any state change every record is schema-validated for the requested collection (CRLite:
`channel`, `incremental`, `attachment.{filename,hash,size,location}` (the filename under §6.3's rule), `effectiveTimestamp`, and `parent` on deltas only, since live full records carry none; M2
schemas likewise, the intermediates' in §7.4); a verified changeset whose records fail validation is `SyncOutcome.FAILED` with
`SCHEMA_REJECTED`, counts as a feed failure, and advances nothing. Redirects are never followed. **JSON**: the
engine's own tree and tokenizer; duplicate keys and unpaired surrogates rejected; keys sorted by code
point. **Content signature**: each entry's `mode` is read, and an entry is tried when it is absent, `null` or `p384ecdsa`; the algorithm is never derived from it. **x5u chain**: how the body is read, the x5u URL grammar, the algorithm floor, the pinned terminal, the path
order, the leaf's EKU and SAN, and the profile every link below the terminal is held to are normative in
[x5u-chain.md](x5u-chain.md).

**Rollback guard**, as Firefox's `RemoteSettingsClient` compares a changeset's timestamp with its local data's (Appendix A):
a high-water mark (the watermark) on the signed `last_modified` (`<ts>`, the value the verified payload was built
from, §7.1: a live sync's envelope `timestamp`, a seed's `records.json` value; never `monitor/changes`' unsigned
`last_modified`), persisted per dataset and channel in `updater.json` (§6.5) and raised by every install to the
higher of it and `<ts>` in the same write as the install. A verified changeset whose `<ts>` equals the live generation's `sourceTimestampMillis` is
`UNCHANGED`, updating the attempt fields only; when the pointer does not name it, §6.5's re-flip or heal-install also
writes the cursor, `lastVerified*` and the watermark at `<ts>`, and so does an `UNCHANGED` whose cursor or watermark is
behind `<ts>` (§6.5). While a generation is live (stored or seed), the **floor** is the
higher of the stored watermark and the live `sourceTimestampMillis`, so a malformed or absent `updater.json`
beside a live generation cannot reopen a rollback to anything older than what is installed; a changeset older
than the floor is `SKIPPED` with `ROLLBACK_REFUSED`, decided before any body is fetched, and one equal to it installs. With no
generation loaded (none stored, none readable, no seed) the stored watermark is not read and the changeset
installs, as Firefox imports older data when its local data does not verify, and its install sets the watermark to
its `<ts>`, lowered if it was higher, as Firefox's local timestamp becomes the imported data's; that write is the
install's own (§6.5), so an install that fails leaves the watermark as it was. "None readable" means a stored
generation that is absent or malformed, never one whose read threw: a store read that throws is not an empty store,
and no sync runs after a stored-generation read that threw until that read resolves (Firefox fails its sync when its
local read throws). No rule on signed data reads the local clock: a
`<ts>` ahead of it installs and advances the watermark and the cursor (§10), and the one clock check of a sync is
the x5u validity (`CLOCK_SKEW`).
`ROLLBACK_REFUSED` is not a feed failure, never advances `consecutiveFailures`, and never updates
`lastVerified*`; `ROLLBACK_REFUSED` on every poll for longer than `signedSourceFailingAfter` does set
`signedSourceFailing`, so a stuck watermark is visible.

**[M2] Datasets in one sync.** A sync of the Remote Settings source reads `monitor/changes` once, which gives each
dataset its `_expected` (a response that does not list a dataset's collection exactly once fails that dataset with
`CHANGESET_MALFORMED`), and then syncs each dataset's collection as this section syncs one, on its own, in the order
`CRLITE`, `ONECRL`, `INTERMEDIATES`, then [M3] `CT_LOGS`: each has its own `updater.json`, watermark, cursor and `lastVerified*`, which
advance from its own outcome, and one dataset's failure never stops or rolls back another's install
(`MultiDatasetSyncTest`; [onecrl.md](onecrl.md) fixtures (oc1), (oc2), (oc4); data-path fixture (j)). The source has one
backoff and one `consecutiveFailures`, as Firefox has one poll and one server backoff for every collection: a sync under
backoff is `SKIPPED` with `BACKOFF` whole, and a sync with any `FAILED` dataset is a feed failure. `SyncResult.installed`
lists every dataset installed; `outcome`, `stopReason`, `httpStatus` and `cause` are the first `FAILED` dataset's in that
order, else the first `SKIPPED` dataset's, else the outcome is `INSTALLED` when any dataset installed and `UNCHANGED`
otherwise; `SyncResult.dataset` names the dataset they come from, null for `INSTALLED`, `UNCHANGED` and a whole-sync
`SKIPPED`. A `LAST_VERIFIED_POLL` dataset (§7.2) sends no `If-None-Match`, since a 304 verifies nothing
([intermediates.md](intermediates.md) "Freshness"). A dataset with no channel is stored under the segment `all`
(`onecrl/all/`, `intermediates/all/`, `ct-logs/all/`; [store.md](store.md)).

### 7.2 Mozilla CRLite, channels, seeds and data artifacts [M1]
Channel is top-level (`DEFAULT`: all reasons, a 6.0 MB full and 242 KB a delta on average (measured 2026-11-12,
[core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)), Firefox desktop and the public mirrors; `COMPAT`: keyCompromise, cessationOfOperation, privilegeWithdrawn, a
1.57 MB full and 134 KB a delta (the same measurement),
Firefox for Android, no public mirror). Recommended: `DEFAULT` for backends, `COMPAT` for Android apps (APK and metered cost, §12). Delta chain depth varies: 8 deltas per channel on Remote Settings on 2026-10-21, 52 on 2026-11-12 ([core-rationale.md §6.4](../design/core-rationale.md#64-filter-storage)). When the stored full is no longer the delta parent, the new full downloads
in the same sync, on any network: neither Firefox nor upki defers a download on a metered network. **Seeds** verified like a live fetch except x5u validity at the seed's signed
`last_modified`; a seed-backed generation is never `NO_DATA`; a future-dated seed installs like any other (§6.5); `DataState.fromSeed`, `ageMillis` and
`stale` are loud. **Data artifacts**: date-versioned (`YYYY.MM.DD`, the run's UTC date; the signed `<ts>` is not
after that day, nor more than the default CRLite `staleAfter` of 3 days before it; `SeedWriterTest`), never older than the
last released seed of its channel (the weekly job verifies that release's content signature again, only the parts
that do not depend on the seed format: `seed.json`'s channel, the x5u chain inside the archive to Mozilla's pins, the
raw signature over `records.json`, the canonical payload, and the x5u validity at its signed `<ts>`, and no schema,
since the content signature names no collection: the attestation binds the jar to the job that fetched
`cert-revocations` and schema-checked it in its full self-load; it requires that `<ts>` to equal the attested one,
refuses a signed `<ts>` older than it, and releases nothing when every channel's equals it and no OneCRL part is newer or
new ([onecrl.md](onecrl.md) §2), as Firefox ignores a
changeset older than its local data once that data verifies; a previous release that does not verify fails the job,
where Firefox imports the older changeset; `SeedSignatureTest`, `SeedTimestampTest`, `test_seed_scripts.py`
`FloorTest`),
weekly, attested, not in the BOM, no build-time plugin for a consumer (`data-artifact` is
revokt's own build's): a jar holding only the manifest, `META-INF/LICENSE-DATA` and the stored
`/revokt/seed-<channel>.zip` (`DataArtifactPluginFunctionalTest`). Before it releases a seed, the weekly job
smoke-loads each jar alone through the public API, in the sole-seed `ENFORCE` configuration, with its own commit and
with the oldest supported minor: that minor's `revokt-jsse` release from Maven Central under dependency verification,
or the job's own commit while no minor is released. A release the build does not name as the oldest supported one, or
one that does not resolve or verify, fails the job; it never falls back to the job's commit (`OldestSupportedTest`,
`DataArtifactPluginFunctionalTest`). **In 0.2 a seed is a GitHub release asset with
attestations, not on Maven Central** (the maintainer's decision, 2026-11-23): an app bundles the jar itself, and Maven
publishing, with its separate namespace and Portal account, is a later decision. **Freshness per dataset** (`Freshness`, reported on `DataState`; a dataset's value joins the enum with the dataset): CRLite ages from the filter
record's `last_modified`; OneCRL and intermediates (M2) and the CT log list (M3) age from the last **verified poll**, since
their content changes only when a CA or a log is listed: the local time a sync last verified the content signature over the
served records, which a 304 never is, while the rollback floor, `UNCHANGED` and `_since` read such a generation's
signed `<ts>` ([intermediates.md](intermediates.md) "Freshness"); CRLSet from its signed `NotAfter`, its age being the time past it
([crlset.md](crlset.md), `CrlSetEvaluateTest`); the denylist from the
artifact date; seeds from their signed timestamp (a seed's `ONECRL` part stays `LAST_VERIFIED_POLL`, aged from its signed
`<ts>` until a sync verifies, [onecrl.md §2](onecrl.md#2-onecrl)).

### 7.3 C2SP manifest mirrors and system cache
Cut: not a source. [docs/design/mirror-and-system-cache.md](../design/mirror-and-system-cache.md) keeps the design. Only
the Remote Settings source and seeds are configurable; a stored generation still loads as a C2SP image (`GenerationFiles`, §6.5).

### 7.4 Mozilla intermediate preloading [M2]
In [intermediates.md](intermediates.md), which this section points to.

### 7.5 OneCRL, bundled denylist and Chrome CRLSet [M2]
OneCRL, the bundled denylist and the L1/L2 layer they share with the CRLSet: [onecrl.md](onecrl.md), which this section
points to. Chrome CRLSet: [crlset.md](crlset.md).

### 7.6 Certificate Transparency log list [M3]
In [ct-logs.md](ct-logs.md), which this section points to.

## 8. Policy

`RevoktPolicy` is a map from `Rule` to `Outcome`, per-rule exemptions, `requiredDatasets`, a
per-dataset staleness map and three time fields. Presets: `DEFAULT`, `STRICT`. **`Enforcement.OBSERVE`
runs the configured policy, emits events, and never throws.** The Firefox, Chrome and upki columns give each
reference's handling of the same condition, Firefox at `cac25a6fa321b0051932359b84c4e2fe3caabdc5` and upki at v1.0.5
(`95900f2`); "n/a" means the reference has no counterpart, and the sources are in `docs/decisions/DIVERGENCES.md`.

| `Rule` | Class | `DEFAULT` | `STRICT` | Firefox | Chrome | upki | Produced by |
|---|---|---|---|---|---|---|---|
| `REVOKED` | evidence | reject | reject | reject | reject | reject | CRLite, any evaluated key |
| `PATH_BUDGET_EXCEEDED` | unevaluable; one of goal 3's two stated exceptions | **reject** | reject | reject: exhaustion is `ERROR_UNKNOWN_ISSUER` | n/a | reject: webpki's budget error is fatal | decision steps 3, 5, 6, and [M2] 8 (a re-walk that spends its budget with no path in date) |
| `NO_DATA` | unevaluable | **reject** (exemptable) | reject (exemptable) | allow (no OCSP request, below): no filter is `Success` | n/a | reject: `missing_data = Error` | decision step 7, per required dataset |
| `ENGINE_ERROR` | unevaluable | allow | reject | reject: `FATAL_ERROR_LIBRARY_FAILURE` | n/a | reject: a hard error, and rustls-upki fails closed | boundary, engine result, exemption throw |
| `PARSE_FAILED` | unevaluable (goal 3) | allow | reject | n/a (no keyability notion; mozilla::pkix defers an end-entity error while OneCRL tests every issuer candidate) | n/a | n/a | decision step 3; [M2] a `PRODUCER_UNKEYABLE` leaf is still walked, so an L1/L2 hit on its paths fires the evidence rule ahead of it (§5.1 step 3, B139), and with no path so does one on any presented certificate (onecrl.md §4) |
| `NOT_DER` | unevaluable | reject | reject | n/a | n/a | n/a | decision steps 3, 6, 8 |
| `NO_ISSUER` | unevaluable (goal 3) | allow | reject (exemptable; **empty path**: `anchorCertIn` never matches; reason on `Finding.Path`, including `UNSUPPORTED_ALGORITHM` and `PLATFORM_ONLY`) | n/a | n/a | n/a | decision step 6; a leaf CRLite answers `REVOKED` for under a presented key that signed it fires `REVOKED` ahead of it (§5.1 step 7); [M2] an L1/L2 hit on any presented certificate fires the evidence rule ahead of it (onecrl.md §4) |
| `NOT_ENROLLED` | non-answer | allow | reject (exemptable) | allow (no OCSP request, below) | n/a | collapsed into `NOT_COVERED` (allow) | CRLite; with an `INTERMEDIATES` generation, only for a key among the preload keys (§7.4) |
| `NO_SCTS` | non-answer | allow | reject (exemptable) | allow (no OCSP request, below) | n/a | allow | CRLite |
| `NOT_COVERED` | non-answer | allow | allow | allow (no OCSP request, below) | n/a | allow | CRLite (the coverage gap: a certificate issued after the live filter's coverage `high` is unchecked by every preset; §10) |
| `STALE` | data quality | allow; never fires (`fireStaleAfter` null; loud via `DataState.stale` and `RevoktCounters.stale`) | reject at 30 d, after a sync attempt has completed since the seed was installed (persisted gate, bullet below; exemptable) | allow (no OCSP request, below) | keeps an expired CRLSet's blocks; expiry ends only its leaf `GOOD` answer | keeps old data | `DataState`, per dataset |
| [M2] `DENYLIST`, `ONECRL`, `CRLSET` | evidence (`ONECRL` exemptable by any predicate passed to an explicit `exempt()`; `anchorCertIn` on `ExemptionContext.path.anchorCertSha256` is the enterprise-CA example, not a limit; `CRLSET`, `DENYLIST` not exemptable) | reject | reject | reject (OneCRL, every certificate, the anchor included; no exemption) | reject (CRLSet, with its built-in SPKI blocklist, the denylist's first input) | no OneCRL; the webpki 0.103.17 that rustls-upki builds paths with rejects 8 distrusted SPKIs | L1 (denylist), L2 (OneCRL, CRLSet), [onecrl.md](onecrl.md) §4; `REJECT` from 0.4, the 0.4 → 1.0 transition, not subject to the one-minor rule (onecrl.md §5) |
| `DISTRUST_CONDITION` | evidence | reject (exemptable) | reject (same) | n/a: its distrust decisions are compiled in | n/a (same) | n/a: webpki's caller passes the signature algorithms it accepts | the policy's distrust condition, on the reported path (§4.1); fires only with a condition; `REJECT` from 0.4 (onecrl.md §5) |
| `DISTRUST_CONDITION_UNCHECKED` | unevaluable; opted into with a condition (goal 3) | reject | reject | n/a | n/a | n/a | a condition is set and the reported path was not tested in full, or there is none (§4.1); not exemptable; `REJECT` from 0.4 (onecrl.md §5) |
| [M2] `ISSUER_UNKNOWN_TO_MOZILLA` | non-answer | allow | reject (exemptable) | allow (no OCSP request, below; no split: `NOT_ENROLLED`) | n/a | collapsed into `NOT_COVERED` (allow) | CRLite's `NOT_ENROLLED` for a key outside the preload keys (§7.4); `REJECT` in `STRICT` from 0.4, the 0.4 → 1.0 transition (onecrl.md §5) |
| [M5] `MTC_UNCHECKED` | non-answer | allow | reject (exemptable) | n/a (accepts no MTC) | n/a (a revoked-range list in its root store, not published for others) | n/a (accepts no MTC) | an MTC path, whose certificate no source revokt has can answer for (§5.1 "MTC path"); `REJECT` in `STRICT` from 0.4 (onecrl.md §5) |
| [M3] `CT_NOT_MET` | evidence | allow | reject (exemptable) | reject | reject | n/a | L4: the SCTs, those of the TLS extension included, do not meet the policy, and would not if every unjudged one were good (§5.7); `REJECT` in `STRICT` from 0.4 (onecrl.md §5) |
| [M3] `CT_UNVERIFIED` | non-answer | allow | reject (exemptable) | n/a | n/a | n/a | L4: the SCTs seen do not meet the policy, and some could not be judged or those of the TLS extension were not observed, as revokt's trust managers never do (§5.7); this is why it allows in `DEFAULT`; `REJECT` in `STRICT` from 0.4 (onecrl.md §5) |
| [M3] `CT_LIST_UNUSABLE` | non-answer | allow | reject (exemptable) | n/a: a list too old is not enforced | n/a (same) | n/a | L4: no log list, or one last verified 70 days ago or more (§5.7); fires only with a source of `CT_LOGS`; `REJECT` in `STRICT` from 0.4 (onecrl.md §5) |
| [M4] `DISTRUST_AFTER` | evidence | reject (exemptable) | reject (same) | reject: the leaf's `notBefore` against the date compiled in; a root the user added is exempt | reject: its own dates, against verified SCTs; same exemption | n/a | L5: the reported path ends at a root past its date (§4.2); fires only with a `DISTRUST_AFTER` generation; `REJECT` from 0.4 (onecrl.md §5) |
| [M4] `DISTRUST_AFTER_UNCHECKED` | unevaluable (goal 3) | allow | reject (exemptable) | n/a: it builds the path it accepts | n/a (same) | n/a | a `DISTRUST_AFTER` generation, and a reported path, or one that `NOT_DER` or `PATH_BUDGET_EXCEEDED` replaced, that was not held against it in full (§4.2) |

- **Firefox without a CRLite answer.** With `security.pki.crlite_mode` 2, its default, Firefox sends no OCSP request for a chain to one of Mozilla's
  roots, unless `security.OCSP.require` is set, and accepts; a stapled or cached OCSP response still counts. For a chain to an added root it may
  ask, except on Android, where it requests OCSP for EV only (`security.OCSP.enabled` 2).
- **Data rules are per dataset.** `NO_DATA` fires for a dataset in `requiredDatasets` with no
  generation and `DataState.pending == false` (the start task has installed a generation or ended; `pending` is false at the end of the start task whether or not a fetching source is configured, with `generationEpoch++` when it clears without a generation, so a seed-only configuration can never sit in `pending`); presets' `requiredDatasets` is `{CRLITE}`. `STALE` fires for a dataset present in the staleness map
  (presets: `CRLITE` only) iff `fireStaleAfter != null && ageMillis > fireStaleAfter`;
  `DataState.stale` (the loud flag) is `ageMillis > staleAfter` and never fires a rule.
  In `DEFAULT`, `STALE` allows: setting a `fireStaleAfter` makes the rule fire and report, and rejecting takes
  `rule(…, REJECT)` as well. `ageMillis = now − sourceTimestampMillis` per the dataset's
  `Freshness`. Preset defaults: `CRLITE` `staleAfter` 3 d, `fireStaleAfter` null in `DEFAULT`, 30 d
  in `STRICT`. **`STALE` does not fire for a dataset whose
  generation is `fromSeed` until a sync attempt has completed since the seed was installed** (the persisted
  `updater.json.datasetLastAttemptAtMillis ≥ updater.json.seedInstalledAtMillis`, both per dataset (§6.5), never the in-process `lastSync`; the loader carries the boolean in the published `DataState`, and once a sync's `updater.json` write records such an attempt it publishes the seed generation again with the gate open and `generationEpoch++` (`CrliteRuntimePollTest` "the seed's STALE gate opens once a sync attempt completed, even a failed one", "a sync that wrote no updater json is no attempt");
  an instance running in memory (§3) records its attempts in its own in-memory `updater.json`, and a sync whose `updater.json` read threw (§6.5) is not an attempt; a backoffed
  first sync completes at once as `SKIPPED` with `BACKOFF`, §5.1, and `FETCH_TIMEOUT` bounds "completed", so an on-path
  attacker answering `503 + Retry-After` cannot keep the gate shut across restarts),
  or at once when no fetching source is configured (there is no fetch to race; `sync()`'s seed re-check is still an attempt; `SEED_PAST_REJECT_THRESHOLD` is still emitted), because installs happen months after a build and the first
  handshakes race the first sync; after that attempt `STRICT` with no reachable signed source and a seed older
  than 30 days rejects everything until a sync succeeds, by design.
- **One time field** on the policy plus the per-dataset map, all stored as millis with
  `java.time.Duration` accessors: `signedSourceFailingAfter` (24 h). There is no rollback window and no clock skew
  tolerance: the rollback guard compares signed timestamps only (§7.1). `wouldRejects` advances only under `OBSERVE` and
  `rejects` only under `ENFORCE`, so the two columns compare cleanly after a flip.
- **`ENGINE_ERROR` allows in `DEFAULT`** and rejects in `STRICT`.
- **[M3] `STRICT` without the log list gets no CT.** `MozillaRemoteSettings` brings the list. With a seed or other sources alone the three CT rules never fire, and
  `validate()` warns `CT_REJECTS_WITHOUT_LIST`. Neither preset requires `CT_LOGS`: `NO_DATA` would then reject private hosts too.
- **[M3] Turning CT on over `DEFAULT`:** let `CT_NOT_MET`, `CT_UNVERIFIED` and `CT_LIST_UNUSABLE` reject, and with them the three rules that `DEFAULT` allows and that can fire where CT gave no answer:
  `NO_ISSUER`, since CT says nothing without a path (§5.7 "The decision", row 1); `PARSE_FAILED`, since a leaf revokt cannot read has no path, and since it replaces `NO_ISSUER` for a leaf
  outside the keyability profile; and `ENGINE_ERROR`, since a throw can come before CT's answer. With a source of `CT_LOGS`, two cases are then still accepted though CT could not check them: the first list is
  `pending` (row 5), and an MTC path (row 2), which `MTC_UNCHECKED` names (`CtGuideExamplesTest`).
- **Exemptions** register per exemptable rule and run after policy mapping for fired `REJECT` rules only. **Enterprise-CA recipe under `STRICT`**: exempt `NO_SCTS`, `NOT_ENROLLED`, [M2] `ISSUER_UNKNOWN_TO_MOZILLA`, [M5] `MTC_UNCHECKED` (`MtcExemptionTest`), [M3] `CT_UNVERIFIED`, `CT_LIST_UNUSABLE` **and the data rules** (`NO_DATA`, `STALE`) with the same `anchorCertIn(privateCa)`, one `exempt()` for each rule (docs/guide/exemptions.md), and `NO_ISSUER` with `hostSuffixIn(corpDomains) and platformOnly()` (it fires only on an empty reported path, where `anchorCertIn` never matches, nor a compiled exemption's `root.certSha256`; `platformOnly()` alone would exempt every chain the §5.2 intermediate-omission residual produces on Android, for every host, turning `STRICT` into `DEFAULT` for a revoked public leaf presented without its intermediate), so a feed outage does not take down traffic CRLite cannot evaluate anyway, as long as the reported path is in date: on one that is not, `anchorCertIn` matches nothing, and a predicate of the app's own that takes no anchor for a match does (onecrl.md §4 "Exemptions" has the cost, and `hostSuffixIn` does not depend on it); CT does not judge a private CA the platform marks as added (§5.7), and where it cannot say, `CT_NOT_MET` needs `exempt(CT_NOT_MET, anchorCertIn(privateCa))` too ( on the JVM the supported private-CA delegate is a `TrustManagerFactory` over a merged `KeyStore`, never a hand-written `X509ExtendedTrustManager` composite, which passes `requiresExtendedDelegate()` but drops SunJSSE's constraints; call `refreshAnchors()` on rotation).
- **[M2] `CRLSET`** fires on crlset.md's per-certificate hits through the L1/L2 layer (onecrl.md §4), an expired
  CRLSet included; neither preset requires the `CRLSET` dataset (`CrlSetEvaluateTest`).
- **`outcomeDepended`** (M1; [M3] with `where = CT`, §5.7 says when): `outcomeDepended = (reason == UNSUPPORTED_ALGORITHM)` (§5.1 "Findings"): the
  walk recorded an own signature OID and the result is `NO_ISSUER(UNSUPPORTED_ALGORITHM)`; false on `Found`, `Budget` and, on the
  bindings, `NO_ISSUER(PLATFORM_ONLY)`.
- **Established connections**: a rejection applies to new connections; pooled connections already established are not torn down (the README says so).
- **Resumed sessions**: a TLS stack that resumes a session does not call the trust manager, so revokt neither evaluates
  nor counts that connection. A connection opened through `revokt.sslContext(...)`, which every binding but Ktor's CIO
  uses, therefore resumes only a session made since the last change of what revokt decides with: a publish of the
  generation reference (`generationEpoch`), a reset's drop of the preload set, an `enforcement` or `policy` setter call
  (also with the same value), and `start()`'s flip to `STARTED`. After a change each connection to a host makes a full
  handshake, which is evaluated, until one of them has cached a session. A connection being opened at the moment of the
  change may still resume an older session (`ResumedSessionTest`; how: [trust-managers.md](trust-managers.md) "Resumed
  sessions"). `close()` and `Enforcement.OFF` change nothing here, since
  revokt then evaluates nothing. Not covered: a context the consumer built around `revokt.trustManager`, whose sessions
  resume until they expire (24 h on SunJSSE and 8 h on Conscrypt by default); and a persistent session cache the consumer
  attaches to Conscrypt's session context. By decision (B182), a verdict that would change with time alone (`STALE`) or
  with a rebuilt anchor snapshot does not end resumption: such a session resumes until the next change above.
- **What `OBSERVE` yields**: `wouldRejects` over `evaluations` by rule from `counters()`; by host, policy epoch,
  anchor, issuer key and generation from events. **What `shadowPolicy` yields while `ENFORCE` stays on**: `shadowWouldRejects` by rule and `RevoktEvent.shadowVerdict` per event, so `STRICT` (or a rule in its grace minor set to `REJECT` in the shadow) is measured for weeks without lifting `REVOKED`, `NO_DATA` or `PATH_BUDGET_EXCEEDED` enforcement; the migration procedure is: shadow `STRICT`, drive `shadowWouldRejects` to the exemptions above, then set `policy = STRICT`.

## 9. Correctness and testing

The test plan, with the §9 fixture rows, §9.1 (fuzzing) and §9.2 (the differential parser oracle), is [test-plan.md](test-plan.md), with its section numbers kept.

## 10. Security considerations

- Platform verdict first and final for acceptance; revokt's own failures never reject in `DEFAULT`,
  with the two stated exceptions of `PATH_BUDGET_EXCEEDED` and `NO_DATA` (goal 3).
- **Issuer identity is pinned by a path of `VERIFIED` links to a known anchor by bytes.** No
  candidate is excluded for a shared property; deferral is by the candidate's own relation, which the
  server cannot forge for a real certificate; the walk stops at its first sound path, as webpki and mozilla::pkix do,
  and that path's leaf-issuer key is evaluated; a second terminating key for the same leaf needs an unconstrained CA
  key holder under a real anchor, or an honest issuer with a second SPKI encoding of its key (residual 15); any
  exhaustion anywhere rejects.
- **Residual risks recorded from the sixth and seventh review rounds:**
  1. On a custom delegate whose name equality differs from `X500Principal`'s, an honest issuer may
     be classified unrelated, and an unrelated certificate is never a candidate (§5.1 deferral rule), so the walk
     misses that link: `NotFound`, which the PKIX fallback covers for chains of at most 8 certificates, as it covers
     the constraints and verifier residue (`FALLBACK_LIMIT` beyond them, `NO_ISSUER(PLATFORM_ONLY)` on a binding with
     the fallback off). A related decoy path ahead of the misclassified issuer is found first and decides the key,
     as in residual 15. Neither reference explores an unrelated certificate either: webpki and mozilla::pkix offer
     only name-matched issuers. The fallback may not be disabled while `NO_ISSUER` allows. On both default delegates
     every honest issuer is related.
  1b. **Behind a TLS-intercepting proxy revokt sees the proxy's chain**: no SCTs, an issuer CRLite does
     not enroll, so every verdict is a non-answer and `STRICT` reduces to exempting the proxy's anchor;
     CRLite cannot evaluate such traffic, deploy revokt on the egress proxy instead (§8 `OBSERVE`
     shows `fired[NO_SCTS] / evaluations` near 100 % in that case).
  2. Divergence between the delegate's constraints and `CertPathBuilder("PKIX")` or the injected
     verifier can leave a chain the platform trusts unchecked in `DEFAULT`; it is reported as
     `NO_ISSUER(PLATFORM_ONLY)` and `STRICT` rejects it.
  3. **Closed.** The anchor snapshot is built synchronously before any handshake can go past flow step 1 on both
     platforms (inside `start()` or at wiring), so there is no startup window; the Android wiring read that remains
     is §5.1 "Anchor snapshot"'s.
  4. `MAX_EXPLORED = 256` rejects an honest chain whose walk meets 256 failing candidates before its path: unknown in
     the Web PKI, possible in bridge PKIs, which are out of scope for TLS clients. Since store anchors come first at
     every depth, about 256 snapshot anchors named like a node's issuer push a presented issuer past the budget; the
     trust store controls that, not the server, as in Firefox, where roots come first. A server can spend the budget
     with junk ahead of its own issuer, which rejects its own chain.
     The 250,000 name-constraint comparisons can reject one honest chain with no junk at all: one leaf with 501 dNSNames under an issuer
     with 500 dNSName subtrees needs 250,500 (fixture (as), "the comparison budget"). webpki has the same bound and mozilla::pkix has none.
     Such a chain is unknown in the Web PKI and possible in a private one, which can split its names or merge its subtrees.
  5. CRLite's (issuer key, serial) model: a certificate revoked under one issuer key and re-presented
     under a cross-issuing key with a different serial is a data-model limit, not a walker defect.
  6. The named Android residual (§5.2), including any app whose NSC carries a `<domain-config>`, where `RootTrustManager` rejects a null host: the plain-delegate binding and any path where the
     null-host extension call is unavailable. [M2] The preload closes it for a missing certificate in the served
     `INTERMEDIATES` generation (§7.4 "Android"); it remains for one outside it and before the first install
     (residual 19 for the L1/L2 layers).
  7. **Kept, narrower than Firefox.** A certificate issued without
     embedded SCTs, or whose every SCT list fails under §9.2 (for example an empty list, a first item that fails, an inner identifier other than `0x04`; §9.2 states every case), yields `NO_SCTS`, which allows in `DEFAULT`: an issuance-time
     opt-out from checking. `STRICT` rejects. A list §9.2 accepts in part is queried, so `STRICT` then sees the
     CRLite answer, not `NO_SCTS`; so is a list in an inner OCTET STRING with a non-minimal length, or followed by
     bytes in `extnValue`, and so are two SCT extensions. How Firefox, webpki and the `rustls-upki` verifier treat
     these lists (test-plan.md §9.3 divergence): [core-rationale.md §10](../design/core-rationale.md#10-security-considerations).
     SCTs are not verified in M1: a forged covered SCT on a key
     outside a filter's universe gets an arbitrary answer, a residual.
  8. **Kept, with `PRODUCER_UNKEYABLE` widened.** `PARSE_FAILED` on the leaf allows in
     `DEFAULT`, so a strict-DER leaf the Kotlin parser rejects has no revocation check; one that is not strict DER is `NOT_DER`. The §9.2 differential parser oracle (D1, a 0.1 gate) is the mitigation.
     [M2] L1 and L2 still test the certificates presented with it and the anchors that issued one (onecrl.md §4 "With no
     path"), and a chain past `MAX_PRESENTED` or `MAX_PRESENTED_BYTES` is `PATH_BUDGET_EXCEEDED`, as any other leaf's is.
     Beside a certificate that cannot be read, this leaf included, every listed anchor in the snapshot counts.

     A leaf outside the §9.2 keyability profile is `PARSE_FAILED(PRODUCER_UNKEYABLE)` and is never queried (D8). That
     covers two kinds of leaf:
     - a leaf the producer cannot key: its fatal parse halts Mozilla's ingestion of that log (Appendix A), so it is in
       no filter;
     - a leaf the producer did key that revokt cannot show keyable, the D8 gap: non-minimal INTEGER serial content,
       encodings only `lax` or zcrypto accept, and ignored trailing elements.

     A revoked gap leaf is unchecked in `DEFAULT`, an issuance-time opt-out like item 7 that only the issuing CA
     controls. `STRICT` rejects a gap leaf even when it is valid. The gap is measured per release (§9.2 D8 gap; the
     measurements so far: [core-rationale.md §10](../design/core-rationale.md#10-security-considerations)).

     **[M2] What still checks such a leaf.** It is never queried, but from M2 it is walked (§5.1 step 3, B139), so the
     L1/L2 layers test its paths. A gap leaf on a found path through a denylisted or OneCRL-listed intermediate is
     rejected in `DEFAULT` when no eligible clean alternative path is found and the evidence rule fires
     (onecrl.md §4), as Firefox rejects it through OneCRL and Chrome through its CRLSet.
     One example is the two strict-DER leaves of eMudhra's compromised "EM DV TLS CA - G3B" in the CT seed corpus,
     which fail K8; that CA's time-bad leaves are `NOT_DER`. Its revocation status stays unchecked; only the distrust
     layers reach it.

     The profile reads only the signed content of `tbsCertificate`, and the parser accepts every unsigned header form
     the JDK verifies (§9.2), including the indefinite chain the JDK re-encodes and the cleared signature padding,
     so a network attacker re-encoding the envelope or the TBS headers reaches neither
     `PRODUCER_UNKEYABLE` nor `STRUCTURE`, only `NOT_DER`.

     How Firefox's mozilla::pkix treats the gap encodings, and the alternative considered and not adopted (deciding
     keyability at the query): [core-rationale.md §10](../design/core-rationale.md#10-security-considerations). That
     decision reopens if a gap entry under a private anchor is reported.
  9. Walker CPU per evaluation is bounded by `MAX_EXPLORED`, about 250 ms of RSA-4096
     on a mid-range ART device;
     `MAX_PRESENTED` bounds parsing (counted over the raw chain, before dropping). The PKIX fallback's build is outside
     these budgets: `CertPathBuilder` has no candidate budget and backtracks through every name-matching
     candidate (§5.1 "PKIX fallback contract", Appendix A). It runs at most once per decision, only after a
     walk `NotFound` or `Budget`, and only on a chain of at most `FALLBACK_MAX_PRESENTED` (8) presented certificates,
     which bounds its presented input. `pkixFallback(false)` removes it where the policy allows (item 1).
     [M2] With no path, L1 and L2 verify at most another `MAX_EXPLORED` signatures (onecrl.md §4 "With no path").
  10. **Coverage gap, every preset**: a certificate issued after the live filter's coverage `high`
     is `NOT_COVERED` and allowed, as in Firefox, which uses an OCSP response there only if it is stapled or cached; with no ceiling in
     `DEFAULT` an update blackout leaves every newer certificate unchecked. The only closures are
     `rule(NOT_COVERED, REJECT)` (rejects every certificate newer than the data) and a `fireStaleAfter`.
  11. **Shared connections** (§5.1): where an app turns OkHttp's sharing back on, wires `sslContext()` by hand, or uses CIO's pipelining through an HTTP proxy, a second host inherits the first one's verdict.
  12. **Android default fetcher without OkHttp**: Android's `HttpsURLConnection` answers a server's 401 Basic
     challenge and a proxy's 407 from the VM-global `Authenticator.getDefault()` with no per-connection suppression
     (`AndroidHttpFetcherTest`); revokt sends no credentials and treats 401/407 as `FAILED`, but a trusted
     intercepting proxy on the fetch path can elicit the app's default credentials once; the OkHttp fetcher (`authenticator(NONE)`) is preferred and is
     the default whenever `revokt-okhttp` resolves.
  13. **JVM PKIX fallback and AIA**: with `-Dcom.sun.security.enableAIAcaIssuers=true` the
     `CertPathBuilder` (and the delegate itself) fetches AIA issuers over the network inside the
     handshake; the fallback may then find a path the walker called `NO_CANDIDATE`, returning a fetched issuer as its
     `getEncoded()`, to which step 6 applies its rules; revokt neither sets nor clears the property, which the JDK reads
     once, at class initialisation (`sun.security.provider.certpath.Builder.USE_AIA`).
  14. **Keyability is a prediction.** The producer keys the logged precertificate (about half of CT entries). It also
     needs the logged `chain[0]` to parse, and `chain[1]` behind a precertificate signing certificate. revokt sees
     only the final certificate, so `producerKeyable` predicts the producer's result through RFC 6962's identical-TBS
     rule.
      - **Mismatched precertificate**: a CA's precertificate and certificate differ, the precertificate is unparseable,
        and the certificate is never logged. revokt then queries outside the filter's universe and gets an arbitrary
        answer, which under an inverted issuer block is a false `REVOKED`. Ingestion halting at that entry usually
        leaves its SCTs past coverage `high`, which gives `NOT_COVERED`. Firefox shares this residual.
      - **Two SPKI encodings**: two enrolled issuer certificates carry one key with different SPKI encodings, for
        example RSA with and without NULL parameters. A query under the encoding Mozilla did not key falls outside the
        universe, and its answer can be a false `REVOKED`. That holds on a found path, and with no path for a presented key
        that signed the leaf (§5.1 step 7 "With no path"), since a signature verifies under both encodings.
  15. **Constrained sub-CA.** The holder of an unconstrained CA key under a real anchor, which is any public CA, can
     certify a recovered key, and the walker then reports only that benign key whenever its path comes first in
     candidate order, the store's anchors and then the presented order, which the server controls: with the honest
     intermediate presented after it too (fixtures (o) and (ar), "no limit, an unconstrained CA"). While its CA is not
     itself distrusted, such a key holder can mint a fresh leaf for the name anyway. Once the CA is listed by L1 or L2
     that no longer holds, and it must not escape the listing: every path through the listed certificate carries the
     hit, and with no path the layer tests it as presented (onecrl.md §4 "With no path"). M2's candidate order, presented certificates before the preload, does
     not close this: a preloaded honest intermediate comes after the attacker's presented one. The same order also
     picks between two SPKI encodings of one honest issuer key (an RSA key with NULL or with absent parameters): both
     verify the leaf and terminate without any attacker CA, CRLite keys by the hash of the SPKI's bytes, and only the
     first path's encoding is queried; such issuers are rare in the Web PKI. A limited sub-CA cannot do the first:
     `pathLenConstraint`, keyUsage `keyCertSign`, extKeyUsage and name constraints are enforced on every issuer
     (fixtures (ar), (as), and the (o)-shaped evaluate case where such a sub-CA certifies the recovered-key CA
     presented first), under §5.1 "Why this is sound"; neither RFC 5280 self-issued exemption applies (from
     `pathLenConstraint`, and from the name constraints on a self-issued intermediate).
     **What a refusal means for the verdict.** A `NotFound` caused by these rules is `NO_ISSUER`, which `DEFAULT`
     allows and `STRICT` rejects (§8); [M2] L1 and L2 still test every presented certificate, so a
     key holder cannot use a sub-CA these rules refuse to hide its own listed one (`NoPathEvidenceTest`). CRLite is asked under each presented key too (§5.1 step 7 "With no path"), so a revoked leaf under a self-issued key-rollover CA that relies on
     the RFC 5280 exemption, under an EKU-limited issuer, or under an issuer whose nameConstraints refuse it (an
     excluded directoryName subtree refuses every certificate), is rejected when that issuer is presented and the leaf's signature verifies under its key; the same holds after a
     fallback path that spends the comparison bound. Still accepted under `DEFAULT` with its revocation unseen: a leaf whose issuer is not presented, an anchor
     that is left out included, or is a certificate the parser rejects, and one whose signature the verifier refuses and the platform accepts. The walker test chains of
     github.com, letsencrypt.org, www.google.com and www.mozilla.org stay `Found` under the JDK verifier
     (`HonestCorpusWalkTest`). On the bindings the platform validates the chain first (step 1). How mozilla::pkix and
     webpki compare, where revokt's name constraints are stricter than Firefox's, and what was surveyed: [core-rationale.md §10](../design/core-rationale.md#10-security-considerations).
  16. **A long chain the walker cannot build fails closed.** `FALLBACK_MAX_PRESENTED` (8) counts the presented
     certificates, and a walk without a path over more than 8 of them is `PATH_BUDGET_EXCEEDED(FALLBACK_LIMIT)`, which
     `DEFAULT` rejects (§5.1 step 6; P8 in test-plan.md §9.1), on a trust-manager binding too, where the platform has
     accepted the chain, since the 8-certificate check runs before the `PLATFORM_ONLY` promotion. Causes include an
     unsupported signature algorithm on the path, a missing intermediate the preload does not hold (§7.4) and a misclassified honest
     issuer (residual 1). The holder of an anchor-certified CA key can supply the missing path and turn that rejection
     into an accept, as P3's certified bridge shows; such a key holder can mint a fresh leaf anyway (residual 15). How
     this compares with Firefox's path cap, with a padded-chain example: [core-rationale.md §10](../design/core-rationale.md#10-security-considerations).
  17. [M2] **Verified-poll freshness cannot see a replay.** A party that replays an older, validly signed
     `INTERMEDIATES` changeset keeps its `ageMillis` low while holding back newer records, until that changeset's x5u
     signer leaf leaves its validity (§7.4 "Residual").
  18. [M2] **A sibling collection served as OneCRL installs.** The content signature binds no collection id (§7.1),
     and OneCRL skips a record that gives no entry, as Firefox does ([onecrl.md](onecrl.md) §2, B126), so a party that
     can serve Mozilla's signed `cert-revocations` or `intermediates` changeset on the `onecrl` URL installs a OneCRL
     with no entries, or with the older intermediates records' subject-and-key entries, at that changeset's `<ts>`.
     Reaching the URL needs the TLS connection to the Remote Settings host, as for every §7.1 fetch. Firefox shares
     this residual. A seed's `ONECRL` part is verified as a live fetch is, so such a changeset in its `onecrl/` entries
     installs the same way (`OneCrlSeedTest`); there the archive stands in for the URL, and the attested job for the
     TLS connection ([onecrl.md](onecrl.md) §2).
  19. [M2] **An omitted listed intermediate on the Android plain delegate.** Where `verifiedChain` returns null,
     the platform may accept a chain whose missing OneCRL-listed intermediate is not in the preload (residual 6). If
     the fallback does not complete a path and the decision ends `NO_ISSUER(PLATFORM_ONLY)` with no usable path,
     L1/L2 test the presented certificates and the anchors that issued one (onecrl.md §4 "With no path"), and the
     omitted one is neither: with no other hit, for a keyable leaf the `NO_ISSUER` rule allows in `DEFAULT` and rejects in `STRICT`
     (`EmudhraSuiteTest`). Android with the updated Conscrypt blocklist rejects eMudhra's "EM DV TLS CA - G3B"
     itself. The §8 enterprise recipe's `NO_ISSUER` exemption with `hostSuffixIn(corpDomains)` and `platformOnly()`
     is unchanged. The same certificate is missed when the only paths revokt finds are out of date (onecrl.md §4 "In date").
  20. **Another path can satisfy a distrust condition** (§4.1). An alternative path is one the walker built: signatures, names,
     CA constraints and dates are checked, and the platform's algorithm constraints are not repeated on it. On Android the platform is asked about every path it did not
     name; on the JVM and over a plain delegate there is nothing to ask. There a server that
     presents a distrusted issuer and a cross-certificate for it under another root is accepted when that path is clean, though
     the platform may have validated the first. The cross-certificate is real: its issuer signed that name and key. A
     condition that holds for every root and position leaves only a path with no such key.
     A condition judges the path the trust manager names, so a custom one must return the path it verified, never the list the server
     sent ([trust-managers.md](trust-managers.md) "What a delegate returns"). revokt trusts that list and does not verify it: a delegate that returns the server's list lets the
     server choose the root that a condition, the dates and an exemption see, with a public root or a self-signed certificate of its own at the end. A key hash names one encoding: the holder of a blocked root's key can write it in another, which counts only where the
     platform names that copy as the root. Conscrypt names its store's copy.
     A last certificate that the platform names counts as a root of the store by name and key, not by its bytes (§4.2). So where a platform names the
     server's own copy of a root, an exemption for every root but that one lifts under it, since the copy has another hash (§4.3). And
     where a custom delegate leaves its root out and the path ends at a cross-certificate for another root of the store, that one counts as the root: a condition
     on the key of the root left out passes, and `DISTRUST_CONDITION_UNCHECKED` does not fire.
  21. **An exemption by anchor moves with the report.** A hit on one path can move `Verdict.path` to another under an anchor the
     policy exempts from another rule, `NO_SCTS` for example, and a rejection becomes an acceptance. This holds for a new
     OneCRL record as for a condition. The exemption says that anchor is fine, and the path to it is a real one.
  22. **A distrust date is only as good as what revokt sees and what the CA writes** (§4.2). In `DEFAULT` a chain whose root revokt
     cannot see, place or have the platform confirm is allowed with `DISTRUST_AFTER_UNCHECKED`, so a CA with a dated root that can shape
     its chains escapes the date there; `STRICT` rejects it. The platform's own trust manager names the root of every path it
     verifies, on Android 9 to the present, as Conscrypt is written; a custom delegate that returns a path without its root hides a dated
     one when it refuses the whole path. A path through a certificate that is not strict DER is never put to the platform: when
     step 4 named none and the path reported is in date and refused, a dated root above such a certificate goes unseen. Two questions are the limit: past a refused first path and a refused clean one, a dated path is not asked
     about (`DistrustPlatformTest`). The date compared is the leaf's `notBefore`, which the CA writes, so
     a CA that backdates escapes it everywhere, as it does Firefox's check. An old file misses new dates; those it has stay in
     force. On the JVM and over a plain delegate residual 20 holds for `DISTRUST_AFTER` too.
  23. **A dated root can be all revokt finds.** An honest chain to SSL.com TLS RSA Root CA 2022 through its Entrust cross-certificate, on
     Android 14 and older, or through Apple IST CA 8 - G1's GeoTrust certificate, on Android 9 and 10, is rejected with the dates and
     no `INTERMEDIATES` generation (§4.2; `DistrustOldStoreTest`). With one it is still rejected on Android when the store has another clean path
     that comes first and that the platform refuses for this host: one clean path is asked about, and the preload's is not (`DistrustPlatformTest`).
     Where step 4 fails and the policy allows `ONECRL` or `CRLSET`, an expired path to a dated root rejects a chain whose only path in date
     ends at an undated root and carries such a hit: only a clean path is asked about.
- Feed authenticity: every generation is verified against Mozilla's content-signature roots, from the feed or from a
  seed (§7.1); there is no unsigned source. The M2 denylist and its distrust dates are project-attested and availability-only: they can add a
  `DENYLIST` or `DISTRUST_AFTER` hit or leave one out, and nothing else ([onecrl.md §3](onecrl.md#3-the-bundled-denylist)). The M2 CRLSet is verified by its
  CRX3 proofs under the pinned CRLSet key and Google's publisher key, at fetch and at every load; its update check is
  unsigned, so a party the fetcher's TLS trusts can withhold updates, which shows as `stale` once `NotAfter` passes,
  or serve the other cohort's signed file at a higher `Sequence` (residual: the CRX binds no cohort; crlset.md,
  `CrlSetSyncTest`).
- Rollback and freeze: a persisted non-decreasing watermark with no tolerance, floored at the live generation's
  timestamp; a newer signed changeset always installs and the
  pinned terminal's validity is never checked; **no signed record can freeze the signed source**: revokt applies
  no verdict to its own fetches (§5.1); the cursor and watermark move only on a
  successful install after collection-schema validation, so a replayed sibling-collection changeset
  cannot freeze them; the content signature binds neither bucket nor collection, so a party the fetcher's TLS trusts (a private mirror) can serve `security-state-preview`'s `cert-revocations` as production data (residual: Mozilla data pending review, low impact; recorded beside the collection-id note); unsigned transport headers cannot persist a backoff beyond 24 h;
  staleness always visible; no ceiling in `DEFAULT` (upki's model); `fireStaleAfter` is the
  optional ceiling. No rule on signed data reads the local clock: a changeset or seed dated ahead of it installs and
  advances the watermark and the cursor, which the next changeset passes (why that holds: [core-rationale.md §10](../design/core-rationale.md#10-security-considerations)).
  Residual: a far-future `<ts>` from a server bug reads as age 0 until local time passes it, so `stale` and `STALE`
  fire late by as much if the feed then stops; a leaked signing leaf can sign any `<ts>` and coverage, and no
  timestamp rule contains it. The floor is never below the live generation's timestamp, so losing `updater.json`
  reopens no rollback; with no generation loaded the stored watermark is not read and older signed data installs,
  setting the watermark to its `<ts>` (residual: a party
  that can serve stale signed data and damage the local store can roll back to any data Mozilla signed). After `resetStoredData()` the rollback bound is the
  seed's timestamp once the start task has swapped the live generation; until then the watermark floor still holds it
  at the old live generation's timestamp, which is stricter (residual: `updater.json` is deleted with the store).
- No self-lockout: a signed revocation of the feed host's own certificate does not stop its fetches, which run over
  the platform's trust manager or the consumer's client's, which must not be revokt's (the §4 `http` R rule, residuals in trust-managers.md; why: [core-rationale.md §10](../design/core-rationale.md#10-security-considerations)); untrusted bytes (the changeset JSON, the x5u chain) are hardened with
  allocation budgets and per-kind download caps, so an unsigned body cannot exhaust the heap; no fetch follows a
  redirect (§7.1);
  x5u host under `allowedDomains`, capped and path-validated, following mozilla::pkix's chain checks (§7.1); the
  TLS parser is at least as lenient as the platforms,
  verified differentially (§9.2), and `PARSE_FAILED` applies to the leaf only.
- Crypto never implemented in Kotlin except the raw-to-DER ECDSA conversion, the `ECDSA-Sig-Value` decode and the r and s range comparison (§3) and the §9.2 profile's EC on-curve check (public field arithmetic over P-256, P-384 and P-521, no secret data); `UNSUPPORTED` is decided
  by a startup probe, never by a server-chosen exception; provider exceptions never escape the
  trust manager.
- Privacy: no per-connection lookups. Blast radius mitigated by `Enforcement.OBSERVE`, `shadowPolicy`, the runtime
  switch, seeds, dated data artifacts, and `ENGINE_ERROR = allow` in `DEFAULT`;
  an engine exception never masks a data rule, which is computed outside the catch boundary.
- Supply chain: reproducible builds, publishing from CI only (a protected release environment with a second maintainer's approval, PGP-signed artefacts, SLSA provenance attestations; Central Portal has no OIDC trusted publishing), SBOM, `dependencyLocking`,
  `SECURITY.md`, two-person review on the clubcard module, the verifiers, the walker,
  `RevoktTrustManager` and the §9.2 parser; seed archive entries are capped while inflating (§6.5) and
  everything in a seed outside `seed.json` is Mozilla-signed or hashed; the entry names are not, so the loader reads
  only the fixed entries and the attachments the verified records name, and derives no name or path from an entry
  (§6.5); seed artifacts carry no code
  dependency, so a data bump cannot desynchronise the code set.

## 11. Milestones and versioning

0.x until 1.0, which comes after M3 to M5 below; from 1.0 BCV dumps (the 1.0 promise covers revokt's own API; the OkHttp, Netty and Ktor bindings pin those libraries' majors and follow them), deprecation `WARNING` → `ERROR` → removal in a major, opt-in
APIs outside the promise, the growability contract in §4.

| Release | Scope | Estimate |
|---|---|---|
| 0.1 | engine scaffold, `RevocationEngine`, `Rule`/precedence model with the one-to-one tests, purity gate, BCV, POM assertions; `SymVerifier`, the reference walker and the §9.1 chain generator in `revokt-engine`'s test source set (they move to the published `revokt-testing` in 0.3; the walker fuzzer itself is 0.2, with the walker); TBS/SCT parser (incl. `producerKeyable`, `notBefore`/`notAfter`) with the D7 corpus, the issuer corpus and the §9.2 differential parser oracle (0.1 gate: oracles 1, 2 uber, 3a/3b, 4, properties D1–D3, D5, D6, D8 (gated direction; D8 gap reported)); JSON tree and canonical JSON (§7.1; the content-signature payload builder is 0.2); clubcard port (v3 + v4); the C2SP `index.bin` reader/writer and `GenerationFiles` (`KotlinRevocationEngine.prepare` needs them); the `revokt-engine` jvmMain `Rule → BasicReason` map; oracle CI | 5 weeks |
| 0.2 | a minimal `Revokt` (`build()` and `validate()`, with no `storage` member: the store is `RevoktStorage.inMemory()`; a synchronous `start()` that builds one `CandidateIndex` over `platformTrust.anchors(platformTrust.defaultDelegate())`, loads the seed, runs the in-memory updater on the loader dispatcher and publishes the generation reference, `close()`; the updater syncs in the start task after the seed and then on §5.1's schedule, with the loader's timer and the jitter's random source internal test seams beside `clock` (`RevoktPollTest`), and the first sync can never meet a persisted backoff, the store being fresh at every `build()`; no readiness future, caches, factory lock, per-delegate instances or `state`; start diagnostics returned from `start()` as `List<PolicyDiagnostic>` until `state` exists (`validate()`'s `WARNING`s, then the S `DiagnosticCode`s; the S `WarningCode`s are logged at `WARN`, `SEED_PAST_REJECT_THRESHOLD` too when the loader installs or loads a seed generation after `start()` returned); the synchronous part runs under one internal lock with no `STARTING` flag (a racing `start()` or `close()` waits for it); in the sole-seed `ENFORCE` configuration a configured seed that opens no archive throws `SEED_UNREADABLE` like an unreadable one; the JVM join is a bounded wait on the start task, measured from the flip; `close()` is the flip, the loader cancelled (its running task interrupted) and awaited without a deadline, the generation reference cleared, then `engine.close()`, with no handshake drain, store lock or identity; the loader thread is `revokt-loader-<build sequence>`, the sequence counting `build()`s in the process from 1; `start()` over an empty or throwing default trust store succeeds, and `evaluator.evaluate` throws `IllegalStateException` until an index exists; `sync()`, `syncAsync()` and `syncBlocking()` are internal and the updater syncs only on its schedule, and so are `SyncResult`, `SyncOutcome`, `SyncStopReason`, `RevoktWarning` and `WarningCode`, which have no public consumer before them (the first-consumer rule, §4); `RevoktStorage`, `RevoktLifecycle`, `AnchorSnapshot`, `PathBuilderFallback` and the seam's data types are `@RevoktInternalApi`, and output types have internal builders); candidate index and walker per §5.1, the PKIX fallback (the jvmMain `PkixPathBuilderFallback`, which Android also runs through ojluni, tested on the JVM; the Android instrumented run is 0.3), the walker-only harness, `Evaluator.evaluate` over that one index (decision steps 2–3 and 5–8, walker reason reported directly; `Revokt.evaluate(…, delegate)` is 0.3) with the §9 `Rule` model's [0.2] tests and the §9 API rows; **the §9.1 walker fuzzer is built and runs against the implementation here (P1–P8 gate)** and the walker's adversarial review precedes it; Remote Settings protocol and content-signature verification with x5u path validation (the §9 content-signature fixtures); CRLite updater and the updater record over `RevoktStorage.inMemory()` (the §6.5 key layout in memory; durability, `store.version`, pointer flip, crash recovery and the lock are 0.3); seeds with `seed.json`; data artifacts job (GitHub release assets with attestations, not on Maven Central); coverage sanity and rollback; the §9 data-path fixtures (a), (b), (d) and (g) less its Android and OkHttp fetcher halves | 4 weeks |
| 0.3 | moved from 0.2 (#312): the CI-only upki engine and the cross-engine suite (the issuer taken from the corpus chain's presented order, no walk needed), and benchmarks; §6.5 store (`store.version`, blobs and generation files, pointer flip, crash recovery, lock); the §9 data-path fixtures (e), (f), (h) and the (g) items deferred from 0.2 (the Android and OkHttp fetcher halves); `RevoktTrustManager` (flow steps 0 to 4), `RevoktCertificateException`, `sslContext()`, the enforcement and policy setters, `resetStoredData()`, listeners and `refreshAnchors()`; per-delegate trust managers and `Revokt.evaluate(…, delegate)`; public `sync()`, `syncAsync()` and `syncBlocking()`, with `SyncResult`, `SyncOutcome`, `SyncStopReason`, `RevoktWarning` and `WarningCode`; the `RevoktStorage` factories over its sealed type (§3); lifecycle state machine and readiness future; OkHttp and per-engine Ktor bindings; `OBSERVE` events, `shadowPolicy`, `counters()` and `state`, with the §9 `Rule` model's [0.3] tests; Android instrumented suite including the PKIX fallback, the null-host probe and the main-thread wiring probe under `StrictMode.detectDiskReads` on API 28/31/34/36, cold process and after a trust-store change (induced by `am broadcast -a android.security.STORE_CHANGED` as root on AOSP userdebug images, or by installing a user CA through `KeyChain.createInstallIntent()` under UiAutomator on images without root; the image matrix carries a userdebug variant for this); a consumer fixture built with AGP 8.10.0 that dexes the published artifacts (the Android floor; Appendix A); Baseline Profile and measured `INITIAL_DATA_WAIT` (JVM default 2 s); WorkManager (`RevoktSyncWorker`, `Revokt.Provider`); the emulator matrix's pinned system images and emulator downloaded from Google by each job and SHA-256-verified before use; `revokt-testing`, with the output-type test factories (§4); optional `revokt-bc` | 5 weeks |

About 14 weeks. **M2** (0.4): preloading as a second candidate set, exhaustive re-walk on L1/L2
hits, OneCRL including anchors and its seed, denylist, CRLSet, `NOT_ENROLLED` split, the §5.2 residual closed,
the walk of a leaf outside the keyability profile (§5.1 step 3), the eMudhra suite (§7.4); the M2 rules ship `REJECT` from 0.4, and the one-minor rule binds from 1.0 (onecrl.md §5). Then, before 1.0 and in
this order, each promoted from its design note when it starts: the rules for choosing a path
([evaluation.md](../design/evaluation.md)); Merkle Tree
Certificates (**M5**, [merkle-tree-certificates.md](../design/merkle-tree-certificates.md)) as X.509 certificates in the ordinary flow, first
recognised on a path the platform verified, with `MTC_UNCHECKED` (step A, §5.1 "MTC path"), and later the walk verifies the link and a
revocation answer comes from CRLite or from a list of revoked ranges (never a `RevocationEngine`, §3.2); distrusting keys by algorithm with a CEL condition and its compiler, `revokt-cel`
([policy.md](../design/policy.md)); per-anchor distrust dates (**M4**, §4.2; design: [distrust.md](../design/distrust.md)); CT (**M3**,
[certificate-transparency.md](../design/certificate-transparency.md)); CEL conditions over more facts, and CEL exemptions (§4.3)
([condition-facts.md](../design/condition-facts.md)).

## 12. Approach 1 vs approach 2 for crema

Not normative: [docs/design/crema-approach.md](../design/crema-approach.md).

## 13. Naming and publishing

Project rules, kept with their item numbers in [CONTRIBUTING §10.2](../../CONTRIBUTING.md#102-naming-and-publishing-spec-13).

## 14. Governance and maintenance

Project rules: [CONTRIBUTING §10.3](../../CONTRIBUTING.md#103-governance-and-maintenance-spec-14).

## Appendix A. Verification log (2026-10-21, additions 2026-10-22)

The verification log is [references.md](references.md).
