<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Trust managers per delegate and their caches (§5.1)

Normative: §5.1's "Trust managers per delegate" and "Caches", which §5.1 points to, so a citation of either name means
this file. Section numbers here are the core's, and flow and decision steps are §5.1's.

**Trust managers per delegate.** `trustManager(d)` and `sslContext(d, km)` create, look up and count instances under
one lock, the factory lock: drain the `ReferenceQueue`, purge the entries whose trust-manager reference has cleared,
count the live referents, and either return the instance whose delegate is `=== d` or create one. Once it exists,
the default delegate's instance (`revokt.trustManager`, and `trustManager(d)` for that delegate) is returned without
the lock, and that read drains neither queue (`TrustManagerRegistryTest` "the same delegate twice is one instance,
counted once, and an equal delegate is another"). Before the cap throws, every entry whose `WeakReference.get()` is
null is evicted, whether or not the `ReferenceQueue` has delivered it, and
`IllegalStateException("<n> live trust managers; close clients or reuse delegates")` is thrown only when the live
referents still reach `maxTrustManagers` (fixture (h) "`limits { maxTrustManagers = 2 }`";
`TrustManagerRegistryTest`). The `ReferenceQueue` is registered on the trust-manager reference
(`TrustManagerRegistryTest`). Loader and refresh tasks hold a `WeakReference` to the trust manager, `get()` it on each
run and reach the delegate through it, so no task keeps a dropped client's instance live (`TrustManagerRegistryTest`).

In `STARTED` an instance gets its anchor snapshot (§5.1 "Anchor snapshot") inside the lock, before it is registered
against the cap and the `ReferenceQueue`: the one `start()` built over the same delegate when there is one (§4
`revokt.trustManager`), else one built then. A concurrent `trustManager(d)` for the same delegate waits on the lock and
then returns the built instance or, after a failed build, builds again itself: a failure is not memoised. A failed
build registers nothing, takes no cap slot and leaves no `sslContext` memo entry (fixture (h); the trust-manager
invariants). The delegate's `getAcceptedIssuers()` runs under the lock and must not call back into `Revokt`: a
`trustManager(d)` from inside it that would create an instance throws
`IllegalStateException("re-entrant trustManager() from a delegate")` (`TrustManagerRegistryTest`).

`start()` runs its synchronous part and flips the lifecycle to `STARTED` under this lock, `close()` flips it to
`CLOSED` under it, and `trustManager(d)` reads the lifecycle under it, so each instance's snapshot is built by exactly
one of `start()`, the builds for the trust managers created during the sole-seed decode (§5.1 "Lifecycle") and
wiring, and none falls between (fixture (h) "`trustManager(d)` racing `start()`"). A `trustManager(d)` or
`sslContext(d)` that arrives while `start()` holds the lock blocks for `start()`'s lock-held part: at most
`maxTrustManagers + 1` index builds, on an Android cold process the NSC directory read, the store lock's bounded try
(at most 1 s, §3) and the reads of the pointer, its `live` generation file and the seed header; the sole-seed decode
runs with the lock released (`TrustManagerRegistryTest`). A consumer that wires on the main thread therefore creates
its trust managers before `start()`, or wires after `start()` returned. `RevoktState` publishes, listener dispatch and
the JVM's join of the loader task run after the lock is released (`TrustManagerRegistryTest`).

`sslContext(delegate, keyManagers)` is memoised by bucket on identity hashes and matched by
`delegate === e.delegate && km.size == e.km.size && km.indices.all { km[i] === e.km[i] }`; `null` and an empty array
are distinct keys. The memo holds each `SSLContext` through a `WeakReference`, so the client's own reference is what
keeps a context, and the trust managers it holds, live; a client wired by `.revokt(...)` holds its context, not only
its socket factory (`RevoktOkHttpTest`). The memo's `ReferenceQueue` is drained on every factory call that takes the lock and on
every loader and refresh task, there under a `tryLock` that skips when the lock is contended, so the loader never
blocks on the factory lock. `close()` drops every context (`TrustManagerRegistryTest`).

**The fetcher over a wired client.** `OkHttpFetcher`'s self-lockout R (§4 `http`) also refuses a base client whose
socket factory revokt made, whatever trust manager it is paired with: a `.revokt(...)` client's, or a bare one a revokt
instance's `sslContext()` handed out, both found through the record below (`OkHttpFetcherBuildTest` "data-path (g) an
OkHttp base client whose trust manager is revokt's fails build()"). A fetch over a base client either R check refuses
throws `IOException` before any request, for a fetcher that reached `build()` wrapped in another (`OkHttpFetcherTest`),
and the sync is `FAILED` with `CHANGESET_FETCH` (`OkHttpFetcherTest` "a wrapped fetcher over a bare sslContext()
factory fails the sync, FAILED with CHANGESET_FETCH"). `KtorHttpFetcher` reads an OkHttp engine's `preconfigured`
client the same way (ktor.md).

`sslContext()` returns a façade over the provider's context that forwards every call and records, weakly and per class
loader that loaded revokt-jsse, each socket factory it hands out; its provider, protocol and factories are the
provider's (`JdkHttpFetcherLockoutTest` "revokt's context keeps the provider and protocol, and hands out the provider's
own factories", "revokt's context overrides every SSLContextSpi engine method, so none falls back to the base class").
`JdkHttpFetcher`'s self-lockout R refuses, at `build()`, a socket factory so recorded: one passed to it
(`JdkHttpFetcherLockoutTest` "a socket factory from revokt's sslContext fails build() and every fetch, before any
request"), one set with `HttpsURLConnection.setDefaultSSLSocketFactory` ("a revokt factory set as HttpsURLConnection's
default fails build() of the default fetcher and its fetches"), and the default factory after
`SSLContext.setDefault(revokt.sslContext())` when nothing had read it before, `HttpsURLConnection` keeping the first
default factory it reads ("SSLContext setDefault to revokt's context fails build() of the default fetcher and its
fetches"). A fetch over such a factory throws `IOException("JdkHttpFetcher's socket factory is wired with revokt")`
before any request, also for a default replaced after `build()`, and the sync is `FAILED` with `CHANGESET_FETCH`, as for
`OkHttpFetcher` ("a default replaced by revokt's after build() fails the next fetch, and the sync is FAILED");
`AndroidHttpFetcher` shares that fetch check (`AndroidHttpFetcherTest` "android fetcher a socket factory from revokt's
sslContext fails every fetch before any request"). A context revokt did not make builds and fetches
(`JdkHttpFetcherLockoutTest` "a context revokt did not make builds and fetches, beside revokt's own"). revokt-okhttp's
`ContextSocketFactory`, which `.revokt(...)` wires around such a factory, records itself too, so the
`HttpsURLConnection` fetchers refuse a `.revokt(...)` client's factory as well (`RevoktOkHttpTest` "a wired client's
socket factory as HttpsURLConnection's default fails JdkHttpFetcher's build() and fetch").

Residual, for every fetcher above: a socket factory or trust manager revokt did not make, whose context or delegate
chain holds a `RevoktTrustManager`, cannot be told from the platform's: a consumer's factory that wraps revokt's
(`JdkHttpFetcherLockoutTest` "a factory that wraps revokt's is not recognised, the residual"), a consumer `SSLContext`
over `revokt.trustManager`, and a factory that another copy of revokt-jsse, in another class loader, recorded.

**Caches.** Per trust manager, LRU-bounded at `caches { pathEntries; verdictEntries }` (§4; `PATH_CACHE_ENTRIES`,
`VERDICT_CACHE_ENTRIES`) and safe for concurrent handshake threads. Each size is at least 1, with no value that turns
a cache off: `build()` throws `IllegalArgumentException` below it; Java sets them with `pathCacheEntries(int)` and
`verdictCacheEntries(int)` (`CacheWiringTest`). Every TTL is absolute from insertion on the
monotonic `TimeSource`, and a hit never extends it (`CacheTest`).

- **The path cache** holds `Found`, `NotFound`, `Budget` and the fallback's result alike, under flow step 2's
  `pathKey`, so a `PLATFORM` result is keyed with the host. An entry is `decide`'s result and holds no complete
  certificate encoding or parse: the `Finding.Path`, the decision's detail (`walkerReason`, `keyabilityClause`,
  `terminalKind`, `usedFallback`, `pathsFound`, `reportedPathSha256s`, `candidatesDropped`, `WalkStats`), the
  leaf-issuer keys, the leaf's `serial` and `scts`, `decide`'s findings verbatim, and which presented certificates
  `decide` read (`CacheTest` "a path-cache entry holds no presented certificate bytes"). M2 also keeps, for a decision
  step 4 `PLATFORM` path or a validated step 6 fallback path (including one reported with `PATH_BUDGET_EXCEEDED`),
  only its generation-independent L1/L2 match keys (B163): the DER and raw SPKI SHA-256s,
  exact raw subject and issuer Name TLVs, and exact serial INTEGER content (including sign and leading zeros), each
  copied into immutable storage, in leaf-to-terminal order with unavailable positions kept as gaps. A path-cache hit
  tests those keys under the current generations, without another platform or fallback call; other paths are read from
  the live presented chain, anchor snapshot or preload. A detached path with more than `MAX_DEPTH + 1` positions or more than
  `MAX_PRESENTED_BYTES` of retained match-key bytes (both hashes, both Names and serial for every available position)
  is not inserted in the path cache (`DetachedMatchCacheTest`); its live evaluation and verdict-cache rules are
  unchanged, and no path or match keys are truncated. The entry does not record the overload that produced it (the
  3-arg retry decision is the acceptance memo's, flow step 1). On a hit the `Finding.Path` is the
  stored one, the detail's `cacheHit` (the `DEBUG` line) is true and its `anchorSnapshotId` is the key's, step 7 runs
  without a parse, `pathCacheHits` advances, and an exemption's `PresentedChain` is rebuilt from the call's live
  `chain` argument, reading the certificates the miss's `decide` read (`CacheTest`; the `Rule` model's [0.3] K6 leaf
  "on a path-cache hit"). A hit's verdict and counters equal the miss's but for the detail's `cacheHit` and
  `anchorSnapshotId` and the timing (`CacheTest` "a path-cache hit's verdict and counters equal the miss's"). Nothing
  is cached, as a path or as a verdict, when `decide` threw, its decision failed the leaf-issuer key check, step 6's
  `build` threw, or a `Finding.VerifierError` left the decision short of `FOUND`, since a verifier error is not
  remembered (`CacheTest` "a decision a verifier error left short of FOUND caches neither its path nor its verdict").
- **The verdict cache** is keyed (`chainHash`, `host'`, `generationEpoch`, `anchorSnapshotId`, `policyEpoch`,
  `shadowPolicyEpoch`), as flow step 2 reads it, and holds the verdict and the shadow verdict as flow step 3a puts
  them. `generationEpoch` is internal: a `Long` incremented on every generation publish and whenever a dataset leaves
  `pending` without a generation at the end of the start task, so a verdict cached as a pending allow is never served
  once `NO_DATA` should fire (`CacheTest`). A hit emits no event, writes no `DEBUG` line, and counts as flow step 2
  states (`CacheTest` "a verdict-cache hit writes no DEBUG line").
- **The walker-reason trigger.** A walker reason of `NO_CANDIDATE` or `UNANCHORED`, read before any `PLATFORM_ONLY`
  promotion, schedules `refreshAnchors()`, at most once per `ANCHOR_REFRESH_MIN_INTERVAL` and never while a rebuild is
  in flight. The triggering verdict stands, and the next call walks under the new snapshot id (`CacheTest`). Every
  flow step 3 result fires it, a path-cache or verdict-cache hit and `Revokt.evaluate` included; `Evaluator.evaluate`
  never does (`CacheTest`).
- **`refreshAnchors()`** starts a rebuild when none is in flight or deferred and none started within
  `ANCHOR_REFRESH_MIN_INTERVAL`; otherwise every call shares one deferred rebuild, started at the later of the
  in-flight rebuild's end and the interval's end, and the walker-reason trigger drops its request (`RefreshAnchorsTest`,
  `CacheTest`). A rebuild whose snapshot `sha256` equals the current one keeps the current snapshot and id
  (`RefreshAnchorsTest`); [M2] a rebuild keeps the published preload set, and keeps the id only when the
  `preloadGenerationId` is unchanged too ([intermediates.md](intermediates.md) "The preload set"). A failed rebuild completes its future exceptionally with the `IllegalStateException`;
  `refreshAnchors()` throws `IllegalStateException` in `CREATED` and `CLOSED`, and `close()` fails a pending or
  deferred future with `IllegalStateException("closed")` (`RefreshAnchorsTest`).
