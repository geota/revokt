<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Trust managers per delegate and anchor refresh (§5.1)

Normative: §5.1's "Trust managers per delegate" and "Anchor refresh", which §5.1 points to, so a citation of either name means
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

**A session another client accepted.** A resumed handshake runs no check, the host check of the trust manager included. OkHttp checks the host after the
handshake, a resumed one too, so a server it refused can leave its session in the context. SunJSSE does not resume such a session for an engine with an endpoint
identification algorithm. Conscrypt does (2.10.0, TLS 1.2), and a client that checks the host only in the handshake would then send its request to that server. So
`revokt-netty` takes a context of its own, outside the memo (`RevoktNettyTest` "a session another client left after refusing its host is not resumed, with Conscrypt
the default provider").

**What a delegate returns.** On Android a delegate can name its path: its 3-argument `checkServerTrusted` returns a list, which decision step 4 reads.
That list must be the path the delegate verified: the leaf first, each certificate followed by its issuer, and the root it trusts last. It must never be the list the
server sent, which can leave the root out, hold unrelated certificates or be in another order. The platform's own trust managers return the verified path. The same holds
for `EvaluationRequest.verifiedPath`.

revokt trusts the list and does not verify it. A condition (core §4.1), the distrust dates (core §4.2) and an exemption by the root judge the root at its end. So a
delegate that returns the server's list lets the server choose that root, by what it puts last: a public root or a self-signed certificate of its own (core §10 residual 20).

**The fetcher over a wired client.** `OkHttpFetcher`'s self-lockout R (§4 `http`) also refuses a base client whose
socket factory revokt made, whatever trust manager it is paired with: a `.revokt(...)` client's, or a bare one a revokt
instance's `sslContext()` handed out, both found through the record below (`OkHttpFetcherBuildTest` "data-path (g) an
OkHttp base client whose trust manager is revokt's fails build()"). A fetch over a base client either R check refuses
throws `IOException` before any request, for a fetcher that reached `build()` wrapped in another (`OkHttpFetcherTest`),
and the sync is `FAILED` with `CHANGESET_FETCH` (`OkHttpFetcherTest` "a wrapped fetcher over a bare sslContext()
factory fails the sync, FAILED with CHANGESET_FETCH"). `KtorHttpFetcher` reads an OkHttp engine's `preconfigured`
client the same way (ktor.md).

`sslContext()` returns a façade over the provider's context that forwards every call but `init` and records, weakly and per class
loader that loaded revokt-jsse, each socket factory it hands out; its provider and protocol, and the sockets and engines
it makes, are the provider's (`JdkHttpFetcherLockoutTest` "revokt's context keeps the provider and protocol, and hands out
factories of the provider's own sockets", "revokt's context overrides every SSLContextSpi engine method, so none falls back to the base class").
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

**No second `init`.** `init` on the context `sslContext()` returns throws `KeyManagementException`, the checked exception
`SSLContext.init` declares, and changes nothing: the context is initialised, and the memo hands the same one to every
client over that delegate and those key managers, so another trust manager would replace revokt's for all of them
(`CurrentContextTest` "init on the context sslContext returns throws, and reaches no provider context").

**Resumed sessions.** (§8 "Resumed sessions".) The façade replaces the provider's context behind it, and with it the
client session cache, when what revokt decides with has changed. Before each new socket or engine it compares three
things with those its current context was made under: the published enforcement and policy (by identity: each setter call
publishes a new object, also with the same value), `generationEpoch`, and the preload set the indexes hold, which a reset
drops only after its publish (`PreloadIndexWiringTest` "a connection opened while a reset drops the set keeps no session
for the next one"). In `STARTED`, and not under `OFF`, a difference makes a new context of the same provider and protocol,
with the same key managers and trust manager.

- **Which thread.** The one that opens the connection, before its handshake: never the loader, never a handshake. No lock
  is held, since a provider's `init` runs the provider's code; threads that race each make a context and one is kept
  (`CurrentContextTest`). No live context is listed anywhere.
- **A client's socket factory follows.** The factory `getSocketFactory()` returns goes to the current context at each
  call, so a client that took it before the change makes full handshakes after it (`ResumedSessionTest` "a socket factory
  taken before the change makes the next connection's full handshake"). `createSSLEngine` does the same.
- **The cutoff.** The context is chosen as a connection's socket or engine is created. One being created at the moment of
  the change, or created before it and handshaken after it, may still resume an older session. `start()` makes revokt
  evaluate before it returns, so a session made while it is still returning was evaluated, or predates that and is dropped.
- **A handshake under way at the change**, or a TLS 1.3 ticket read later on an open connection, caches its session in the
  replaced context, which no connection opened after the change uses ("a handshake under way at the change leaves no
  session the next connection resumes").
- **What is kept.** A timeout or cache size set on the façade's `clientSessionContext` or `serverSessionContext` ("the
  key managers and the client sessions' limits outlive the change"); one nobody set is not written. Those objects are the
  current context's own, so a limit set while a replacement is under way can be lost: set it before connecting. A server
  socket factory keeps the context it was taken from.
- **Conscrypt's own calls.** `Conscrypt.setNamedGroups` and `setUseEngineSocket` need Conscrypt's own factory class and
  refuse the façade's. A persistent session cache given to `Conscrypt.setClientSessionCache` is dropped by a
  replacement; attached again, it can bring back sessions made before the change, so do not use one with revokt.
- **Not session invalidation.** Conscrypt's cached client sessions throw `UnsupportedOperationException` from
  `invalidate()` ("Conscrypt, whose cached sessions cannot be invalidated, resumes none across the change",
  `ResumedSessionDeviceTest`), and SunJSSE caches a ticket that arrives after the sweep.
- **The bindings.** OkHttp, and Ktor's OkHttp, Java and Android engines, take `sslContext()`. Ktor's CIO engine has no
  session cache and never resumes. A context the consumer built around a trust manager is not covered ("a context the
  consumer built around the trust manager still resumes, the residual").

**The SCTs of the TLS extension** [M3]. A server can send SCTs in its certificate, in the TLS extension
`signed_certificate_timestamp`, or in a stapled OCSP response (RFC 6962 §3.3). revokt reads the first two, and takes no OCSP response. Its trust managers get no
SCT bytes through the interfaces they implement. So on every client revokt wires, a server that sends its SCTs only by TLS or OCSP gets `CT_UNVERIFIED` with
`TLS_SCTS_NOT_OBSERVED`, never `CT_NOT_MET`, where no earlier row of §5.7 answers (row 9; `TlsSctsTest`). What each stack does, read in the versions that references.md "M3: who sees the TLS extension" names:

| TLS stack | Asks for the extension | An app can read it |
|---|---|---|
| The JDK's own provider (SunJSSE), also under OkHttp and Ktor's OkHttp, Java and Android engines | no | no |
| Ktor's CIO engine | no | no |
| Android's own provider (Conscrypt), from API 36 | when its own CT check is on for the host | no: it hands the SCTs to its own trust manager alone, and the getter is not public |
| Conscrypt as a library on the JVM | when its own CT check is on, for which it has no public setting | no: its getter is not public |
| BouncyCastle's own TLS API (`org.bouncycastle.tls`), without its JSSE provider | when the app adds it | yes |

- An app on a stack that shows the list does what a trust manager and its TLS stack would. Before it sends any data, it lets its platform verify the chain and that the
  certificate is for the host: `evaluate` checks neither. Then it calls `Evaluator.evaluate` on a started instance with `host`, `tlsScts` and `verifiedPath`, the path its platform verified with the
  root at its end, which a Java `CertPath` leaves out. When its platform names no path it passes what the server sent as `presented`. It closes the connection on `Rejected` and on any
  exception (`TlsSctsTest`). `evaluate` enforces nothing, emits no event and advances no counter (§4).
- It passes the leaf's list only: in TLS 1.3 the extension of the first certificate entry, in TLS 1.2 that of the ServerHello.
- It passes an empty list only when its client asked for the extension in a full handshake and the server sent none. A client that did not ask, or a resumed
  session whose first list is gone, passes null: an empty list there would turn `CT_UNVERIFIED` into `CT_NOT_MET`.
- Any other app allows `CT_UNVERIFIED`, or exempts it by host, for a server that sends its SCTs only by TLS (`TlsSctsTest`). `STRICT` still rejects such a server
  with `NO_SCTS`: CRLite reads the embedded SCTs alone (`TlsSctsTest`). An exemption by host needs the host: Ktor's CIO engine names none, so it never matches there.

**Anchor refresh.** Every eligible call evaluates freshly over one generation, policy and anchor snapshot read;
no path or verdict is reused across calls. The bounded VERIFIED-only signature memo and Android's independent
acceptance memo remain. Each eligible trust-manager call and `Revokt.evaluate` counts and emits its own
evaluation and reports its diagnostics (`FreshEvaluationTest`). `Evaluator.evaluate` does not count or emit (§4).

- **The walker-reason trigger.** A walker reason of `NO_CANDIDATE` or `UNANCHORED`, read before any `PLATFORM_ONLY`
  promotion, schedules `refreshAnchors()`, at most once per `ANCHOR_REFRESH_MIN_INTERVAL` and never while a rebuild is
  in flight. The triggering verdict stands, and the next call walks under the new snapshot id (`FreshEvaluationTest`). Every
  flow step 3 result fires it, `Revokt.evaluate` included; `Evaluator.evaluate`
  never does (`FreshEvaluationTest`).
- **`refreshAnchors()`** starts a rebuild when none is in flight or deferred and none started within
  `ANCHOR_REFRESH_MIN_INTERVAL`; otherwise every call shares one deferred rebuild, started at the later of the
  in-flight rebuild's end and the interval's end, and the walker-reason trigger drops its request (`RefreshAnchorsTest`,
  `FreshEvaluationTest`). A rebuild keeps the published preload set, and keeps the current snapshot and id only when three things are
  unchanged: the anchors' `sha256`, the `preloadGenerationId`, and which roots the platform ships (§4.1; `RefreshAnchorsTest`) ([intermediates.md](intermediates.md) "The preload set"). A failed rebuild completes its future exceptionally with the `IllegalStateException`;
  `refreshAnchors()` throws `IllegalStateException` in `CREATED` and `CLOSED`, and `close()` fails a pending or
  deferred future with `IllegalStateException("closed")` (`RefreshAnchorsTest`).
