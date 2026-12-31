// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.EvaluationOrigin
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.TrustManagerStatus
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.engine.runtime.AcceptanceMemo
import dev.revokt.engine.runtime.AnchorRefresh
import dev.revokt.engine.runtime.PlatformChain
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import java.lang.ref.WeakReference
import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock

/**
 * revokt's trust manager (spec §4 `revokt.trustManager`, `trustManager(delegate)`, §5.1 flow), over one platform
 * delegate. Obtain it from [Revokt.trustManager] or `Revokt.trustManager(delegate)` and wire it as the only trust
 * manager of an `SSLContext`: `SSLContext.getInstance("TLS").init(null, arrayOf(revokt.trustManager), null)`, or take
 * `Revokt.sslContext`.
 *
 * Every `checkServerTrusted` overload runs, in order (§5.1 flow):
 * 1. **The platform call**, authoritative: the delegate's overload of the same shape (the 3-arg host overload and a
 *    delegate that is not an `X509ExtendedTrustManager` take its 2-arg call). A throw propagates unchanged, and nothing
 *    else runs, so a chain the platform rejected is never accepted. In `CREATED`, after `close()` and under
 *    `Enforcement.OFF` the call returns here (`unevaluated[NOT_STARTED]`, `[CLOSED]`, `[OFF]`), so a client that
 *    outlives `close()` keeps working on the platform verdict alone. Once the delegate's own Socket or SSLEngine
 *    overload returned (an `X509ExtendedTrustManager`'s, never the hostless 2-arg call), they record (chain hash,
 *    host') in this instance's acceptance memo, before any lifecycle or `Enforcement` check: the only source of the
 *    3-arg overload's null-host retry.
 * 0. **Readiness**, on the waiting overloads only (the `Socket` and the 3-arg host overloads, §5.1 overload table),
 *    after step 1: under `needsData` (a required dataset, and `NO_DATA` or `NO_ISSUER` rejecting, from the policy pair
 *    read once here) the handshake waits for the data, at most until the flip to `STARTED` plus `initialDataWait`
 *    (`Readiness.waitForData`); an interrupt throws `CertificateException("interrupted")` with no verdict. The `SSLEngine`
 *    and 2-arg overloads never wait: a dataset still `pending` does not fire `NO_DATA`.
 * 2. **One read each** of the enforcement, the anchor snapshot, the generation snapshot and the policy; host' from the
 *    3-arg host argument, the socket's `handshakeSession.peerHost` or the engine's `peerHost` (ASCII-folded, one
 *    trailing dot stripped; none for the 2-arg overload, or where reading it throws); the chain read as each
 *    certificate's `getEncoded()` (§5.3).
 * 3. **The verdict**: decision steps 1 to 8 inside the §5.5 catch boundary, a walk `NotFound` reported as
 *    `NO_ISSUER(PLATFORM_ONLY)` since the platform accepted the chain, then counted on `revokt.counters()` under the
 *    enforcement read at step 2 (step 3a), and, while a listener is registered, enqueued as a
 *    `RevoktEvent` for the listeners' executors (step 3b), which never run a listener on this thread.
 * 4. **Under `ENFORCE`** a `Rejected` verdict throws [RevoktCertificateException]; under `OBSERVE` it returns.
 *
 * `checkClientTrusted` and [getAcceptedIssuers] delegate to the platform unchanged. Final and not anonymous, so a
 * binding or an R8 rule can name it (§4, `android.md`).
 */
public class RevoktTrustManager private constructor(
    private val owner: Revokt,
    private val delegate: X509TrustManager,
) : X509ExtendedTrustManager() {
    private val extended: X509ExtendedTrustManager? = delegate as? X509ExtendedTrustManager

    /**
     * The anchor snapshot and its index (spec §5.1 "Anchor snapshot"): set before this instance can be seen in
     * `STARTED` (by `start()` for an instance created in `CREATED`, at creation in `STARTED`), then replaced whole by
     * each successful [refreshAnchors] rebuild and each preload republication (spec §7.4); null for an instance that never
     * ran in `STARTED`. Read once per handshake. Written under [Revokt.lock] (`start()` and the creation) or on the loader
     * (the rebuild and the republication).
     */
    @Volatile
    internal var anchors: IndexedSnapshot? = null
        set(value) {
            checkGuard("RevoktTrustManager.anchors written") { owner.lock.isHeldByCurrentThread || owner.onLoader() }
            field = value
        }

    /**
     * When this instance rebuilds its anchor snapshot (spec §4 [refreshAnchors], trust-managers.md "Anchor refresh"), and its
     * failed rebuilds. Its launcher ([RefreshLauncher], a top-level class, so it has no outer reference) holds this
     * instance through a [WeakReference] only, as the loader task and the deferred rebuild's timer task do, so a queued,
     * deferred or running rebuild never keeps a dropped client's instance live.
     */
    internal val refresh: AnchorRefresh =
        RefreshLauncher(owner, WeakReference(this)).let { launcher ->
            AnchorRefresh(owner.config.timeSource, launcher).also { launcher.refresh = it }
        }

    /**
     * This instance's acceptance memo (spec §5.1 flow step 1): written by its Socket and SSLEngine overloads right after
     * the delegate's own overload of that shape returned (never after its hostless 2-arg call, `android.md`), in every
     * lifecycle state and under every `Enforcement`, and read only by its 3-arg
     * overload, to decide whether the extension call may be retried without a host. Never shared with another trust
     * manager, and never written by the 3-arg overload or by `Revokt.evaluate`.
     */
    internal val acceptances = AcceptanceMemo(timeSource = owner.config.timeSource)

    /** Where the 3-arg return over a plain delegate takes its anchors from (`android.md` "Over a plain delegate"). */
    private val cleaning = CleaningAnchors()

    /** The delegate this instance fronts, for `start()`'s anchor snapshot. */
    internal val platformDelegate: X509TrustManager get() = delegate

    @Throws(CertificateException::class)
    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        delegate.checkServerTrusted(chain, authType)
        afterPlatform(chain, null, waits = false)
    }

    @Throws(CertificateException::class)
    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) {
        val e = extended
        val host: String?
        if (e != null) {
            e.checkServerTrusted(chain, authType, socket)
            host = peerHost { (socket as? SSLSocket)?.handshakeSession?.peerHost }
            // The delegate's own Socket overload accepted this chain at this host (android.md): the memo's only writer.
            acceptances.accepted(chain, owner.handshakes.hostPrime(host))
        } else {
            // The 2-arg call binds no host, so it records no acceptance at one.
            delegate.checkServerTrusted(chain, authType)
            host = peerHost { (socket as? SSLSocket)?.handshakeSession?.peerHost }
        }
        afterPlatform(chain, host, waits = true, platform = stepFour(owner.config, delegate, chain))
    }

    @Throws(CertificateException::class)
    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) {
        val e = extended
        val host = peerHost { engine?.peerHost }
        if (e != null) {
            e.checkServerTrusted(chain, authType, engine)
            // Keyed by the host the platform validated at: the handshake session's peer host, as AOSP's
            // RootTrustManager and Conscrypt read it, else the engine's when there is no session.
            val session = peerHost { engine?.handshakeSession }
            val accepted = if (session != null) peerHost { session.peerHost } else host
            acceptances.accepted(chain, owner.handshakes.hostPrime(accepted))
        } else {
            // The 2-arg call binds no host, so it records no acceptance at one.
            delegate.checkServerTrusted(chain, authType)
        }
        afterPlatform(chain, host, waits = false, platform = stepFour(owner.config, delegate, chain))
    }

    /**
     * The 3-arg host overload (spec §5.1 overload table, `android.md` "`RevoktTrustManager` on Android"), which
     * `X509TrustManagerExtensions` duck-types on Android, so OkHttp's `AndroidCertificateChainCleaner` calls it. Its
     * return is what OkHttp's `CertificatePinner` and `Handshake.peerCertificates` read, so it is always a path the
     * platform or the cleaner built, never the presented list as such (B45):
     * - **Flow step 1** is `platformTrust.verifiedChain(delegate, chain, host')`, the platform's verified chain (on Android
     *   over an extended delegate, `X509TrustManagerExtensions`' 3-arg call). When this instance's acceptance memo holds
     *   (chain hash, host'), read before that call, a throw from it takes the null-host retry,
     *   `verifiedChain(delegate, chain, null)`, as decision step 4 does: one of this instance's Socket or SSLEngine
     *   overloads already had the platform accept this chain at this host, with the TLS SCTs and the pins. Without a
     *   memo hit, or with no host', the throw propagates. The last call's list is the return value and decision step
     *   4's result, so at most two platform validations of the chain run, the second only the null-host retry. When the
     *   retry throws too, the first throw propagates, the retry's suppressed on it.
     * - **Where `verifiedChain` is null** (the JVM, an Android plain delegate), flow step 1 is the delegate's 2-arg
     *   call, host' comes from [host], and the return is `platformTrust.cleanedChain(…)`: the presented chain on the
     *   JVM, where OkHttp cleans it itself, and on Android the path OkHttp's `BasicCertificateChainCleaner` builds, or
     *   a `CertificateException`. Its anchors are this instance's anchor snapshot's, through a view of the delegate
     *   whose `getAcceptedIssuers()` answers them; before the instance has a snapshot, the delegate's own, read at the
     *   call.
     *
     * Either way the return value is flow step 1's: a throw propagates unchanged and nothing else runs, and the path is
     * built in every lifecycle state and under every `Enforcement` (`PlainDelegateChainTest`, `AcceptanceMemoTest`).
     * [authType] reaches the delegate's 2-arg call unvalidated; the extension call passes `UNKNOWN` (B58).
     */
    @Throws(CertificateException::class)
    public fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        host: String?,
    ): List<X509Certificate> {
        val certificates = certificatesOf(chain)
        val trust = owner.config.platformTrust
        // Flow step 1: chainHash and host' first, then the memo, before any platform call.
        val hostPrime = owner.handshakes.hostPrime(host)
        val retry = hostPrime != null && acceptances.holds(certificates, hostPrime)
        val verified = verifiedChain(trust, delegate, certificates, hostPrime, retry)
        val result: List<X509Certificate>
        val platform: PlatformChain
        if (verified != null) {
            result = verified
            // Decision step 4's result is this call's last validation; another path is a call of its own.
            platform =
                PlatformChain { stepHost, path ->
                    if (path == null) {
                        verified.takeIf { stepHost != null }
                    } else {
                        // This delegate named its path above, so no answer is a refusal, as an empty path is.
                        trust.verifiedChain(delegate, path.toTypedArray(), stepHost).orEmpty()
                    }
                }
        } else {
            delegate.checkServerTrusted(chain, authType)
            result = trust.cleanedChain(cleaning.delegate(anchors, delegate), certificates, host)
            platform = PlatformChain { _, _ -> null }
        }
        afterPlatform(chain, host, waits = true, platform = platform.takeIf { owner.config.androidRuntime })
        return result
    }

    /**
     * Whether [hostname1] and [hostname2] share one trust configuration, for a client that asks
     * `X509TrustManagerExtensions` before it shares a connection between hosts (OkHttp does not): `platformTrust.isSameTrustConfiguration(delegate, …)` (spec §3). On the
     * JVM that is the delegate's answer when it declares this method, else true; on Android, `android.md`. revokt adds
     * no per-host configuration of its own.
     */
    public fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = owner.config.platformTrust.isSameTrustConfiguration(delegate, hostname1, hostname2)

    @Throws(CertificateException::class)
    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = delegate.checkClientTrusted(chain, authType)

    @Throws(CertificateException::class)
    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) {
        val e = extended
        if (e != null) e.checkClientTrusted(chain, authType, socket) else delegate.checkClientTrusted(chain, authType)
    }

    @Throws(CertificateException::class)
    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) {
        val e = extended
        if (e != null) e.checkClientTrusted(chain, authType, engine) else delegate.checkClientTrusted(chain, authType)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers

    /** The owning [Revokt]'s [Revokt.readyFuture] (spec §4), for a binding that holds only the trust manager. */
    @Suppress("ForbiddenVoid") // The Java-facing type of spec §4 `readyFuture(): CompletableFuture<Void>`.
    public fun readyFuture(): CompletableFuture<Void> = owner.readyFuture()

    /** The owning [Revokt]'s [Revokt.awaitReady] (spec §4), for a binding that holds only the trust manager. */
    @JvmSynthetic
    public suspend fun awaitReady(): Unit = owner.awaitReady()

    /**
     * Rebuilds this instance's anchor snapshot on the loader (spec §4, §5.1 "Anchor snapshot"), for a delegate that
     * reloaded its trust store: `getAcceptedIssuers()` read again and, when the anchor set changed, the new snapshot and
     * its index published as one reference under a new `anchorSnapshotId`, used by the next handshake
     * on. So is a change in which roots the platform ships (spec §4.1). Otherwise the
     * snapshot and its id are kept. A rebuild starts at most once per
     * `ANCHOR_REFRESH_MIN_INTERVAL` (60 s) and never while another of this instance's is in flight: a call then gets the
     * one deferred rebuild, which every call until it starts shares, and which starts at the later of the in-flight
     * rebuild's end and the interval's end. A walk that ends `NO_CANDIDATE` or `UNANCHORED` starts one too when none is
     * in flight or deferred and the interval has passed, and otherwise starts nothing (trust-managers.md "Anchor refresh").
     *
     * A rebuild that fails (a throwing `getAcceptedIssuers()`, an empty or null anchor set, none that parses) keeps the
     * current snapshot, is logged at `WARN`, counts `TrustManagerStatus.anchorRefreshFailures`, sets
     * `lastAnchorRefreshFailedAtMillis`, and completes the future exceptionally with its [IllegalStateException]; it is
     * never a verdict. The future is completed on the I/O executor, never on the loader; [Revokt.close] fails a pending
     * one with `IllegalStateException("closed")`. Throws [IllegalStateException] in `CREATED` and after `close()`,
     * where refresh is disabled.
     */
    @Suppress("ForbiddenVoid") // The Java-facing type of spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    public fun refreshAnchors(): CompletableFuture<Void> = owner.rebuilds.refreshAnchors(this)

    /**
     * This instance's anchor snapshot and refresh failures (spec §4 [TrustManagerStatus]); null while the
     * owning [Revokt] is `CREATED` or `CLOSED`, where it runs flow step 1 only.
     */
    public fun status(): TrustManagerStatus? =
        if (owner.lifecycleState != RevoktLifecycle.STARTED) {
            null
        } else {
            refresh.status(
                anchors,
                owner.config.clock
                    .now()
                    .toEpochMilliseconds(),
            )
        }

    override fun toString(): String = "RevoktTrustManager(delegate=${delegate.javaClass.name})"

    /**
     * `Revokt.evaluate` on this instance (spec §4): flow step 1 as the delegate's 2-arg call with authType `UNKNOWN`,
     * whose throw propagates unchanged, then, in `STARTED` and not under `OFF`, flow steps 2 to 3b with no wait, and
     * the verdict returned, never thrown. Otherwise `unevaluated[reason]` is counted, as for a handshake, and
     * [IllegalStateException] thrown: there is no verdict. In flight on the handshake gate, as a handshake is.
     */
    @Throws(CertificateException::class)
    internal fun evaluateDirect(
        chain: List<X509Certificate>,
        host: String?,
    ): Verdict {
        val certificates = chain.toTypedArray()
        delegate.checkServerTrusted(certificates, "UNKNOWN")
        val platform = stepFour(owner.config, delegate, certificates)
        val gate = owner.handshakeGate
        val slot = gate.enter()
        try {
            val lifecycle = owner.lifecycleNow
            val settings = if (lifecycle == RevoktLifecycle.STARTED) owner.settingsNow else null
            val skipped = skipped(lifecycle, settings?.enforcement)
            if (skipped != null) {
                owner.liveCounters.unevaluated(skipped)
                error("no verdict: the platform accepted the chain, and revokt is $skipped")
            }
            val current = checkNotNull(settings)
            val index = checkNotNull(anchors) { "a trust manager in STARTED without an anchor snapshot" }
            return owner.handshakes.evaluate(
                certificates,
                host,
                index,
                current.enforcement,
                current.policy,
                owner.shadowNow,
                refresh,
                platform,
                EvaluationOrigin.DIRECT,
            )
        } finally {
            gate.exit(slot)
        }
    }

    /**
     * Flow steps 0 and 2 to 4 (spec §5.1), once flow step 1 returned; step 0 only on an overload that [waits]. The
     * handshake counts itself in flight before it reads the lifecycle, and out in a `finally`, so `close()`'s drain
     * cannot miss it, a handshake waiting at step 0 included. Outside `STARTED` and under `OFF` it returns at once and
     * counts `unevaluated[reason]`.
     */
    private fun afterPlatform(
        chain: Array<out X509Certificate>?,
        host: String?,
        waits: Boolean,
        platform: PlatformChain? = null,
    ) {
        val gate = owner.handshakeGate
        val slot = gate.enter()
        try {
            val lifecycle = owner.lifecycleNow
            // One read of the enforcement and the policy pair together: it drives step 4, RevoktEvent.enforcement and the
            // evaluation (spec §4).
            val settings = if (lifecycle == RevoktLifecycle.STARTED) owner.settingsNow else null
            val skipped = skipped(lifecycle, settings?.enforcement)
            if (skipped != null) {
                owner.liveCounters.unevaluated(skipped)
            } else {
                val current = checkNotNull(settings)
                // The shadow policy, read beside the policy pair, before step 0's wait (spec §4 `shadowPolicy`).
                val shadow = owner.shadowNow
                // Flow step 0, under the policy pair read above, which steps 2 to 4 then use.
                if (waits) owner.readiness.waitForData(current.policy.policy)
                gate.probe(HandshakeGate.Point.AFTER_STEP_0)
                evaluate(chain, host, current, shadow, platform)
            }
        } finally {
            gate.exit(slot)
        }
    }

    /** Why a call that passed flow step 1 stops there (spec §5.1): `CREATED`, `CLOSED` or `OFF`; null in `STARTED`. */
    private fun skipped(
        lifecycle: RevoktLifecycle,
        enforcement: Enforcement?,
    ): UnevaluatedReason? =
        when {
            lifecycle == RevoktLifecycle.CREATED -> UnevaluatedReason.NOT_STARTED
            lifecycle == RevoktLifecycle.CLOSED -> UnevaluatedReason.CLOSED
            enforcement == Enforcement.OFF -> UnevaluatedReason.OFF
            else -> null
        }

    /**
     * Flow steps 2 to 4 in `STARTED` under [settings]' enforcement, `ENFORCE` or `OBSERVE`, its policy pair and the
     * [shadow] policy read beside it.
     */
    private fun evaluate(
        chain: Array<out X509Certificate>?,
        host: String?,
        settings: Settings,
        shadow: RevoktPolicy?,
        platform: PlatformChain?,
    ) {
        val enforcement = settings.enforcement
        // In STARTED this instance has its snapshot: start() set it before the flip, or creation in STARTED did.
        val index = checkNotNull(anchors) { "a trust manager past flow step 1 without an anchor snapshot" }
        // Flow steps 2 to 3b: the verdict is final, then counted and emitted, before step 4 throws.
        val verdict =
            owner.handshakes.evaluate(
                chain,
                host,
                index,
                enforcement,
                settings.policy,
                shadow,
                refresh,
                platform,
            )
        if (enforcement == Enforcement.ENFORCE && verdict is Verdict.Rejected) throw RevoktCertificateException(verdict)
    }

    /**
     * The peer host (or the handshake session) an overload's [read] returns; null where it throws (a consumer socket or
     * engine, or an `SSLSocket` that has no handshake session): no host, so a host exemption does not match and no memo
     * entry is written at one. A fatal error propagates.
     */
    private inline fun <T : Any> peerHost(read: () -> T?): T? =
        try {
            read()
        } catch (
            // Not fatal (spec §5.5): no host.
            @Suppress("SwallowedException") e: StackOverflowError,
        ) {
            null
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            // A consumer socket or engine that is interrupted: no host, the interrupt kept.
            @Suppress("SwallowedException") e: InterruptedException,
        ) {
            Thread.currentThread().interrupt()
            null
        } catch (
            // Any other throw is no host (spec §5.1 flow step 2).
            @Suppress("TooGenericExceptionCaught", "SwallowedException") t: Throwable,
        ) {
            null
        }

    internal companion object {
        /** The constructor is private because Java can call an `internal` one. */
        @JvmSynthetic
        internal fun over(
            owner: Revokt,
            delegate: X509TrustManager,
        ): RevoktTrustManager = RevoktTrustManager(owner, delegate)
    }
}

/**
 * A trust manager's [AnchorRefresh.Launcher] (spec trust-managers.md): rebuilds on [owner]'s loader, reaching the
 * trust manager only through [manager]. Top-level, so it holds no reference to the trust manager it serves. It holds
 * the trust manager's [refresh] state itself, so a rebuild whose trust manager was collected still ends its future and
 * the deferred one.
 */
@Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
private class RefreshLauncher(
    private val owner: Revokt,
    private val manager: WeakReference<RevoktTrustManager>,
) : AnchorRefresh.Launcher {
    /** The [AnchorRefresh] this launcher serves, set once it is built; it holds no trust manager either. */
    lateinit var refresh: AnchorRefresh

    override fun launch(future: CompletableFuture<Void>) = owner.rebuilds.launchRefresh(manager, refresh, future)

    override fun track(future: CompletableFuture<Void>) = owner.rebuilds.trackRefresh(future)

    override fun defer(
        delayMillis: Long,
        task: Runnable,
    ) = owner.rebuilds.deferRefresh(delayMillis, task)
}

/**
 * The platform's calls for [chain] (spec §5.1, Android): `platformTrust.verifiedChain(delegate, chain, host')`,
 * decision step 4's, at host' and then, after a throw, at no host, and the same call for another path revokt asks about
 * (§4.1); null off Android, where neither runs.
 */
private fun stepFour(
    config: RevoktConfig,
    delegate: X509TrustManager,
    chain: Array<out X509Certificate>?,
): PlatformChain? {
    if (!config.androidRuntime) return null
    val certificates = certificatesOf(chain)
    val trust = config.platformTrust
    return PlatformChain { host, path -> trust.verifiedChain(delegate, path?.toTypedArray() ?: certificates, host) }
}

/**
 * Flow step 1's extension call for the 3-arg overload (spec §5.1): `verifiedChain` over [delegate] at [hostPrime]
 * and, only when [retry] (an acceptance-memo hit with a host'), after a throw, once more at no host. An `Error`
 * propagates at once; when the retry throws too, or finds no chain, the first throw propagates with the retry's
 * suppressed.
 */
private fun verifiedChain(
    trust: PlatformTrust,
    delegate: X509TrustManager,
    certificates: Array<X509Certificate>,
    hostPrime: String?,
    retry: Boolean,
): List<X509Certificate>? =
    try {
        trust.verifiedChain(delegate, certificates, hostPrime)
    } catch (
        // Any non-fatal throw is the platform's refusal at host' (decision step 4's "on a throw").
        @Suppress("TooGenericExceptionCaught") first: Exception,
    ) {
        if (!retry) throw first
        val retried =
            try {
                trust.verifiedChain(delegate, certificates, null)
            } catch (
                // The retry's refusal: the first throw, which names the host' failure, is the one reported.
                @Suppress("TooGenericExceptionCaught") second: Exception,
            ) {
                // The same instance thrown twice (a cached exception) cannot suppress itself.
                if (second !== first) first.addSuppressed(second)
                throw first
            }
        retried ?: throw first
    }

/**
 * [chain] as `PlatformTrust` takes it: a copy, so a platform call cannot change the caller's array; an absent chain is
 * empty. Elements stay as the caller passed them (flow step 1 has already refused a chain the platform cannot read).
 */
private fun certificatesOf(chain: Array<out X509Certificate>?): Array<X509Certificate> =
    chain?.let { c -> Array(c.size) { c[it] } } ?: emptyArray()

/**
 * What a `Revokt`'s trust managers share around a handshake: the in-flight count that `close()`'s drain waits on (spec
 * §5.1 `close()`). A handshake [enter]s before it reads the lifecycle and [exit]s in a `finally`, so the drain cannot miss
 * a thread that has passed the check. The count has two slots: a handshake counts itself in the current one, and the
 * drain, after the flip to `CLOSED`, makes the other slot current and waits only for the old one, so the handshakes that
 * begin after the flip (which read `CLOSED`) never hold `close()`. The counters and the listeners are the runtime's.
 */
internal class HandshakeGate {
    private val slots = arrayOf(AtomicInteger(), AtomicInteger())

    /** The slot a handshake that enters now counts itself in. */
    @Volatile
    private var current = 0

    private val lock = ReentrantLock()
    private val drained = lock.newCondition()

    /** How many handshakes this thread has in flight (nested ones included), so a `close()` from one can refuse. */
    private val depth: ThreadLocal<IntArray> = ThreadLocal.withInitial { IntArray(1) }

    /** Set by [drain] before it reads the old slot, so an [exit] that empties it wakes the drain. */
    @Volatile
    private var draining = false

    /** A test seam: called at each [Point] a test parks a handshake or a drain at; null outside tests. */
    @Volatile
    var probe: ((Point) -> Unit)? = null

    /** Where [probe] is called. */
    enum class Point {
        /** On the handshake thread, just before its one read of the lifecycle. */
        LIFECYCLE_READ,

        /** On the handshake thread, once flow step 0 returned, before steps 2 to 4. */
        AFTER_STEP_0,

        /** In [drain], under its lock, when a handshake is in flight and the drain is about to wait. */
        DRAIN_WAITS,
    }

    fun probe(point: Point) {
        probe?.invoke(point)
    }

    /** The handshakes in flight, in both slots. */
    fun inFlight(): Int = slots[0].get() + slots[1].get()

    /**
     * Whether the calling thread has a handshake in flight: consumer code a handshake runs (a listener on a direct
     * executor, the logger, an injected engine or verifier), whose `close()` would wait in [drain] for itself.
     */
    fun heldByCurrentThread(): Boolean = depth.get()[0] > 0

    /** Counts a handshake in; returns the slot to [exit] from. */
    fun enter(): Int {
        depth.get()[0]++
        val slot = current
        slots[slot].incrementAndGet()
        return slot
    }

    fun exit(slot: Int) {
        depth.get()[0]--
        if (slots[slot].decrementAndGet() == 0 && draining) lock.withLock { drained.signalAll() }
    }

    /**
     * Once, after the flip to `CLOSED` and the loader's stop (spec §5.1 `close()`): makes the other slot current, then
     * waits, uninterruptibly, until no handshake is left in the old one; an interrupt is kept on the thread. A handshake
     * that reads the old slot after the switch reads `CLOSED` too, since its lifecycle read follows the flip.
     */
    fun drain() {
        val old = current
        current = 1 - old
        draining = true
        lock.withLock {
            if (slots[old].get() > 0) probe(Point.DRAIN_WAITS)
            while (slots[old].get() > 0) drained.awaitUninterruptibly()
        }
    }
}

/**
 * The delegate `cleanedChain` reads its anchors from (`android.md` "Over a plain delegate"): a view whose
 * `getAcceptedIssuers()` answers the anchor snapshot's anchors once the trust manager has a snapshot, else the delegate
 * itself, read at the call. The snapshot's certificates are parsed once per snapshot.
 */
private class CleaningAnchors {
    /**
     * The anchors last parsed, keyed by the snapshot's anchor list, which a preload republication shares (spec §7.4), so
     * neither a republication parses them again nor this holds a replaced preload set.
     */
    @Volatile
    private var parsed: Pair<List<Any>, Array<X509Certificate>>? = null

    fun delegate(
        snapshot: IndexedSnapshot?,
        delegate: X509TrustManager,
    ): X509TrustManager {
        if (snapshot == null) return delegate
        val anchors = AnchorSnapshots.anchorMaterial(snapshot.snapshot)
        val certificates =
            parsed?.takeIf { it.first === anchors }?.second
                ?: AnchorSnapshots.certificates(snapshot.snapshot).toTypedArray().also { parsed = anchors to it }
        return SnapshotAnchors(delegate, certificates)
    }
}

/**
 * [delegate] with [anchors], an anchor snapshot's, as its accepted issuers: what `cleanedChain` cleans against once a
 * trust manager has a snapshot. Every check delegates unchanged.
 */
private class SnapshotAnchors(
    private val delegate: X509TrustManager,
    private val anchors: Array<X509Certificate>,
) : X509TrustManager {
    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = delegate.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = delegate.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = anchors.copyOf()
}
