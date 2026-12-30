// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.security.KeyChain
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.RevoktLifecycle
import dev.revokt.SeedSource
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.security.KeyStore
import java.security.Security
import java.security.cert.X509Certificate
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * `AndroidWiringStrictModeTest` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator] ((h), §5.1 "Anchor
 * snapshot" on Android): revokt wired on the main thread under `StrictMode.detectDiskReads()` reads nothing there on a
 * cold process, after a trust-store change and over a Conscrypt `TrustManagerImpl` over `AndroidCAStore`; and (h)'s
 * custom-delegate rows on the device. [DiskReads] records each violation with its stack; a row that expects a read
 * checks the probe sees one.
 */
class AndroidWiringStrictModeTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(180)

    private val context: Context = InstrumentationRegistry.getInstrumentation().context
    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun noDomain(): X509TrustManager = DevicePki.trustManagerOver(baseCa.certificate)

    // --- the cold process ---

    @Test
    fun coldProcessWithRevoktOkHttpWiresOnTheMainThreadWithoutADiskRead() {
        val leg = coldLeg(okhttp = true)
        assertNull(leg.getString(ColdWiring.ERROR), leg.getString(ColdWiring.ERROR))
        assertTrue("the probe reports the control's read", leg.getInt(ColdWiring.CONTROL) > 0)
        assertEquals("dev.revokt.okhttp.OkHttpFetcher", leg.getString(ColdWiring.HTTP))
        assertEquals(emptyList<String>(), leg.getStringArrayList(ColdWiring.VIOLATIONS))
    }

    @Test
    fun coldProcessWithAndroidHttpFetcherWiresOnTheMainThreadWithoutADiskRead() {
        val leg = coldLeg(okhttp = false)
        assertNull(leg.getString(ColdWiring.ERROR), leg.getString(ColdWiring.ERROR))
        assertTrue("the probe reports the control's read", leg.getInt(ColdWiring.CONTROL) > 0)
        assertEquals("dev.revokt.android.AndroidHttpFetcher", leg.getString(ColdWiring.HTTP))
        assertEquals(emptyList<String>(), leg.getStringArrayList(ColdWiring.VIOLATIONS))
    }

    /** Runs one [ColdWiring] leg in a fresh `:cold` process and returns its reply. */
    private fun coldLeg(okhttp: Boolean): Bundle {
        killColdProcess()
        val replies = LinkedBlockingQueue<Bundle>()
        val connected = LinkedBlockingQueue<IBinder>()
        val looper = HandlerThread("cold-reply").apply { start() }
        val replyTo = Messenger(Handler(looper.looper) { replies.add(Bundle(it.data)) })
        val connection =
            object : ServiceConnection {
                override fun onServiceConnected(
                    name: ComponentName?,
                    service: IBinder,
                ) {
                    connected.add(service)
                }

                override fun onServiceDisconnected(name: ComponentName?) = Unit
            }
        assertTrue(
            context.bindService(Intent(context, ColdWiringService::class.java), connection, Context.BIND_AUTO_CREATE),
        )
        try {
            val service =
                Messenger(
                    checkNotNull(connected.poll(WAIT_SECONDS, TimeUnit.SECONDS)) { "the cold service did not bind" },
                )
            service.send(
                Message.obtain().apply {
                    arg1 = if (okhttp) 1 else 0
                    this.replyTo = replyTo
                },
            )
            val reply = checkNotNull(replies.poll(WAIT_SECONDS, TimeUnit.SECONDS)) { "the cold leg did not reply" }
            assertNotEquals("a process of its own", Process.myPid(), reply.getInt(ColdWiring.PID))
            return reply
        } finally {
            context.unbindService(connection)
            looper.quitSafely()
            killColdProcess()
        }
    }

    private fun killColdProcess() {
        val manager = context.getSystemService(ActivityManager::class.java)

        fun cold() = manager.runningAppProcesses.orEmpty().filter { it.processName == "${context.packageName}:cold" }
        cold().forEach { Process.killProcess(it.pid) }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        while (cold().isNotEmpty()) {
            check(System.nanoTime() < deadline) { "the :cold process outlived its kill" }
            Thread.sleep(POLL_MILLIS)
        }
    }

    @Test
    fun theMainThreadProbeReportsADiskRead() {
        // The control of every main-thread row: a read the probe must report, or a row seeing none proves nothing.
        val reads = DiskReads()
        onMain { reads.on { readOwnFile(context) } }
        assertTrue("no violation reported for a read of the app's own file", reads.violations.isNotEmpty())
    }

    // --- startAsync on the main thread ---

    @Test
    fun startAsyncOnTheMainThreadReadsNothingThereAndStartsOnARevoktStartThread() {
        // A noBackup store, so the start itself reads the disk: on its own thread, which the probe does not watch.
        val starter = AtomicReference<Thread>()
        val revokt =
            deviceBuilder()
                .storage(AndroidStorage.noBackup(context, "start-async"))
                .seed(
                    SeedSource.of {
                        starter.compareAndSet(null, Thread.currentThread())
                        null
                    },
                ).open()
        val reads = DiskReads()
        val future = onMain { reads.on { revokt.startAsync() } }
        future.get(WAIT_SECONDS, TimeUnit.SECONDS)
        assertEquals(RevoktLifecycle.STARTED, revokt.state.value.lifecycle)
        assertEquals(emptyList<String>(), reads.violations)
        val thread = checkNotNull(starter.get()) { "start() never read the seed's header" }
        assertNotEquals(Looper.getMainLooper().thread, thread)
        assertTrue(thread.name, thread.name.startsWith("revokt-start-"))
    }

    // --- a Conscrypt TrustManagerImpl over AndroidCAStore ---

    @Test
    fun conscryptTrustManagerImplOverAndroidCaStoreWiresOnTheMainThreadWithoutAReportedRead() {
        val before = conscryptOverAndroidCaStore()
        val probe = DiskReads()
        onMain { probe.on { before.acceptedIssuers } }
        assertTrue("the delegate itself reads the cacerts directories on every call", probe.violations.isNotEmpty())

        val revokt = deviceBuilder().open()
        val reads = DiskReads()
        onMain { reads.on { wire(revokt, before) } }
        revokt.start()
        val after = conscryptOverAndroidCaStore()
        onMain { reads.on { wire(revokt, after) } }
        assertEquals(emptyList<String>(), reads.violations)
        assertNotNull(
            "the STARTED delegate's snapshot was built at wiring",
            revokt.trustManager(after).status()?.anchorSnapshotId,
        )
    }

    private fun wire(
        revokt: Revokt,
        delegate: X509TrustManager,
    ) {
        revokt.trustManager(delegate)
        revokt.sslContext(delegate)
        OkHttpClient.Builder().revokt(revokt, delegate).build()
    }

    /** Conscrypt's own PKIX `TrustManagerFactory` over the `AndroidCAStore` key store: a `TrustManagerImpl`. */
    private fun conscryptOverAndroidCaStore(): X509TrustManager {
        val service =
            Security.getProviders("TrustManagerFactory.PKIX").orEmpty().firstNotNullOfOrNull { provider ->
                provider.getService("TrustManagerFactory", "PKIX")?.takeIf { "conscrypt" in it.className.lowercase() }
            }
        checkNotNull(
            service,
        ) { "no Conscrypt PKIX TrustManagerFactory among ${Security.getProviders().map { it.name }}" }
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null, null) }
        val factory = TrustManagerFactory.getInstance("PKIX", service.provider).apply { init(store) }
        val manager = factory.trustManagers.filterIsInstance<X509TrustManager>().single()
        assertTrue(manager.javaClass.name, manager.javaClass.name.endsWith("TrustManagerImpl"))
        return manager
    }

    // --- after a trust-store change ---

    @Test
    fun afterATrustStoreChangeTheDefaultDelegateWiresOnTheMainThreadWithoutAReportedRead() {
        assumeTrue(
            "a trust-store change needs root (su), which only the 36-userdebug image has; ro.build.type is ${Build.TYPE}",
            Build.TYPE == "userdebug",
        )
        assertTrue("su works on the userdebug image", "uid=0" in shell("su 0 id"))
        val root = DevicePki.appTrustManager()
        root.acceptedIssuers
        assertEquals("the certificate sources are warm", emptyList<String>(), probe(root))
        val landed = trustStoreChange(root)
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: a trust-store change cleared the NSC caches in $landed ms")

        val revokt = deviceBuilder().open()
        revokt.start()
        // The probe re-read the sources, so the leg changes the store again and wires once that change has landed.
        val settle = maxOf(MIN_SETTLE_MILLIS, SETTLE_FACTOR * landed)
        su("am broadcast -a ${KeyChain.ACTION_TRUST_STORE_CHANGED}")
        Thread.sleep(settle)
        val reads = DiskReads()
        onMain {
            reads.on {
                revokt.trustManager
                revokt.sslContext()
                OkHttpClient.Builder().revokt(revokt).build()
            }
        }
        assertEquals(emptyList<String>(), reads.violations)
        // The same wait is long enough: after a third change and that wait, the default delegate's own unguarded call on
        // the main thread is reported, so the wiring above met cleared caches.
        su("am broadcast -a ${KeyChain.ACTION_TRUST_STORE_CHANGED}")
        Thread.sleep(settle)
        val unguarded = DiskReads()
        onMain { unguarded.on { DevicePki.appTrustManager().acceptedIssuers } }
        assertTrue("the change had landed after $settle ms", unguarded.violations.isNotEmpty())
    }

    private fun su(command: String): String = shell("su 0 $command")

    /** The violations of one unguarded `getAcceptedIssuers()` on a background thread. */
    private fun probe(manager: X509TrustManager): List<String> {
        val reads = DiskReads()
        thread(name = "store-probe") { reads.on { manager.acceptedIssuers } }.join()
        return reads.violations.toList()
    }

    /** Broadcasts a trust-store change as root and returns the milliseconds until [manager]'s next call read disk. */
    private fun trustStoreChange(manager: X509TrustManager): Long {
        val sent = System.nanoTime()
        val output = su("am broadcast -a ${KeyChain.ACTION_TRUST_STORE_CHANGED}")
        assertTrue(output, "Broadcast completed" in output)
        while (probe(manager).isEmpty()) {
            check(System.nanoTime() - sent < TimeUnit.SECONDS.toNanos(WAIT_SECONDS)) {
                "a trust-store change did not clear the network security config's caches ($output)"
            }
            Thread.sleep(POLL_MILLIS)
        }
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - sent)
    }

    // --- (h)'s custom-delegate rows ---

    @Test
    fun customDelegateInStartedWithThrowingOrEmptyAnchorsThrowsAndALaterGoodOneSucceeds() {
        val failing: List<Pair<String, () -> Array<X509Certificate>?>> =
            listOf("throwing" to { error("trust store unreadable") }, "empty" to { emptyArray() })
        for ((name, anchors) in failing) {
            val revokt = deviceBuilder().open().apply { start() }
            val bad = ScriptedDelegate(noDomain(), anchors)
            assertThrows(name, IllegalStateException::class.java) { revokt.trustManager(bad) }
            assertEquals(name, 0, revokt.counters().trustManagerCount)
            assertThrows(name, IllegalStateException::class.java) { revokt.sslContext(bad) }
            assertEquals(name, 0, revokt.counters().trustManagerCount)
            val good = revokt.trustManager(ScriptedDelegate(noDomain()))
            assertNotNull(name, good.status()?.anchorSnapshotId)
            assertEquals(name, 1, revokt.counters().trustManagerCount)
        }
    }

    @Test
    fun customDelegateCreatedBeforeStartWithThrowingOrEmptyAnchorsFailsStartAndHoldsNoStoreLock() {
        val failing: List<Pair<String, () -> Array<X509Certificate>?>> =
            listOf("throwing" to { error("trust store unreadable") }, "empty" to { emptyArray() })
        for ((name, anchors) in failing) {
            val store = "h-lock-$name"
            val first = deviceBuilder().storage(AndroidStorage.noBackup(context, store)).open()
            val manager = first.trustManager(ScriptedDelegate(noDomain(), anchors))
            assertThrows(name, IllegalStateException::class.java) { first.start() }
            assertEquals(name, RevoktLifecycle.CREATED, first.state.value.lifecycle)
            assertNull("$name: a start() that throws keeps no snapshot", manager.status())
            val second = deviceBuilder().storage(AndroidStorage.noBackup(context, store)).open()
            second.start()
            assertFalse("$name: the second instance owns the store", second.state.value.storageFallback)
        }
    }

    @Test
    fun customDelegateCreatedBeforeStartHasItsSnapshotWhenStartReturns() {
        val revokt = deviceBuilder().open()
        val manager = revokt.trustManager(ScriptedDelegate(noDomain()))
        assertNull(manager.status())
        revokt.start()
        assertNotNull(manager.status()?.anchorSnapshotId)
    }

    private companion object {
        const val WAIT_SECONDS = 30L
        const val POLL_MILLIS = 100L
        const val MIN_SETTLE_MILLIS = 1_000L
        const val SETTLE_FACTOR = 3L
    }
}
