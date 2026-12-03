// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.StrictMode
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktEvent
import dev.revokt.RevoktListener
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** The tag of every line the emulator suite logs for the nightly's step summary. */
internal const val DEVICE_TAG = "revokt-device"

/**
 * A Remote Settings source no fetch can reach (`127.0.0.1:9`, refused at once), for an instance whose default `http`
 * must stay the default and so would otherwise fetch from Mozilla.
 */
internal val unreachable: MozillaRemoteSettings =
    MozillaRemoteSettings.DEFAULT
        .newBuilder()
        .baseUrl("https://127.0.0.1:9/v1")
        .build()

/** A fetcher that refuses every fetch: the suite's instances never need data. */
internal object NoFetch : HttpFetcher {
    override fun fetch(request: FetchRequest): FetchResponse = throw IOException("the emulator suite fetches nothing")
}

/**
 * The suite's instance: no seed, nothing fetched, in memory, under `OBSERVE`, on the platform's detected
 * `AndroidPlatformTrust`, so a handshake's verdict is an event and never a throw.
 */
internal fun deviceBuilder(): Revokt.Builder =
    Revokt
        .builder()
        .channel(CrliteChannel.COMPAT)
        .seed(SeedSource.none())
        .remoteSettings(unreachable)
        .http(NoFetch)
        .storage(RevoktStorage.inMemory())
        .enforcement(Enforcement.OBSERVE)

/** Every event of [revokt], delivered on a thread of its own. */
internal class Events(
    revokt: Revokt,
) : RevoktListener,
    AutoCloseable {
    private val queue = LinkedBlockingQueue<RevoktEvent>()
    private val executor: ExecutorService = Executors.newSingleThreadExecutor { Thread(it, "revokt-events") }

    init {
        revokt.addListener(this, executor)
    }

    override fun onVerdict(event: RevoktEvent) {
        queue.add(event)
    }

    /** The next event, waiting up to 30 s. */
    fun next(): RevoktEvent = checkNotNull(queue.poll(WAIT_SECONDS, TimeUnit.SECONDS)) { "no event in $WAIT_SECONDS s" }

    /** How many events arrive until none has for [QUIET_MILLIS]. */
    fun drain(): Int {
        var n = 0
        while (queue.poll(QUIET_MILLIS, TimeUnit.MILLISECONDS) != null) n++
        return n
    }

    override fun close() {
        executor.shutdownNow()
    }

    private companion object {
        const val WAIT_SECONDS = 30L
        const val QUIET_MILLIS = 1_500L
    }
}

/**
 * The StrictMode probe of (h): [on] runs a block under `StrictMode.detectDiskReads()` on the calling thread, the previous
 * policy restored after it, and records each violation with its stack. The penalty is a listener rather than
 * `penaltyDeath()`, so a violation fails the test that saw it, with its stack, and not the instrumentation process.
 */
internal class DiskReads {
    val violations: MutableList<String> = CopyOnWriteArrayList()

    private val policy: StrictMode.ThreadPolicy =
        StrictMode.ThreadPolicy
            .Builder()
            .detectDiskReads()
            .penaltyListener(Executor { it.run() }) { violations += Log.getStackTraceString(it) }
            .build()

    /**
     * Runs [block] under the policy. On a thread with a looper (the main thread) StrictMode reports a violation in a
     * message it posts while the block runs, and reads the listener from the thread's policy then, so the previous
     * policy is restored by a message posted after the block, which runs after that report; elsewhere it reports at once
     * and the previous policy is restored when the block returns.
     */
    fun <T> on(block: () -> T): T {
        val previous = StrictMode.getThreadPolicy()
        StrictMode.setThreadPolicy(policy)
        try {
            return block()
        } finally {
            val looper = Looper.myLooper()
            if (looper ==
                null
            ) {
                StrictMode.setThreadPolicy(previous)
            } else {
                Handler(looper).post { StrictMode.setThreadPolicy(previous) }
            }
        }
    }
}

/** Reads a file of the app's own on the calling thread: a disk read, the control of every [DiskReads] row. */
internal fun readOwnFile(context: Context) {
    val file = File(context.filesDir, "disk-read-control")
    if (!file.exists()) file.writeBytes(byteArrayOf(1))
    FileInputStream(file).use { it.read() }
}

/**
 * Runs [block] on the main thread and returns its result, or rethrows its throw here; then waits for the main thread to
 * go idle, by which time StrictMode has reported what the block did there (it reports a main-thread violation once the
 * looper's current message ends).
 */
internal fun <T> onMain(block: () -> T): T {
    val instrumentation = InstrumentationRegistry.getInstrumentation()
    var result: Result<T>? = null
    instrumentation.runOnMainSync { result = runCatching(block) }
    instrumentation.waitForIdleSync()
    return checkNotNull(result).getOrThrow()
}

/** Runs [command] as the shell user and returns what it printed. */
internal fun shell(command: String): String {
    val output = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
    return ParcelFileDescriptor.AutoCloseInputStream(output).use { it.readBytes().decodeToString() }
}
