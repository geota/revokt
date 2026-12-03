// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.util.Log
import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import okhttp3.OkHttpClient
import kotlin.concurrent.thread

/**
 * AndroidWiringStrictModeTest's cold process (test-plan.md (h), "on a cold process"): the test APK declares this service
 * in a process of its own (`:cold`), which the test kills before and after each leg, so nothing has read the network
 * security config's certificate sources there before the leg. A message runs [ColdWiring] on this process's main thread
 * and replies with its [Bundle].
 */
class ColdWiringService : Service() {
    override fun onBind(intent: Intent?): IBinder =
        Messenger(
            Handler(Looper.getMainLooper()) { message ->
                val replyTo = message.replyTo
                ColdWiring.run(applicationContext, okhttp = message.arg1 == 1) { result ->
                    replyTo.send(Message.obtain().apply { data = result })
                }
                true
            },
        ).binder
}

/**
 * One cold-process leg, as an app wires revokt: on the main thread, under [DiskReads], the instance is built (with
 * revokt-okhttp on the class path the default `http` is `OkHttpFetcher` over a new `OkHttpClient()`; [okhttp] false
 * passes `AndroidHttpFetcher()`, the fetcher that default is without revokt-okhttp, since one test APK has one class
 * path), then its default trust manager, its `SSLContext` and an OkHttp client are wired; `start()` runs on a background
 * thread, which warms the certificate sources by building the pre-start snapshot; then, on the main thread again, the
 * same wiring in `STARTED`. The reply carries the violations, the default `http`'s class, this process's pid and any
 * throw.
 */
internal object ColdWiring {
    const val VIOLATIONS = "violations"
    const val HTTP = "http"
    const val PID = "pid"
    const val ERROR = "error"
    const val CONTROL = "control"

    private const val SETTLE_MILLIS = 500L

    fun run(
        context: Context,
        okhttp: Boolean,
        reply: (Bundle) -> Unit,
    ) {
        val main = Handler(Looper.getMainLooper())
        val reads = DiskReads()
        val result = Bundle().apply { putInt(PID, Process.myPid()) }

        fun finish(error: Throwable?) {
            error?.let { result.putString(ERROR, Log.getStackTraceString(it)) }
            // After StrictMode's report of the last main-thread message; then the control, a read of the process's own
            // file under the same probe, which must be reported, or the probe saw nothing.
            main.postDelayed({
                result.putStringArrayList(VIOLATIONS, ArrayList(reads.violations))
                val control = DiskReads()
                control.on { readOwnFile(context) }
                main.postDelayed({
                    result.putInt(CONTROL, control.violations.size)
                    reply(result)
                }, SETTLE_MILLIS)
            }, SETTLE_MILLIS)
        }
        val revokt: Revokt =
            try {
                reads.on {
                    val builder =
                        Revokt
                            .builder()
                            .channel(CrliteChannel.COMPAT)
                            .seed(SeedSource.none())
                            .remoteSettings(unreachable)
                            .storage(AndroidStorage.noBackup(context, "cold"))
                            .enforcement(Enforcement.OBSERVE)
                    if (!okhttp) builder.http(AndroidHttpFetcher())
                    val built = builder.build()
                    result.putString(HTTP, builder.http.javaClass.name)
                    wire(built, okhttp)
                    built
                }
            } catch (e: Throwable) {
                finish(e)
                return
            }
        thread(name = "cold-start") {
            val started = runCatching { revokt.start() }
            main.post {
                val wired = started.mapCatching { reads.on { wire(revokt, okhttp) } }
                thread(name = "cold-close") { revokt.close() }
                finish(wired.exceptionOrNull())
            }
        }
    }

    private fun wire(
        revokt: Revokt,
        okhttp: Boolean,
    ) {
        revokt.trustManager
        revokt.sslContext()
        if (okhttp) OkHttpClient.Builder().revokt(revokt).build()
    }
}
