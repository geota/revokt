// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The README's Android quickstart (#395), compiled with the app on its project dependencies (lint NewApi fatal at minSdk
// 28) and never registered in the manifest, so R8 drops it from the minified build MinifiedConsumerTest runs. The region
// is the README's block, line for line; .github/scripts/test_readme_snippets.py fails when they differ.
package dev.revokt.consumer.quickstart

// region android
import android.app.Application
import dev.revokt.CrliteChannel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SeedSource
import dev.revokt.android.AndroidStorage
import dev.revokt.android.RevoktAndroid
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import okhttp3.OkHttpClient

class MyApp :
    Application(),
    Revokt.Provider {
    private lateinit var revokt: Revokt
    lateinit var client: OkHttpClient
        private set

    override fun onCreate() {
        super.onCreate()
        // Building and wiring touch no disk, so both are fine on the main thread.
        revokt =
            Revokt {
                channel = CrliteChannel.COMPAT // the smaller channel, the one Firefox for Android uses
                storage = AndroidStorage.noBackup(this@MyApp, "revokt-compat")
                sources {
                    remoteSettings(MozillaRemoteSettings.DEFAULT) // Mozilla's signed feed
                    seed(SeedSource.bundled()) // the default: the seed jar, for the first launch
                }
            }
        client = OkHttpClient.Builder().revokt(revokt).build() // .revokt(...) last on the builder
        // start() reads the disk, so it never runs here: at each foreground the observer starts the instance on its
        // own thread, then syncs when one is due. It needs androidx.lifecycle:lifecycle-process. To start it before the
        // first foreground, call revokt.startAsync(), which runs start() on a thread of its own and returns at once.
        RevoktAndroid.observeLifecycle(this)
    }

    // The app's one instance, for the observer and the WorkManager worker.
    override fun revokt(): Revokt = revokt
}
// endregion android
