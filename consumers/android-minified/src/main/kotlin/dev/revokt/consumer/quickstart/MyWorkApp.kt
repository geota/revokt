// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// The README's WorkManager lines (#395), compiled beside MyApp and never registered in the manifest. The regions are
// the README's blocks, line for line; .github/scripts/test_readme_snippets.py fails when they differ.
package dev.revokt.consumer.quickstart

import android.app.Application
import androidx.work.WorkManager
import dev.revokt.SeedSource
import dev.revokt.android.work.RevoktWork
import dev.revokt.jsse.Revokt

class MyWorkApp :
    Application(),
    Revokt.Provider {
    private lateinit var revokt: Revokt

    override fun onCreate() {
        super.onCreate()
        revokt = Revokt { sources { seed(SeedSource.none()) } }
        // region android-work
        // In onCreate, instead of RevoktAndroid.observeLifecycle(this): the same observer, and a sync every 6 h.
        RevoktWork.install(this, this)
        // endregion android-work
    }

    override fun revokt(): Revokt = revokt

    /** The release that keeps revokt but drops the worker, or the last one before revokt-android-work goes. */
    fun dropTheWorker() {
        // region android-work-uninstall
        RevoktWork.uninstall(this) // cancels dev.revokt.sync.default and removes the observer
        // endregion android-work-uninstall
    }

    /** A release built without revokt-android-work, whose earlier releases installed the worker. */
    fun afterRemovingTheLibrary() {
        // region android-work-cancel
        WorkManager.getInstance(this).cancelUniqueWork("dev.revokt.sync.default")
        // endregion android-work-cancel
    }
}
