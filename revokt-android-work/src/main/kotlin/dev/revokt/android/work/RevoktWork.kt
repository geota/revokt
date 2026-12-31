// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android.work

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.WorkManager
import androidx.work.WorkRequest
import dev.revokt.RevoktInternalApi
import dev.revokt.android.RevoktAndroid
import dev.revokt.jsse.Revokt
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * WorkManager's periodic sync (spec §3, revokt-android-work): [install] registers a [Revokt.Provider] by name and
 * enqueues one periodic [RevoktSyncWorker] for it, and [uninstall] undoes both. Call [install] in
 * `Application.onCreate`, so the provider is registered before WorkManager runs the worker in a new process.
 */
public object RevoktWork {
    /** The unique work name's prefix; the name follows it. Fixed from 0.3: WorkManager persists it (spec §3). */
    internal const val WORK_NAME_PREFIX: String = "dev.revokt.sync."

    /** The input data key that carries the name to the worker. Fixed from 0.3: WorkManager persists the input data. */
    internal const val KEY_NAME: String = "dev.revokt.sync.name"

    /** The period and the flex of the periodic request (spec §3). */
    private const val PERIOD_HOURS = 6L
    private const val FLEX_HOURS = 1L

    /**
     * One [install] call's provider. Compared by identity: an app may install the same [provider] again once it supplies
     * a fresh instance.
     */
    internal class Installed(
        val provider: Revokt.Provider,
    )

    private val providers = ConcurrentHashMap<String, Installed>()

    /** The lifecycle observer each [install] registered, by name; guarded by [lock], as are the enqueue and cancel. */
    private val observers = HashMap<String, Any>()
    private val lock = Any()

    /**
     * Syncs the instance [provider] supplies every 6 h with a 1 h flex while the device is connected (spec §3):
     * registers [provider] under [name] and enqueues the unique periodic work `dev.revokt.sync.<name>`, replacing the
     * request a previous [install] under [name] enqueued (`ExistingPeriodicWorkPolicy.UPDATE`, so a library upgrade can
     * change it). Where AndroidX Lifecycle's `ProcessLifecycleOwner` resolves, it also registers the §5.2 lifecycle
     * observer over [provider], as `RevoktAndroid.syncOnForeground` does, replacing the one a previous [install] under
     * [name] registered; [uninstall] removes it.
     *
     * The worker calls [provider] on its own thread at each run and starts a `CREATED` instance itself. [provider] must
     * return the same instance on every call, the app's one per store (spec §4 `Revokt.Provider`): a new instance per
     * call fails to start on a persistent store, which one started instance already holds, and on `inMemory()` starts
     * one more instance and loader thread at every run, none of them closed.
     *
     * Every automatic sync shares one due-time gate (spec §5.1): a run within 5 h of the last successful sync fetches
     * nothing, so this adds no polls to the instance's own schedule.
     */
    @JvmStatic
    @JvmOverloads
    public fun install(
        context: Context,
        provider: Revokt.Provider,
        name: String = "default",
    ) {
        val request =
            PeriodicWorkRequest
                .Builder(RevoktSyncWorker::class.java, PERIOD_HOURS, TimeUnit.HOURS, FLEX_HOURS, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .setBackoffCriteria(
                    BackoffPolicy.EXPONENTIAL,
                    WorkRequest.DEFAULT_BACKOFF_DELAY_MILLIS,
                    TimeUnit.MILLISECONDS,
                ).setInputData(Data.Builder().putString(KEY_NAME, name).build())
                .build()
        val workManager = WorkManager.getInstance(context)
        synchronized(lock) {
            // Registered before the enqueue, so a worker that runs at once finds it.
            providers[name] = Installed(provider)
            observers.remove(name)?.let(RevoktAndroid::unregisterObserver)
            RevoktAndroid.registerObserver(provider)?.let { observers[name] = it }
            workManager.enqueueUniquePeriodicWork(uniqueWorkName(name), ExistingPeriodicWorkPolicy.UPDATE, request)
        }
    }

    /**
     * Cancels the unique work `dev.revokt.sync.<name>`, removes the provider registered under [name] and the lifecycle
     * observer [install] registered for it (spec §3). An app that drops revokt must call it once: WorkManager keeps the
     * worker's class name and would otherwise try to instantiate the missing class every period.
     */
    @JvmStatic
    @JvmOverloads
    public fun uninstall(
        context: Context,
        name: String = "default",
    ) {
        val workManager = WorkManager.getInstance(context)
        synchronized(lock) {
            workManager.cancelUniqueWork(uniqueWorkName(name))
            providers.remove(name)
            observers.remove(name)?.let(RevoktAndroid::unregisterObserver)
        }
    }

    /** The provider [install] registered under [name], or null. */
    internal fun provider(name: String): Revokt.Provider? = providers[name]?.provider

    /**
     * The latest [install] under [name]; when there is none, cancels the unique work `dev.revokt.sync.<name>` and
     * returns null. Under [install]'s lock, so an [install] racing a worker run with no provider enqueues after this
     * cancel, never before it: WorkManager runs its operations in the order they were enqueued.
     */
    internal fun cancelIfUninstalled(
        context: Context,
        name: String,
    ): Installed? {
        val workManager = WorkManager.getInstance(context)
        synchronized(lock) {
            providers[name]?.let { return it }
            workManager.cancelUniqueWork(uniqueWorkName(name))
            return null
        }
    }

    /**
     * Cancels the unique work `dev.revokt.sync.<name>` for a run that took its instance from [installed], and returns
     * true; when another [install] under [name] has replaced it, cancels nothing and returns false. Under [install]'s
     * lock, for [cancelIfUninstalled]'s reason.
     */
    internal fun cancelUnlessReplaced(
        context: Context,
        name: String,
        installed: Installed,
    ): Boolean {
        val workManager = WorkManager.getInstance(context)
        synchronized(lock) {
            val current = providers[name]
            if (current != null && current !== installed) return false
            workManager.cancelUniqueWork(uniqueWorkName(name))
            return true
        }
    }

    /** The unique work name for [name] (spec §3). */
    internal fun uniqueWorkName(name: String): String = WORK_NAME_PREFIX + name
}
