// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android.work

import android.content.Context
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import dev.revokt.LogLevel
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.Severity
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.android.RevoktAndroid
import dev.revokt.jsse.Revokt
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

/**
 * The periodic sync [RevoktWork.install] enqueues (spec §3, revokt-android-work). WorkManager creates it by this class
 * name, fixed from 0.3, through the `(Context, WorkerParameters)` constructor; apps never create it themselves.
 *
 * Each run takes the instance from the provider registered under the name in its input data, starts a `CREATED` one,
 * and runs the gated sync (spec §5.1 "The due-time gate"): `INSTALLED`, `UNCHANGED`, `SKIPPED` and a sync the gate
 * skipped are a success, `FAILED` a retry. A provider or `start()` that throws is a retry, logged at `WARN`, except a
 * `start()` that cannot succeed at a later run (`SEED_CHANNEL_MISMATCH`, a `validate()` `ERROR`), which, like a closed
 * instance or a name with no provider, fails and cancels the unique work, logged at `ERROR`. Lines go to
 * `RevoktAndroid.logger()`. When WorkManager stops the run, the worker returns at once from its wait on the sync, and the
 * sync completes on the instance's loader.
 */
public class RevoktSyncWorker(
    context: Context,
    params: WorkerParameters,
) : Worker(context, params) {
    /** Completed by [onStopped], so a run waiting for its sync returns. */
    private val stopped = CompletableFuture<Unit>()

    // Every exception from consumer code or the instance is a result here, never a throw out of doWork.
    @Suppress("TooGenericExceptionCaught")
    override fun doWork(): Result {
        val name =
            inputData.getString(RevoktWork.KEY_NAME) ?: run {
                // Only input data that is not install's can lack the name: cancel this work by its id.
                WorkManager.getInstance(applicationContext).cancelWorkById(id)
                return failed("the input data names no instance", null)
            }
        // The check and the cancel run under install's lock: an install racing this run enqueues after the cancel.
        val provider =
            RevoktWork.cancelIfUninstalled(applicationContext, name) ?: return failed(
                "no Revokt.Provider is installed under name=$name: call RevoktWork.install in Application.onCreate, " +
                    "or RevoktWork.uninstall once to stop this work",
                null,
            )
        val revokt =
            try {
                provider.revokt()
            } catch (e: Exception) {
                logger.log(LogLevel.WARN, "sync worker: Revokt.Provider threw for name=$name; retrying", e)
                return Result.retry()
            }
        if (revokt.closed()) return closed(name)
        if (revokt.state.value.lifecycle == RevoktLifecycle.CREATED) {
            // Idempotent and under the factory lock: a start() racing the app's own waits for it (spec §5.1).
            try {
                revokt.start()
            } catch (e: Exception) {
                return startFailed(name, revokt, e)
            }
        }
        return sync(name, revokt)
    }

    /** The gated sync and its outcome mapping (spec §3); it returns as soon as [onStopped] is called. */
    private fun sync(
        name: String,
        revokt: Revokt,
    ): Result {
        val future =
            try {
                revokt.syncIfDue()
            } catch (e: IllegalStateException) {
                // Only CLOSED can be met here, a close() since the checks above.
                if (revokt.closed() || e.closedFailure()) return closed(name)
                logger.log(LogLevel.WARN, "sync worker: the sync threw for name=$name; retrying", e)
                return Result.retry()
            }
        val result: SyncResult? =
            try {
                CompletableFuture.anyOf(future, stopped).get()
                // Stopped: WorkManager ignores the result, and the sync completes on the loader (spec §3).
                if (!future.isDone) return Result.retry()
                future.get()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return Result.retry()
            } catch (e: ExecutionException) {
                val cause = e.cause ?: e
                if (revokt.closed() || cause.closedFailure()) return closed(name)
                logger.log(LogLevel.WARN, "sync worker: the sync failed for name=$name; retrying", cause)
                return Result.retry()
            }
        return when (result?.outcome) {
            // Null: the due-time gate skipped the sync (spec §5.1).
            null, SyncOutcome.INSTALLED, SyncOutcome.UNCHANGED, SyncOutcome.SKIPPED -> Result.success()

            SyncOutcome.FAILED -> Result.retry()
        }
    }

    /**
     * A `start()` that threw [e]: a failure that cancels the work when no later run can start the instance (it was
     * closed, its seed is for another channel, or its configuration has a `validate()` `ERROR`), else a retry.
     */
    private fun startFailed(
        name: String,
        revokt: Revokt,
        e: Exception,
    ): Result {
        if (revokt.closed() || e.closedFailure()) return closed(name)
        if (e.channelMismatch() || revokt.invalid()) {
            return cancel(name, "start() cannot succeed for name=$name at a later run", e)
        }
        logger.log(LogLevel.WARN, "sync worker: start() threw for name=$name; retrying", e)
        return Result.retry()
    }

    private fun closed(name: String): Result =
        cancel(name, "the instance for name=$name is closed and can never start: supply a fresh one at install", null)

    /** Cancels the unique work for [name] and fails the run, logging [message] at `ERROR`. */
    private fun cancel(
        name: String,
        message: String,
        cause: Throwable?,
    ): Result {
        WorkManager.getInstance(applicationContext).cancelUniqueWork(RevoktWork.uniqueWorkName(name))
        return failed(message, cause)
    }

    /** Fails a run whose work was cancelled, logging [message] at `ERROR`. */
    private fun failed(
        message: String,
        cause: Throwable?,
    ): Result {
        logger.log(LogLevel.ERROR, "sync worker: $message; cancelling the work", cause)
        return Result.failure()
    }

    override fun onStopped() {
        stopped.complete(Unit)
    }
}

private val logger = RevoktAndroid.logger()

/** The `IllegalStateException` message prefix of a seed for another channel (the runtime names the code). */
private val CHANNEL_MISMATCH = "${WarningCode.SEED_CHANNEL_MISMATCH}:"

/** How deep [channelMismatch] looks into a cause chain. */
private const val MAX_CAUSES = 8

private fun Revokt.closed(): Boolean = state.value.lifecycle == RevoktLifecycle.CLOSED

/**
 * Whether the configuration has a `validate()` `ERROR` under its enforcement, which `start()` throws; a `validate()`
 * that throws counts as none, so the run is retried.
 */
private fun Revokt.invalid(): Boolean =
    runCatching { validate(state.value.enforcement).any { it.severity == Severity.ERROR } }.getOrDefault(false)

/** This and its causes, up to [MAX_CAUSES]: a second `start()` that waited on the first carries its throwable. */
private fun Throwable.chain(): Sequence<Throwable> = generateSequence(this) { it.cause }.take(MAX_CAUSES)

/** Whether this, or a cause, is a seed for another channel. */
private fun Throwable.channelMismatch(): Boolean =
    chain().any { it is IllegalStateException && it.message?.startsWith(CHANNEL_MISMATCH) == true }

/**
 * Whether this, or a cause, is the `IllegalStateException("closed")` that `close()` fails a pending call or a decoding
 * `start()` with, or the `closed: …` one a call after it throws (spec §4). `close()` publishes `CLOSED` on `state`
 * last, after those, so the state alone can still read `STARTED` here.
 */
private fun Throwable.closedFailure(): Boolean =
    chain().any { it is IllegalStateException && (it.message == "closed" || it.message?.startsWith("closed:") == true) }
