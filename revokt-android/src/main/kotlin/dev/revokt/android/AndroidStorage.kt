// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.content.Context
import dev.revokt.JvmStorage
import dev.revokt.NewerLayout
import dev.revokt.OwnershipCheck
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktStorage

/**
 * The durable stores on Android (spec §3 `AndroidStorage`, §6.5), each a `JvmStorage.directory(…)` under `STRICT`
 * ownership with `onNewerLayout = REBUILD`: one package owns its directory, so a higher `store.version` there can only
 * be a Play rollback to an older binary, which must keep working, and is rebuilt from the seed with
 * `STORE_NEWER_LAYOUT`. Give each channel its own name: one path segment, else [IllegalArgumentException].
 *
 * A factory touches no disk: it keeps the application `Context`, and the directory lookup (`noBackupFilesDir`, which
 * stats and on first use creates the directory) runs at the store's first use, `start()`'s store step, which reads the
 * disk anyway (spec §5.1), so wiring on the main thread under `StrictMode` reads nothing. A lookup that throws there is
 * `STORE_UNREADABLE`, and the instance runs on `inMemory()` until its process restarts.
 */
public object AndroidStorage {
    /**
     * The store in `context.noBackupFilesDir/<name>`: credential-encrypted storage, so unavailable before the first
     * unlock. An instance started from a direct-boot-aware component before then gets `STORE_UNREADABLE` and runs on
     * `inMemory()` until its process restarts; use [deviceProtected] there. Excluded from backup.
     */
    @JvmStatic
    public fun noBackup(
        context: Context,
        name: String,
    ): RevoktStorage {
        requireName(name)
        val app = context.applicationContext ?: context
        return JvmStorage.deferred(
            { app.noBackupFilesDir.toPath().resolve(name) },
            OwnershipCheck.STRICT,
            NewerLayout.REBUILD,
        )
    }

    /**
     * The store in the device-protected storage context's `noBackupFilesDir/<name>`, readable before the first unlock:
     * the recommended value for an instance started before unlock (the data is public Mozilla data). Excluded from
     * backup.
     */
    @JvmStatic
    public fun deviceProtected(
        context: Context,
        name: String,
    ): RevoktStorage {
        requireName(name)
        val app = context.applicationContext ?: context
        return JvmStorage.deferred(
            {
                app
                    .createDeviceProtectedStorageContext()
                    .noBackupFilesDir
                    .toPath()
                    .resolve(name)
            },
            OwnershipCheck.STRICT,
            NewerLayout.REBUILD,
        )
    }

    /**
     * [name] is one non-empty path segment: no `/`, no `.` or `..`, so the store stays a child of its base directory
     * (fail closed); anything else throws [IllegalArgumentException], whose message does not repeat the name.
     */
    private fun requireName(name: String) {
        require(name.isNotEmpty() && '/' !in name && name != "." && name != "..") {
            "AndroidStorage name must be one non-empty path segment, without '/', and not \".\" or \"..\""
        }
    }
}
