// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import dev.revokt.JvmStorage
import dev.revokt.NewerLayout
import dev.revokt.OwnershipCheck
import dev.revokt.RevoktStorage

/**
 * The durable stores on Android (spec §3 `AndroidStorage`, §6.5), each a `JvmStorage.directory(…)` under `STRICT`
 * ownership with `onNewerLayout = REBUILD`: one package owns its directory, so a higher `store.version` there can only
 * be a Play rollback to an older binary, which must keep working, and is rebuilt from the seed with
 * `STORE_NEWER_LAYOUT`. The directory is created by `start()`, as `JvmStorage`'s is; give each channel its own name.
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
    ): RevoktStorage =
        JvmStorage.directory(
            context.noBackupFilesDir.toPath().resolve(name),
            OwnershipCheck.STRICT,
            NewerLayout.REBUILD,
        )

    /**
     * The store in the device-protected storage context's `noBackupFilesDir/<name>`, readable before the first unlock:
     * the recommended value for an instance started before unlock (the data is public Mozilla data). Excluded from
     * backup.
     */
    @JvmStatic
    public fun deviceProtected(
        context: Context,
        name: String,
    ): RevoktStorage = noBackup(context.createDeviceProtectedStorageContext(), name)
}
