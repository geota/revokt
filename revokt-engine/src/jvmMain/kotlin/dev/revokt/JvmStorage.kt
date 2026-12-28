// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.store.DeferredDirectoryStorage
import dev.revokt.engine.store.DirectoryStorage
import java.nio.file.Path

/** The JVM's durable storage (spec §3), as `JvmSeedSource` is for seeds. */
public object JvmStorage {
    /**
     * The durable store in directory [dir], which `start()` creates rwx------ when absent; this call does no I/O. Give
     * each process and channel its own dedicated directory, never a volume's mount point, and never one shared across
     * hosts. Where one process loads several copies of revokt, as a server does whose applications each bundle it, give
     * each copy its own too: the copies cannot see each other's lock, and on POSIX one that finds it taken drops it, so
     * another process could then write the same store.
     *
     * On POSIX [dir] and every directory under it must be owned by the process's uid and pass [ownership]'s mode rule.
     * If they do not, or another process holds the store's lock, or the directory is not empty and not a revokt store,
     * `start()` logs a warning (`STORE_UNREADABLE`, `STORE_LOCKED`) and the instance runs in memory for the life of the
     * process, without retrying. A store written by a newer revokt gets [onNewerLayout].
     */
    @JvmStatic
    @JvmOverloads
    public fun directory(
        dir: Path,
        ownership: OwnershipCheck = OwnershipCheck.STRICT,
        onNewerLayout: NewerLayout = NewerLayout.IN_MEMORY,
    ): RevoktStorage = BackedStorage(DirectoryStorage(dir, ownership, onNewerLayout), isInMemory = false)

    /**
     * [directory] over the directory [dir] returns, which runs at the store's first use, `start()`'s store step, never
     * here: for a binding whose directory lookup touches the disk (revokt-android's `AndroidStorage`, spec §3), so the
     * factory does no I/O on the caller's thread. A [dir] that throws is `STORE_UNREADABLE` at that `start()`.
     */
    @RevoktInternalApi
    @JvmStatic
    public fun deferred(
        dir: () -> Path,
        ownership: OwnershipCheck,
        onNewerLayout: NewerLayout,
    ): RevoktStorage = BackedStorage(DeferredDirectoryStorage(dir, ownership, onNewerLayout), isInMemory = false)
}
