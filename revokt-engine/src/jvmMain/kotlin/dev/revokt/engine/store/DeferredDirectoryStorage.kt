// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.store

import dev.revokt.NewerLayout
import dev.revokt.OwnershipCheck
import dev.revokt.RevoktInternalApi
import java.nio.file.Path

/**
 * A [DirectoryStorage] whose directory is resolved at first use: [dir] runs once, at the first member call, which is
 * `start()`'s store step ([identity]), never at construction (revokt-android's `AndroidStorage`, whose directory lookup
 * touches the disk, spec §3). Until [dir] has returned, every member resolves it again, so a lookup that throws fails
 * that call (in the store step, `STORE_UNREADABLE`) and nothing is cached. Every other behaviour is [DirectoryStorage]'s
 * over the resolved directory, [ownership] and [onNewerLayout] included.
 */
internal class DeferredDirectoryStorage(
    private val dir: () -> Path,
    val ownership: OwnershipCheck,
    val onNewerLayout: NewerLayout,
) : StorageBackend {
    @Volatile private var resolved: DirectoryStorage? = null

    private fun storage(): DirectoryStorage =
        resolved ?: synchronized(this) {
            resolved ?: DirectoryStorage(dir(), ownership, onNewerLayout).also { resolved = it }
        }

    override fun read(name: String): ByteArray? = storage().read(name)

    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        storage().write(name, bytes)
    }

    override fun delete(name: String) {
        storage().delete(name)
    }

    override fun names(): Set<String> = storage().names()

    override fun isEmpty(): Boolean = storage().isEmpty()

    override fun identity(): Any = storage().identity()

    override fun lock(): AutoCloseable = storage().lock()

    override fun toString(): String = resolved?.toString() ?: "DeferredDirectoryStorage(unresolved)"
}
