// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.store

/**
 * `resetStoredData()`'s delete (spec §4): every key [StorageBackend.names] lists but `store.version`, which therefore stays,
 * so the store is still a revokt store of this layout; `.lock` is never listed, and the backend refuses it. Each
 * dataset's pointer goes first, then the generation files, then the blobs, then the rest (`updater.json` among them), so
 * a crash part-way leaves no pointer naming a file that is gone and no generation file naming a blob that is gone (the
 * order prune deletes in, §6.5). The first delete that throws stops the delete and propagates; nothing is restored.
 */
internal object StoreReset {
    fun deleteAll(storage: StorageBackend) {
        val keys = storage.names().filter { it != StoreKeys.VERSION }
        for (key in keys.sortedWith(compareBy(::rank, { it }))) storage.delete(key)
    }

    /** A key's place in the delete order: pointers, generation files, blobs, then anything else. */
    private fun rank(key: String): Int =
        when {
            key.endsWith("/$CURRENT") -> 0
            "/$GENERATIONS/" in key -> 1
            "/$BLOBS/" in key -> 2
            else -> 3
        }

    private const val CURRENT = "current"
    private const val GENERATIONS = "generations"
    private const val BLOBS = "blobs"
}
