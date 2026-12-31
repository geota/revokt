// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.store

import java.nio.file.Path
import java.nio.file.attribute.FileTime
import java.util.concurrent.ConcurrentHashMap

/**
 * The directories [DirectoryStorage.read] found without a `.lock`, each with the file key and the modification time it had
 * (spec §3; B355). A read asks about the same few directories for every blob of a start.
 *
 * A `.lock` created in a directory changes its modification time, so one seen without a `.lock` still has none while its
 * file key and that time are the same. The answer is kept only once the time is [SETTLED_MILLIS] old: within the file
 * system's clock tick a second change could leave the time as it is. Without a file key (Windows) every read asks.
 */
internal class LocklessDirectories(
    private val wallMillis: () -> Long = System::currentTimeMillis,
) {
    private val seen = ConcurrentHashMap<Path, Pair<Any, FileTime>>()

    /** Whether [dir] holds a `.lock`: [ask]'s answer, or no without asking. [fileKey] and [modified] were read just before. */
    fun holdsLock(
        dir: Path,
        fileKey: Any?,
        modified: FileTime,
        ask: () -> Boolean,
    ): Boolean {
        if (fileKey == null) return ask()
        val now = fileKey to modified
        if (seen[dir] == now) return false
        val held = ask()
        if (!held && wallMillis() - modified.toMillis() > SETTLED_MILLIS) seen[dir] = now
        return held
    }

    /** Drops [dir], which was deleted. */
    fun forget(dir: Path) {
        seen.remove(dir)
    }

    private companion object {
        /** Far longer than any file system's clock tick (2 s on FAT). */
        const val SETTLED_MILLIS: Long = 10_000
    }
}
