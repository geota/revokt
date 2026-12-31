// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.store

import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** What a read of `DirectoryStorage` remembers of the directories on a key's path (spec §3; B355, #705). */
class StorageReadLockTest {
    @Test
    fun `data-path (e) a read asks again whether a directory is another store's once the directory has changed`(
        @TempDir dir: Path,
    ) {
        val inner = dir.resolve("s/a")
        val lock = inner.resolve(".lock")
        var now = System.currentTimeMillis()
        val store = DirectoryStorage(dir.resolve("s"), lockless = LocklessDirectories { now })
        store.write("a/k", byteArrayOf(1))
        Assumptions.assumeTrue(Files.readAttributes(inner, BasicFileAttributes::class.java).fileKey() != null)
        val before = Files.getLastModifiedTime(inner)

        // As a second change within the file system's tick would: the directory keeps its time.
        fun hiddenLock() {
            Files.createFile(lock)
            Files.setLastModifiedTime(inner, before)
        }

        // The time is too new to rely on, so each read asks.
        assertContentEquals(byteArrayOf(1), store.read("a/k", 10))
        hiddenLock()
        assertFailsWith<IOException> { store.read("a/k", 10) }
        Files.delete(lock)
        Files.setLastModifiedTime(inner, before)

        // An old time is relied on, by a read alone.
        now += 60_000
        assertContentEquals(byteArrayOf(1), store.read("a/k", 10))
        hiddenLock()
        assertContentEquals(byteArrayOf(1), store.read("a/k", 10))
        assertFailsWith<IOException> { store.write("a/k", byteArrayOf(2)) }
        assertFailsWith<IOException> { store.delete("a/k") }

        // A directory whose time changed is asked again, and so is another one in its place with the same time.
        Files.setLastModifiedTime(inner, FileTime.fromMillis(before.toMillis() + 5_000))
        assertFailsWith<IOException> { store.read("a/k", 10) }
        Files.setLastModifiedTime(inner, before)
        assertContentEquals(byteArrayOf(1), store.read("a/k", 10))
        val other = Files.createDirectory(dir.resolve("other"))
        for (name in listOf("k", ".lock")) Files.write(other.resolve(name), byteArrayOf(3))
        Files.move(inner, dir.resolve("gone"))
        Files.move(other, inner)
        Files.setLastModifiedTime(inner, before)
        assertFailsWith<IOException> { store.read("a/k", 10) }
    }

    /** The rule alone, with file keys of the test's own, so it runs where the file system gives none (Windows). */
    @Test
    fun `an answer is kept for a settled directory with a file key, until the key or the time changes`() {
        val dir = Path.of("a")
        val old = FileTime.fromMillis(0)
        var now = 10_000L
        var held = false
        var asked = 0
        val lockless = LocklessDirectories { now }

        fun ask(
            key: Any?,
            modified: FileTime = old,
        ): Pair<Boolean, Int> {
            asked = 0
            return lockless.holdsLock(dir, key, modified) { held.also { asked++ } } to asked
        }

        // Exactly 10 s old is not settled; no key is never kept.
        repeat(2) { assertEquals(false to 1, ask("key")) }
        now++
        repeat(2) { assertEquals(false to 1, ask(null)) }
        assertEquals(false to 1, ask("key"))
        held = true
        assertEquals(false to 0, ask("key"))

        // Another key, another time and a deleted directory are asked, and a yes is never kept.
        repeat(2) { assertEquals(true to 1, ask("other")) }
        repeat(2) { assertEquals(true to 1, ask("key", FileTime.fromMillis(-1))) }
        lockless.forget(dir)
        repeat(2) { assertEquals(true to 1, ask("key")) }
    }
}
