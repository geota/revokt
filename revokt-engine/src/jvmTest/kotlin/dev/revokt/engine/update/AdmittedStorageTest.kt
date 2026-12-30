// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.engine.store.InMemoryStorage
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * `resetStoredData()`'s OneCRL store ([AdmittedStorage]): every write and delete admits immediately before the call, and
 * once refused writes nothing; reads pass through.
 */
class AdmittedStorageTest {
    @Test
    fun `an admitted write and delete reach the store, a refused one throws and changes nothing`() {
        val inner = InMemoryStorage()
        var admit = true
        val storage = AdmittedStorage(inner) { admit }
        storage.write("a", byteArrayOf(1))
        assertContentEquals(byteArrayOf(1), storage.read("a"))
        storage.write("b", byteArrayOf(2))
        storage.delete("b")
        assertNull(inner.read("b"))
        admit = false
        assertFailsWith<InstallCancelled> { storage.write("a", byteArrayOf(9)) }
        assertFailsWith<InstallCancelled> { storage.delete("a") }
        assertContentEquals(byteArrayOf(1), inner.read("a"), "nothing changed once refused")
        assertEquals(setOf("a"), storage.names())
    }
}
