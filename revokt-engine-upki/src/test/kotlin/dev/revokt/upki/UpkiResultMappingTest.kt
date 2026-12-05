// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.CrliteQueryResult
import dev.revokt.RevoktInternalApi
import dev.revokt.upki.UpkiFixtures.generation
import dev.revokt.upki.UpkiFixtures.query
import dev.revokt.upki.UpkiFixtures.sct
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals

/** test-plan.md §9.3's fixed result-mapping table, row by row, through the engine over a stub shim (#132). */
class UpkiResultMappingTest {
    @TempDir lateinit var work: Path

    private val shims = mutableListOf<StubShim>()

    private fun stub(): StubShim = StubShim().also { shims += it }

    @AfterEach
    fun noShimMisuse() = shims.forEach { it.assertNoViolations() }

    /** The live engine's answer when the shim answers [code]. */
    private fun answer(code: Int): CrliteQueryResult = answer { code }

    private fun answer(shimAnswer: (StubShim.Check) -> Int): CrliteQueryResult {
        val shim = stub().apply { answer = shimAnswer }
        return UpkiRevocationEngine(shim, work, 1_000).use { engine ->
            engine.activate(engine.prepare(generation()))
            engine.query(query(sct(1, 1_500))).also { assertEquals(1, shim.checks.size) }
        }
    }

    @Test
    fun `the name is upki`() {
        UpkiRevocationEngine(stub(), work, 1_000).use { assertEquals("upki", it.name) }
    }

    @Test
    fun `UPKI_REVOCATION_NOT_REVOKED and _REVOKED are NOT_REVOKED and REVOKED`() {
        assertEquals(CrliteQueryResult.NOT_REVOKED, answer(3))
        assertEquals(CrliteQueryResult.REVOKED, answer(2))
    }

    @Test
    fun `UPKI_REVOCATION_NOT_COVERED is NOT_COVERED`() {
        assertEquals(CrliteQueryResult.NOT_COVERED, answer(1))
    }

    @Test
    fun `UPKI_ERR_REVOCATION_NO_DATA, 76, is NO_DATA`() {
        assertEquals(CrliteQueryResult.NO_DATA, answer(76))
    }

    @Test
    fun `UPKI_ERR_PANICKED, a panic caught by the shim, is ENGINE_ERROR`() {
        assertEquals(CrliteQueryResult.ENGINE_ERROR, answer(19))
    }

    @Test
    fun `every other code, UPKI_OK included, is ENGINE_ERROR`() {
        // Every other upki_result code of upki v1.0.1 ffi.rs, and values outside it.
        val others = listOf(0, 16, 17, 18) + (32..36) + (64..75) + listOf(4, 15, 77, -1, Int.MIN_VALUE, Int.MAX_VALUE)
        for (code in others) assertEquals(CrliteQueryResult.ENGINE_ERROR, answer(code), "code $code")
        for (code in -1..300) {
            val expected =
                when (code) {
                    1 -> CrliteQueryResult.NOT_COVERED
                    2 -> CrliteQueryResult.REVOKED
                    3 -> CrliteQueryResult.NOT_REVOKED
                    76 -> CrliteQueryResult.NO_DATA
                    else -> CrliteQueryResult.ENGINE_ERROR
                }
            assertEquals(expected, UpkiRevocationEngine.toCrlite(code), "code $code")
        }
    }

    @Test
    fun `a throw from the native call is ENGINE_ERROR, never a throw`() {
        assertEquals(CrliteQueryResult.ENGINE_ERROR, answer { throw IllegalStateException("forced") })
        assertEquals(
            CrliteQueryResult.ENGINE_ERROR,
            answer { throw java.lang.invoke.WrongMethodTypeException("forced") },
        )
    }

    @Test
    fun `the prepared generation maps by the same table`() {
        val shim = stub()
        UpkiRevocationEngine(shim, work, 1_000).use { engine ->
            engine.prepare(generation()).use { prepared ->
                for ((code, expected) in listOf(
                    1 to CrliteQueryResult.NOT_COVERED,
                    2 to CrliteQueryResult.REVOKED,
                    3 to CrliteQueryResult.NOT_REVOKED,
                    76 to CrliteQueryResult.NO_DATA,
                    19 to CrliteQueryResult.ENGINE_ERROR,
                    0 to CrliteQueryResult.ENGINE_ERROR,
                )) {
                    shim.answer = { code }
                    assertEquals(expected, prepared.query(query(sct(1, 1_500))), "code $code")
                }
            }
        }
    }
}
