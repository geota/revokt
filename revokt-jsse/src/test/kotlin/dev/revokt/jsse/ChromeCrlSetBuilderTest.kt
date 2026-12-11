// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.ChromeCrlSet
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The binding half of `ChromeCrlSetBuilderTest` (crlset.md "Opt-in", test-plan "M2 CRLSet rows"): no preset and no
 * default configuration names a CRLSet source; `sources { crlSet(…) }`, `crlSet(…)`, `limits { maxCrxBytes }` and
 * `maxCrxBytes(…)`; the `updateUrl` R source-URL rule; and the V codes the source joins.
 */
class ChromeCrlSetBuilderTest {
    private fun refused(
        expected: String,
        builder: Revokt.Builder,
    ) {
        val e = assertFailsWith<IllegalArgumentException> { builder.build() }
        assertTrue(expected in e.message.orEmpty(), "\"$expected\" not in: ${e.message}")
    }

    @Test
    fun `no preset and no default configuration names a CRLSet source`() {
        val config = bare().build().config
        assertNull(config.crlSet)
        assertFalse(config.hasFetchingSource(Dataset.CRLSET))
        assertEquals(RevoktLimits.MAX_CRX_BYTES, config.maxCrxBytes)
        for (preset in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            assertFalse(Dataset.CRLSET in preset.requiredDatasets, "$preset")
            assertNull(preset.staleness(Dataset.CRLSET), "$preset")
        }
        assertFalse(
            bare()
                .build()
                .config.runtime.polls,
        )
    }

    @Test
    fun `crlSet opts in, from the DSL or the Java setter, a later call replacing an earlier one`() {
        val dsl =
            bare()
                .sources { crlSet(ChromeCrlSet.FULL) }
                .limits { maxCrxBytes = 64L shl 20 }
                .build()
                .config
        assertEquals(ChromeCrlSet.FULL, dsl.crlSet)
        assertEquals(64L shl 20, dsl.maxCrxBytes)
        assertTrue(dsl.hasFetchingSource(Dataset.CRLSET))
        assertFalse(dsl.hasFetchingSource(Dataset.ONECRL))
        assertTrue(dsl.runtime.polls, "the CRLSet alone is a fetching source")
        val java =
            bare()
                .crlSet(ChromeCrlSet.FULL)
                .crlSet(ChromeCrlSet.ANDROID_LOW_MEMORY)
                .maxCrxBytes(RevoktLimits.MAX_CRX_BYTES)
                .build()
                .config
        assertEquals(ChromeCrlSet.ANDROID_LOW_MEMORY, java.crlSet)
    }

    @Test
    fun `maxCrxBytes below MAX_CRX_BYTES throws`() {
        refused("maxCrxBytes", bare().maxCrxBytes(RevoktLimits.MAX_CRX_BYTES - 1))
    }

    @Test
    fun `updateUrl follows the R source-URL rule`() {
        for (url in listOf("https://clients2.google.com/service/update2/crx", "https://mirror.example:8443/crx")) {
            val source =
                ChromeCrlSet.FULL
                    .newBuilder()
                    .updateUrl(url)
                    .build()
            assertEquals(
                url,
                bare()
                    .crlSet(source)
                    .build()
                    .config.crlSet
                    ?.updateUrl,
            )
        }
        for (url in listOf(
            "http://clients2.google.com/service/update2/crx",
            "https://user@clients2.google.com/crx",
            "https://clients2.google.com/crx?x=1",
            "https://clients2.google.com/crx#f",
            "https://clients2.google.com:0/crx",
            "/crx",
        )) {
            refused(
                "crlSet.updateUrl",
                bare().crlSet(
                    ChromeCrlSet.FULL
                        .newBuilder()
                        .updateUrl(url)
                        .build(),
                ),
            )
        }
    }

    @Test
    fun `a required CRLSET has a fetching source and no local one`() {
        val config = bare().crlSet(ChromeCrlSet.FULL).build().config
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(setOf(Dataset.CRLSET))
                .build()
        val codes = validateConfiguration(config, policy, Enforcement.ENFORCE, null).map { it.code to it.dataset }
        // No CRLSet seed: NO_DATA rejects until the first install (crlset.md "Expiry, freshness and NO_DATA").
        assertTrue(DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA to Dataset.CRLSET in codes, "$codes")
        assertTrue(DiagnosticCode.IN_MEMORY_STORE_WITH_FETCHING_SOURCE to null in codes, "$codes")
        assertFalse(
            codes.any { it.first == DiagnosticCode.NO_FETCHING_SOURCE && it.second == Dataset.CRLSET },
            "$codes",
        )
    }
}
