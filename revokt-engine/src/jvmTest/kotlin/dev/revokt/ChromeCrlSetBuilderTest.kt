// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import okio.ByteString.Companion.decodeHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * `ChromeCrlSet` as crlset.md "Opt-in" declares it, the engine half of `ChromeCrlSetBuilderTest` (test-plan "M2 CRLSet
 * rows"): the two presets, which differ only in the cohort `newBuilder()` keeps, the defaults, and `build()`'s checks
 * on the allowed domains and the pins. The `updateUrl` R rule is `Revokt.Builder.build()`'s.
 */
class ChromeCrlSetBuilderTest {
    private val crlSetPin = "75daf8cb77684033654c97e5c51bcd817b1eeb112ce1a4338cf5725eedb84397".decodeHex()
    private val publisherPin = "61f7f2a6bfcf74cd0bc1fe2497cc9b04254c658f79f2145392867ea8366367cf".decodeHex()

    @Test
    fun `FULL carries the crlset md defaults`() {
        val full = ChromeCrlSet.FULL
        assertEquals("https://clients2.google.com/service/update2/crx", full.updateUrl)
        assertEquals(setOf("google.com", "gvt1.com"), full.allowedDomains)
        assertEquals(crlSetPin, full.crlSetKeySha256)
        assertEquals(publisherPin, full.publisherKeySha256)
        assertEquals("revokt", full.userAgent)
        assertEquals("chrome-crlset", full.sourceId)
        assertEquals(ChromeCrlSet.Cohort.FULL, full.cohort)
        // The CRLSet component's id, Chromium's a-p encoding of the pin's first 16 bytes.
        assertEquals("hfnkpimlhhgieaddgfemjhofmfblmnib", full.appId)
    }

    @Test
    fun `FULL and ANDROID_LOW_MEMORY differ only in the cohort, which newBuilder keeps`() {
        val full = ChromeCrlSet.FULL
        val low = ChromeCrlSet.ANDROID_LOW_MEMORY
        assertNotEquals(full, low)
        assertEquals(ChromeCrlSet.Cohort.ANDROID_LOW_MEMORY, low.cohort)
        assertEquals("force_full", full.cohort.tag)
        assertEquals(null, low.cohort.tag)
        assertEquals("full", full.cohort.segment)
        assertEquals("android-low-memory", low.cohort.segment)
        val fields = { s: ChromeCrlSet ->
            listOf(s.updateUrl, s.allowedDomains, s.crlSetKeySha256, s.publisherKeySha256, s.userAgent, s.sourceId)
        }
        assertEquals(fields(full), fields(low))
        // newBuilder() keeps every value, the cohort included, so a rebuilt preset equals it.
        assertEquals(full, full.newBuilder().build())
        assertEquals(low, low.newBuilder().build())
        assertEquals(full.hashCode(), full.newBuilder().build().hashCode())
        val mirror =
            low
                .newBuilder()
                .sourceId("mirror")
                .userAgent("ua")
                .build()
        assertEquals(ChromeCrlSet.Cohort.ANDROID_LOW_MEMORY, mirror.cohort)
        assertEquals("mirror", mirror.sourceId)
        assertEquals("ua", mirror.userAgent)
    }

    @Test
    fun `the pins are copied and compared by content`() {
        val pin = ByteArray(32) { it.toByte() }
        val built = ChromeCrlSet.FULL.newBuilder().crlSetKeySha256(pin)
        pin[0] = 99
        assertEquals(0, built.build().crlSetKeySha256[0].toInt())
        assertEquals(
            built.build(),
            ChromeCrlSet.FULL
                .newBuilder()
                .crlSetKeySha256(ByteArray(32) { it.toByte() })
                .build(),
        )
        // The app id follows the configured CRLSet pin: nibbles 0, 0, 0, 1, 0, 2, ...
        assertTrue(built.build().appId.startsWith("aaabac"), built.build().appId)
    }

    @Test
    fun `equal pins throw from build, since one proof would satisfy both required keys`() {
        val e =
            assertFailsWith<IllegalArgumentException> {
                ChromeCrlSet.FULL
                    .newBuilder()
                    .publisherKeySha256(crlSetPin.toByteArray())
                    .build()
            }
        assertTrue("publisherKeySha256" in e.message.orEmpty(), e.message)
    }

    @Test
    fun `a pin that is not 32 bytes throws from build`() {
        for (size in listOf(0, 16, 31, 33)) {
            assertFailsWith<IllegalArgumentException>("crlSet $size") {
                ChromeCrlSet.FULL
                    .newBuilder()
                    .crlSetKeySha256(ByteArray(size))
                    .build()
            }
            assertFailsWith<IllegalArgumentException>("publisher $size") {
                ChromeCrlSet.FULL
                    .newBuilder()
                    .publisherKeySha256(ByteArray(size))
                    .build()
            }
        }
    }

    @Test
    fun `allowedDomains takes MozillaRemoteSettings' checks`() {
        // A single label would allow a whole top-level domain.
        val single = assertFailsWith<IllegalArgumentException> { build(setOf("com")) }
        assertTrue("single label" in single.message.orEmpty(), single.message)
        // A host outside the x5u grammar: a port, a path, an IP literal, a trailing dot, userinfo, an empty label.
        for (domain in listOf("google.com:443", "google.com/x", "192.0.2.1", "google.com.", "a@google.com", "a..com")) {
            val e = assertFailsWith<IllegalArgumentException>(domain) { build(setOf(domain)) }
            assertTrue("DNS host name" in e.message.orEmpty(), e.message)
        }
        // A private mirror's domain, and ASCII upper case, which is compared exactly, are allowed.
        assertEquals(
            setOf("mirror.example", "Mirror.example"),
            build(setOf("mirror.example", "Mirror.example")).allowedDomains,
        )
    }

    private fun build(domains: Set<String>): ChromeCrlSet =
        ChromeCrlSet.FULL
            .newBuilder()
            .allowedDomains(domains)
            .build()
}
