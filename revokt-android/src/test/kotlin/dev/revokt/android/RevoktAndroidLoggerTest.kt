// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.util.Log
import dev.revokt.LogLevel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.shadows.ShadowLog
import java.io.IOException
import java.net.UnknownHostException
import org.junit.Rule as JUnitRule

/** `RevoktAndroid.logger()` (spec §3 `RevoktLogger`): `android.util.Log`, tag `revokt`, under Android's level gate. */
@RunWith(RobolectricTestRunner::class)
class RevoktAndroidLoggerTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    @After
    fun clear() {
        ShadowLog.clear()
    }

    private fun lines(): List<Triple<Int, String, String>> =
        ShadowLog.getLogsForTag("revokt").map { Triple(it.type, it.tag, it.msg) }

    @Test
    fun `logger maps each level to its Log priority under tag revokt, one instance`() {
        ShadowLog.setLoggable("revokt", Log.VERBOSE)
        val logger = RevoktAndroid.logger()
        assertSame(logger, RevoktAndroid.logger())
        logger.log(LogLevel.DEBUG, "d", null)
        logger.log(LogLevel.INFO, "i", null)
        logger.log(LogLevel.WARN, "w", null)
        logger.log(LogLevel.ERROR, "e", null)
        assertEquals(
            listOf(
                Triple(Log.DEBUG, "revokt", "d"),
                Triple(Log.INFO, "revokt", "i"),
                Triple(Log.WARN, "revokt", "w"),
                Triple(Log.ERROR, "revokt", "e"),
            ),
            lines(),
        )
    }

    @Test
    fun `logger hides DEBUG under the default INFO gate, and logs INFO and above`() {
        ShadowLog.setLoggable("revokt", Log.INFO)
        val logger = RevoktAndroid.logger()
        for (level in LogLevel.entries) logger.log(level, "$level", null)
        assertEquals(listOf("INFO", "WARN", "ERROR"), lines().map { it.third })
    }

    @Test
    fun `logger appends the cause's stack trace to the message`() {
        ShadowLog.setLoggable("revokt", Log.INFO)
        RevoktAndroid.logger().log(LogLevel.WARN, "STORE_LOCKED: held", IOException("busy"))
        val message = lines().single().third
        assertTrue(message, message.startsWith("STORE_LOCKED: held\njava.io.IOException: busy"))
    }

    @Test
    fun `logger a cause whose stack trace Android elides is logged as its toString`() {
        ShadowLog.setLoggable("revokt", Log.INFO)
        val cause = IOException("fetch failed", UnknownHostException("firefox.settings.services.mozilla.com"))
        assertEquals("", Log.getStackTraceString(cause))
        RevoktAndroid.logger().log(LogLevel.WARN, "sync failed", cause)
        assertEquals("sync failed\n$cause", lines().single().third)
    }
}
