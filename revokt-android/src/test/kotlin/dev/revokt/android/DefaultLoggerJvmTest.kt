// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.RevoktLoggers
import dev.revokt.jsse.Revokt
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.Rule as JUnitRule

/**
 * The default logger off Android (spec §3 `RevoktLogger`, `android.md` "The logger"): on a plain JVM whose class path
 * holds revokt-android over `android.jar` stubs (this test runs without Robolectric's runner), the default stays
 * `RevoktLoggers.jul()`, whose lines a stubbed `android.util.Log` would swallow.
 */
class DefaultLoggerJvmTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    @Test
    fun `default logger on a JVM with revokt-android on the class path is RevoktLoggers jul()`() {
        assertFalse(
            "revokt-android resolves here",
            runCatching { Class.forName(RevoktAndroid::class.java.name) }.isFailure,
        )
        assertSame(RevoktLoggers.jul(), Revokt.builder().logger)
    }
}
