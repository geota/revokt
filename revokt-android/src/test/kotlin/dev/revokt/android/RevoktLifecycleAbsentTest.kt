// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.os.Looper
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.RevoktInternalApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.LooperMode
import org.robolectric.shadows.ShadowLog
import org.junit.Rule as JUnitRule

/**
 * Spec §3's `Class.forName` guard on AndroidX Lifecycle, the `RevoktLifecycleObserverTest` row "without AndroidX
 * Lifecycle on the classpath nothing is registered and nothing throws" [Robolectric]. `testDebugUnitTestNoLifecycle`
 * runs this class without Lifecycle's jars (`revokt.noLifecycle=true`); `testDebugUnitTest` runs it with them, where the
 * same call registers one observer. Nothing here names a Lifecycle class, so the class loads on both legs. The main
 * looper runs on its own thread (`INSTRUMENTATION_TEST`), as the `Timeout` rule's thread is not the main one.
 */
@RunWith(RobolectricTestRunner::class)
@LooperMode(LooperMode.Mode.INSTRUMENTATION_TEST)
class RevoktLifecycleAbsentTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val absent = System.getProperty("revokt.noLifecycle") == "true"

    @Test
    fun `observeLifecycle without AndroidX Lifecycle registers nothing and throws nothing`() {
        if (!absent) {
            var added = 0
            InstrumentationRegistry.getInstrumentation().runOnMainSync { added = LifecyclePresentLeg.registersOne() }
            assertEquals("the leg with Lifecycle registers one observer", 1, added)
            return
        }
        assertThrows(ClassNotFoundException::class.java) { Class.forName("androidx.lifecycle.ProcessLifecycleOwner") }
        var asked = 0
        RevoktAndroid.observeLifecycle { error("asked for an instance: ${++asked}") }
        assertNull("nothing registered", RevoktAndroid.registerObserver { error("asked for an instance: ${++asked}") })
        assertTrue("no registration posted to the main looper", shadowOf(Looper.getMainLooper()).isIdle)
        assertEquals(0, asked)
        assertEquals("nothing logged", emptyList<Any>(), ShadowLog.getLogsForTag("revokt"))
    }
}
