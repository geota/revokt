// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.os.Build
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.Security

/**
 * The emulator matrix's smoke test (CONTRIBUTING §6, #384): the image booted, `connectedCheck` installed this module's
 * test APK and AndroidJUnitRunner ran it, on every image of `gradle/oracle-matrix.properties`. It asserts nothing about
 * revokt; the `[emulator]` rows of test-plan.md are the device tests.
 */
class EmulatorSmokeTest {
    @Test
    fun theImageIsAtLeastMinSdk() {
        assertTrue("SDK_INT ${Build.VERSION.SDK_INT} is below minSdk 28", Build.VERSION.SDK_INT >= MIN_SDK)
    }

    @Test
    fun thePlatformConscryptProviderIsInstalled() {
        assertNotNull("no AndroidOpenSSL provider", Security.getProvider("AndroidOpenSSL"))
    }

    private companion object {
        const val MIN_SDK = 28
    }
}
