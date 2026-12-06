// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import java.io.InputStream
import java.security.cert.CertificateFactory

/**
 * What the §9.2 replays on the device share (#386, #472): this device's image of the matrix, its Conscrypt APEX, the
 * platform `CertificateFactory`, and the test APK's `replay/` assets.
 */
internal object ReplayDevice {
    /** The provider the platform's `CertificateFactory.getInstance("X.509")` must be: the platform Conscrypt. */
    const val CONSCRYPT = "AndroidOpenSSL"

    fun context(): Context = InstrumentationRegistry.getInstrumentation().context

    /** An asset of the test APK, or null. */
    fun assets(path: String): ByteArray? =
        try {
            context().assets.open(path).use { it.readBytes() }
        } catch (_: java.io.IOException) {
            null
        }

    /** This device's image of the matrix (`replay/images.tsv`): its key and version, by API level and build type. */
    fun image(): Pair<String, String>? {
        val key = if (Build.TYPE == "userdebug") "${Build.VERSION.SDK_INT}-userdebug" else "${Build.VERSION.SDK_INT}"
        return String(checkNotNull(assets("replay/images.tsv")) { "no replay/images.tsv in the test APK" })
            .lines()
            .filter { it.isNotBlank() }
            .map { it.substringBefore('\t') to it.substringAfter('\t') }
            .firstOrNull { it.first == key }
    }

    /** The platform `CertificateFactory`, which must be the platform Conscrypt's. */
    fun factory(): CertificateFactory {
        val factory = CertificateFactory.getInstance("X.509")
        check(factory.provider.name == CONSCRYPT) { "the platform X.509 factory is ${factory.provider}, not Conscrypt" }
        return factory
    }

    /** The Conscrypt APEX and its version code, or why there is none (API 28 predates the APEX). */
    fun apex(): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return "none: API ${Build.VERSION.SDK_INT} predates the Conscrypt APEX, so Conscrypt is the system image's"
        }
        // The nightly's own query (its "log the image and its Conscrypt APEX" step), as the shell user.
        val apexes =
            shell("pm list packages --apex-only --show-versioncode")
                .lines()
                .map { it.trim() }
                .filter { it.contains("conscrypt", ignoreCase = true) }
        return apexes.joinToString(", ").ifEmpty { "none found" }
    }

    /**
     * What [command] prints as the shell user, as a stream read while it runs: the way the device reads what the android
     * job pushed to `/data/local/tmp`, which an app cannot open itself.
     */
    fun shellStream(command: String): InputStream =
        ParcelFileDescriptor.AutoCloseInputStream(
            InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command),
        )
}
