// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.PlatformTrust

/**
 * How revokt-jsse tells Android from the JVM (spec §4 R `PLATFORM_TRUST_MISMATCH`, `platformTrust`): an Android runtime is
 * one where `android.os.Build` resolves with `Build.VERSION.SDK_INT > 0`, which Robolectric passes and a plain JVM fails
 * (an `android.jar` stub on a JVM class path reads 0 or throws). revokt-jsse names revokt-android's
 * `AndroidPlatformTrust` only by class name, which the consumer R8 rules keep (`android.md`).
 */
internal object AndroidRuntime {
    /** revokt-android's platform trust, which revokt-jsse cannot depend on. */
    const val ANDROID_PLATFORM_TRUST: String = "dev.revokt.android.AndroidPlatformTrust"

    /** Whether this process runs on Android, probed once per class loader. */
    val isAndroid: Boolean by lazy(::probe)

    /** `android.os.Build` resolves and `Build.VERSION.SDK_INT > 0`; false wherever either read fails. */
    @Suppress("TooGenericExceptionCaught", "SwallowedException") // Any failure of the probe means "not Android".
    internal fun probe(): Boolean =
        try {
            val loader = AndroidRuntime::class.java.classLoader
            Class.forName("android.os.Build", false, loader)
            Class.forName("android.os.Build\$VERSION", true, loader).getField("SDK_INT").getInt(null) > 0
        } catch (e: ReflectiveOperationException) {
            false
        } catch (e: LinkageError) {
            false
        } catch (e: RuntimeException) {
            // An android.jar stub on a JVM class path throws RuntimeException("Stub!").
            false
        }

    /** Whether [trust] is revokt-android's `AndroidPlatformTrust`, compared by class name. */
    fun isAndroidPlatformTrust(trust: PlatformTrust): Boolean = trust.javaClass.name == ANDROID_PLATFORM_TRUST

    /**
     * The default `platformTrust` (spec §4): on an Android runtime a new `AndroidPlatformTrust`, loaded by name; off
     * Android, and on Android when revokt-android is not on the class path, a new `JvmPlatformTrust`, which `build()`
     * then refuses there with R `PLATFORM_TRUST_MISMATCH`.
     */
    fun detect(): PlatformTrust = (if (isAndroid) loadAndroidPlatformTrust() else null) ?: JvmPlatformTrust()

    @Suppress("SwallowedException") // revokt-android absent: the JVM default, refused at build() on Android.
    private fun loadAndroidPlatformTrust(): PlatformTrust? =
        try {
            Class
                .forName(ANDROID_PLATFORM_TRUST, true, AndroidRuntime::class.java.classLoader)
                .getConstructor()
                .newInstance() as PlatformTrust
        } catch (e: ReflectiveOperationException) {
            null
        } catch (e: LinkageError) {
            null
        }
}
