// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.ktor.fetch

/**
 * Whether this is an Android runtime, as spec §4's R `PLATFORM_TRUST_MISMATCH` detects one (and R `CIO_ON_ANDROID`
 * with it): `android.os.Build` resolves through [loader] and `Build.VERSION.SDK_INT > 0`. Robolectric passes and a plain
 * JVM fails. A probe that cannot load or read the class answers false.
 */
internal fun isAndroidRuntime(loader: ClassLoader? = AndroidProbe::class.java.classLoader): Boolean =
    try {
        Class.forName("android.os.Build", false, loader)
        Class.forName("android.os.Build\$VERSION", true, loader).getField("SDK_INT").getInt(null) > 0
    } catch (
        // Not Android: the class is absent, or not the platform's.
        @Suppress("SwallowedException") e: ReflectiveOperationException,
    ) {
        false
    } catch (
        @Suppress("SwallowedException") e: LinkageError,
    ) {
        false
    } catch (
        @Suppress("SwallowedException") e: SecurityException,
    ) {
        false
    }

/** The class whose loader [isAndroidRuntime] asks by default: the one that loaded this module. */
private object AndroidProbe
