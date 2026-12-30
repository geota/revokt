// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.HttpFetcher
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktLoggers
import java.lang.reflect.InvocationTargetException

/**
 * How revokt-jsse tells Android from the JVM (spec §4 R `PLATFORM_TRUST_MISMATCH`, `platformTrust`): an Android runtime is
 * one where `android.os.Build` resolves with `Build.VERSION.SDK_INT > 0`, which Robolectric passes and a plain JVM fails
 * (an `android.jar` stub on a JVM class path reads 0 or throws). revokt-jsse names revokt-android's
 * `AndroidPlatformTrust`, `RevoktAndroid` and `AndroidHttpFetcher`, and revokt-okhttp's `OkHttpFetcher`, only by class
 * name, which revokt-android's consumer R8 rules keep (`android.md`).
 */
internal object AndroidRuntime {
    /** revokt-android's platform trust, which revokt-jsse cannot depend on. */
    const val ANDROID_PLATFORM_TRUST: String = "dev.revokt.android.AndroidPlatformTrust"

    /** revokt-android's logger holder, whose static `logger()` is the default logger where it resolves (spec §3). */
    const val REVOKT_ANDROID: String = "dev.revokt.android.RevoktAndroid"

    /** revokt-android's fetcher, the default `http` on Android without revokt-okhttp (spec §4 `http`). */
    const val ANDROID_HTTP_FETCHER: String = "dev.revokt.android.AndroidHttpFetcher"

    /** revokt-okhttp's fetcher, the default `http` on Android where it resolves, with the client it takes. */
    const val OKHTTP_FETCHER: String = "dev.revokt.okhttp.OkHttpFetcher"
    const val OKHTTP_CLIENT: String = "okhttp3.OkHttpClient"

    private val loader: ClassLoader? get() = AndroidRuntime::class.java.classLoader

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

    /**
     * The default `logger` (spec §3 `RevoktLogger`, `android.md` "The logger"): `RevoktAndroid.logger()` on an Android
     * runtime where revokt-android resolves by class name, else `RevoktLoggers.jul()`, so a JVM with revokt-android on
     * its class path over `android.jar` stubs keeps JUL. Looked up once per class loader; `logger()` returns one
     * instance.
     */
    fun defaultLogger(): RevoktLogger = (if (isAndroid) androidLogger else null) ?: RevoktLoggers.jul()

    private val androidLogger: RevoktLogger? by lazy {
        @Suppress("SwallowedException") // revokt-android absent, or its logger unusable: the JVM default.
        try {
            Class.forName(REVOKT_ANDROID, true, loader).getMethod("logger").invoke(null) as? RevoktLogger
        } catch (e: ReflectiveOperationException) {
            null
        } catch (e: LinkageError) {
            null
        }
    }

    /**
     * The default `http` (spec §4): with `AndroidPlatformTrust`, `OkHttpFetcher` over a fresh `OkHttpClient()` when
     * revokt-okhttp and OkHttp resolve by class name, else `AndroidHttpFetcher()` (the JDK fetcher's per-connection
     * authenticator does not exist in Android's libcore); with any other platform trust, `JdkHttpFetcher()`. A
     * fetcher class that resolves but cannot be created throws [IllegalStateException]: a missing constructor (an R8
     * build without the consumer rules) or a client that fails to initialise, never a silent switch to another fetcher.
     */
    fun defaultHttp(trust: PlatformTrust): HttpFetcher {
        if (!isAndroidPlatformTrust(trust)) return JdkHttpFetcher()
        val okHttp =
            resolve(OKHTTP_FETCHER)?.let { fetcher ->
                resolve(OKHTTP_CLIENT)?.let { client -> fetcher to client }
            }
        return if (okHttp != null) {
            val (fetcher, client) = okHttp
            create(OKHTTP_FETCHER) { fetcher.getConstructor(client).newInstance(client.getConstructor().newInstance()) }
        } else {
            create(ANDROID_HTTP_FETCHER) {
                val fetcher = resolve(ANDROID_HTTP_FETCHER) ?: throw ClassNotFoundException(ANDROID_HTTP_FETCHER)
                fetcher.getConstructor().newInstance()
            }
        }
    }

    /** The class [name] through this class's loader, not initialised, or null when it does not resolve. */
    @Suppress("SwallowedException") // Not resolving is the answer, not an error.
    private fun resolve(name: String): Class<*>? =
        try {
            Class.forName(name, false, loader)
        } catch (e: ClassNotFoundException) {
            null
        } catch (e: LinkageError) {
            null
        }

    /** [block]'s fetcher, or [IllegalStateException] naming [name] with the constructor's own throwable as the cause. */
    private fun create(
        name: String,
        block: () -> Any,
    ): HttpFetcher {
        val created =
            try {
                block()
            } catch (e: ReflectiveOperationException) {
                throw creationFailure(name, e)
            } catch (e: LinkageError) {
                throw creationFailure(name, e)
            }
        return checkNotNull(created as? HttpFetcher) { "$name is not an HttpFetcher (spec §4)" }
    }

    /** What [create] throws for [e]: a constructor's own throwable as the cause, a fatal error itself (§5.5). */
    private fun creationFailure(
        name: String,
        e: Throwable,
    ): Throwable {
        val cause = (e as? InvocationTargetException)?.cause ?: e
        return cause as? VirtualMachineError
            ?: IllegalStateException("the default http fetcher $name could not be created (spec §4)", cause)
    }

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
