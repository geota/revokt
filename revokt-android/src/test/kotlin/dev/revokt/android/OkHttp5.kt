// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import java.io.File
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.security.cert.X509Certificate
import java.util.jar.JarFile
import javax.net.ssl.SSLSession

/**
 * OkHttp 5's classes for the differential tests (`BasicCertificateChainCleaner`, `OkHostnameVerifier` and its host
 * name helpers), loaded from the jar the build passes in `revokt.okhttp5Jar` by a class loader that defines `okhttp3.`
 * classes from that jar itself (OkHttp 4.12 is on the test class path) and everything else from the test's.
 */
internal object OkHttp5 {
    private val loader: ClassLoader by lazy {
        val path = checkNotNull(System.getProperty("revokt.okhttp5Jar")) { "the build sets revokt.okhttp5Jar" }
        val jar = JarFile(File(path))
        object : ClassLoader(OkHttp5::class.java.classLoader) {
            override fun loadClass(
                name: String,
                resolve: Boolean,
            ): Class<*> {
                if (!name.startsWith("okhttp3.")) return super.loadClass(name, resolve)
                synchronized(this) {
                    return findLoadedClass(name) ?: findClass(name)
                }
            }

            override fun findClass(name: String): Class<*> {
                val entry = jar.getJarEntry(name.replace('.', '/') + ".class") ?: throw ClassNotFoundException(name)
                val bytes = jar.getInputStream(entry).use { it.readBytes() }
                return defineClass(name, bytes, 0, bytes.size)
            }
        }
    }

    /** `okhttp3.OkHttp.VERSION` of the loaded jar. */
    fun version(): String = loader.loadClass("okhttp3.OkHttp").getField("VERSION").get(null) as String

    /** `BasicCertificateChainCleaner(BasicTrustRootIndex(*anchors)).clean(presented, host)`. */
    fun clean(
        anchors: List<X509Certificate>,
        presented: List<X509Certificate>,
        host: String,
    ): List<X509Certificate> {
        val index =
            loader
                .loadClass("okhttp3.internal.tls.BasicTrustRootIndex")
                .getConstructor(Array<X509Certificate>::class.java)
                .newInstance(anchors.toTypedArray() as Any)
        val cleaner =
            loader
                .loadClass(
                    "okhttp3.internal.tls.BasicCertificateChainCleaner",
                ).constructors
                .single()
                .newInstance(index)
        val cleaned =
            try {
                cleaner.javaClass
                    .getMethod(
                        "clean",
                        List::class.java,
                        String::class.java,
                    ).invoke(cleaner, presented, host)
            } catch (e: InvocationTargetException) {
                throw e.cause ?: e
            }
        return (cleaned as List<*>).map { it as X509Certificate }
    }

    private val verifier: Any by lazy {
        checkNotNull(loader.loadClass("okhttp3.internal.tls.OkHostnameVerifier").getField("INSTANCE").get(null))
    }

    private val hostnames: Class<*> by lazy { loader.loadClass("okhttp3.internal._HostnamesCommonKt") }

    /** `OkHostnameVerifier.verify(host, certificate)`. */
    fun verify(
        host: String,
        certificate: X509Certificate,
    ): Boolean = call(verifier, "verify", host, certificate) as Boolean

    /** `OkHostnameVerifier.verify(host, session)`. */
    fun verify(
        host: String,
        session: SSLSession,
    ): Boolean =
        invoke(
            verifier.javaClass.getMethod("verify", String::class.java, SSLSession::class.java),
            verifier,
            host,
            session,
        )
            as Boolean

    /** OkHostnameVerifier's private `verifyHostname(hostname, pattern)`, the domain-name match. */
    fun verifyHostname(
        hostname: String?,
        pattern: String?,
    ): Boolean {
        val method =
            verifier.javaClass
                .getDeclaredMethod("verifyHostname", String::class.java, String::class.java)
                .apply { isAccessible = true }
        return invoke(method, verifier, hostname, pattern) as Boolean
    }

    /** `String.canParseAsIpAddress()`. */
    fun canParseAsIpAddress(s: String): Boolean =
        invoke(hostnames.getMethod("canParseAsIpAddress", String::class.java), null, s) as Boolean

    /** `String.toCanonicalHost()`. */
    fun toCanonicalHost(s: String): String? =
        invoke(hostnames.getMethod("toCanonicalHost", String::class.java), null, s) as String?

    private fun call(
        target: Any,
        name: String,
        host: String,
        certificate: X509Certificate,
    ): Any? =
        invoke(
            target.javaClass.getMethod(name, String::class.java, X509Certificate::class.java),
            target,
            host,
            certificate,
        )

    private fun invoke(
        method: Method,
        target: Any?,
        vararg args: Any?,
    ): Any? =
        try {
            method.invoke(target, *args)
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }
}
