// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import java.io.IOException
import java.lang.reflect.Modifier
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * What only the class files show of the public surface (spec §4 "Public type rule"): the checked exceptions a Java
 * implementer may throw and a Java caller may catch, and what a later version could not take back.
 */
class JavaSurfaceTest {
    private fun checked(
        type: Class<*>,
        method: String,
    ): List<Class<*>> =
        type.declaredMethods
            .single { it.name == method && !it.isSynthetic }
            .exceptionTypes
            .toList()

    @Test
    fun `the seams declare their checked exceptions`() {
        assertEquals(listOf<Class<*>>(IOException::class.java), checked(HttpFetcher::class.java, "fetch"))
        assertEquals(listOf<Class<*>>(IOException::class.java), checked(SeedOpener::class.java, "open"))
        for (method in listOf("verifiedChain", "cleanedChain")) {
            assertEquals(
                listOf<Class<*>>(CertificateException::class.java),
                checked(PlatformTrust::class.java, method),
                method,
            )
        }
    }

    @Test
    fun `an interface with a default method has no DefaultImpls class`() {
        for (type in listOf(PlatformTrust::class.java, RevoktListener::class.java)) {
            assertTrue(type.methods.any { it.isDefault }, type.name)
            assertFailsWith<ClassNotFoundException>(type.name) { Class.forName("${type.name}\$DefaultImpls") }
        }
    }

    /** Without `DefaultImpls`, a Kotlin wrapper still forwards a default method that its delegate overrides. */
    @Test
    @OptIn(RevoktInternalApi::class)
    fun `delegation by an interface reaches the delegate's own default method`() {
        val states = ArrayList<RevoktState>()
        val delegate =
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) = Unit

                override fun onStateChanged(state: RevoktState) {
                    states += state
                }
            }

        class Wrapper(
            wrapped: RevoktListener,
        ) : RevoktListener by wrapped

        val state =
            RevoktState
                .Builder()
                .lifecycle(RevoktLifecycle.STARTED)
                .enforcement(Enforcement.ENFORCE)
                .build()
        Wrapper(delegate).onStateChanged(state)
        assertEquals(listOf(state), states)
    }

    @Test
    fun `Finding is open to new subtypes, and only revokt makes them`() {
        val finding = Finding::class.java
        assertFalse(finding.isSealed)
        assertTrue(Modifier.isAbstract(finding.modifiers))
        assertTrue(finding.declaredConstructors.filterNot { it.isSynthetic }.all { Modifier.isPrivate(it.modifiers) })
    }

    /** An `internal` constructor is public in the class file, and the API dump leaves it out. */
    @Test
    fun `what revokt alone makes has no constructor Java can call`() {
        val types = listOf(MozillaRemoteSettings.Builder::class, ChromeCrlSet.Builder::class, SeedSource::class)
        for (type in types) {
            assertEquals(emptyList(), type.java.constructors.filterNot { it.isSynthetic }, type.java.name)
        }
    }

    @Test
    fun `the members of AnchorSnapshot that revokt alone reads are not Java's`() {
        val visible =
            AnchorSnapshot::class.java.methods
                .filterNot { it.isSynthetic }
                .map { it.name }
        assertTrue("getId" in visible)
        assertFalse("getCreatedMillis" in visible)
        assertFalse("getPreloadGenerationId" in visible)
    }
}
