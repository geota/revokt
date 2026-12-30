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

    @Test
    fun `Finding is open to new subtypes, and only revokt makes them`() {
        val finding = Finding::class.java
        assertFalse(finding.isSealed)
        assertTrue(Modifier.isAbstract(finding.modifiers))
        assertTrue(finding.declaredConstructors.filterNot { it.isSynthetic }.all { Modifier.isPrivate(it.modifiers) })
    }
}
