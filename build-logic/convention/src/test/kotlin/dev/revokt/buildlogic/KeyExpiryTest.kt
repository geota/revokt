// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class KeyExpiryTest {
    private val today = LocalDate.of(2027, 1, 1)

    /** A v4 RSA key packet body with [seed] standing in for the modulus, so each key has its own fingerprint. */
    private fun keyBody(created: Long, seed: Int): ByteArray = ByteArrayOutputStream().apply {
        write(4)
        write(u32(created))
        write(1) // RSA
        write(byteArrayOf(0x00, 0x10, (seed shr 8).toByte(), seed.toByte())) // MPI n, 16 bits
        write(byteArrayOf(0x00, 0x02, 0x03)) // MPI e = 3
    }.toByteArray()

    private fun fingerprint(body: ByteArray): String =
        MessageDigest.getInstance("SHA-1").apply { update(byteArrayOf(0x99.toByte(), (body.size shr 8).toByte(), body.size.toByte())) }
            .digest(body).joinToString("") { "%02X".format(it) }

    /** A v4 signature of [sigClass] whose hashed area holds the creation time and, when given, the key expiry. */
    private fun signature(sigClass: Int, created: Long, expiresAfter: Long?): ByteArray {
        val hashed = ByteArrayOutputStream().apply {
            write(5); write(2); write(u32(created))
            if (expiresAfter != null) { write(5); write(9); write(u32(expiresAfter)) }
        }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(4); write(sigClass); write(1); write(8)
            write(hashed.size shr 8); write(hashed.size); write(hashed)
            write(0); write(0) // no unhashed subpackets
            write(0); write(0) // left 16 bits of the hash
            write(byteArrayOf(0x00, 0x08, 0x01)) // MPI signature
        }.toByteArray()
    }

    private fun packet(tag: Int, body: ByteArray): ByteArray = byteArrayOf((0xC0 or tag).toByte(), body.size.toByte()) + body

    private fun u32(v: Long) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())

    private fun epoch(date: String) = LocalDate.parse(date).atStartOfDay().toEpochSecond(ZoneOffset.UTC)

    private fun armor(vararg packets: ByteArray): String {
        val all = packets.fold(ByteArray(0)) { acc, p -> acc + p }
        // Gradle's export precedes each block with a pub/uid/sub summary and ends it with a CRC line; both are skipped.
        return "pub    0000000000000000\nuid    Test\n\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(all) + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
    }

    private val created = epoch("2020-01-01")
    private val primaryBody = keyBody(created, 1)
    private val subBody = keyBody(created, 2)
    private val primary = fingerprint(primaryBody)
    private val sub = fingerprint(subBody)

    /** One primary key with one signing subkey; [bindings] are (binding time, expiry date or null) signatures on the subkey. */
    private fun keyring(vararg bindings: Pair<String, String?>) = armor(
        packet(6, primaryBody),
        packet(13, "Test <test@example.org>".toByteArray()),
        packet(14, subBody),
        *bindings.map { (at, until) -> packet(2, signature(0x18, epoch(at), until?.let { epoch(it) - created })) }.toTypedArray(),
    )

    private fun metadata(vararg trustedKeys: String) =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<verification-metadata xmlns=\"https://schema.gradle.org/dependency-verification\">\n" +
            "<configuration>\n<trusted-keys>\n" + trustedKeys.joinToString("\n") + "\n</trusted-keys>\n</configuration>\n" +
            "<components/>\n</verification-metadata>\n"

    private fun problems(keyring: String, metadata: String, ledger: String) = KeyExpiry.problems(keyring, metadata, ledger, today)

    private fun groupTrust(id: String) = """<trusted-key id="$id" group="org.example"/>"""

    @Test
    fun `a primary key trusted for a group fails once expired`() {
        val found = problems(keyring(), metadata(groupTrust(primary)), "$primary 2026-12-31\n")
        assertEquals(1, found.size, found.toString())
        assertTrue("expired on 2026-12-31" in found[0], found[0])
        assertTrue("group=org.example" in found[0], found[0])
    }

    @Test
    fun `a primary key trusted for a group fails when it expires within 90 days`() {
        val found = problems(keyring(), metadata(groupTrust(primary)), "$primary 2027-02-15\n")
        assertEquals(1, found.size, found.toString())
        assertTrue("expires on 2027-02-15, within 90 days of 2027-01-01" in found[0], found[0])
    }

    @Test
    fun `exactly 90 days away fails and 91 days passes`() {
        assertEquals("2027-04-01", today.plusDays(90).toString())
        assertEquals(1, problems(keyring(), metadata(groupTrust(primary)), "$primary 2027-04-01\n").size)
        assertEquals(emptyList(), problems(keyring(), metadata(groupTrust(primary)), "$primary 2027-04-02\n"))
    }

    @Test
    fun `a far future expiry passes`() {
        assertEquals(emptyList(), problems(keyring(), metadata(groupTrust(primary)), "$primary 2035-06-30\n"))
    }

    @Test
    fun `a key that never expires passes`() {
        assertEquals(emptyList(), problems(keyring("2020-01-01" to null), metadata(groupTrust(sub)), "$primary never\n"))
        assertEquals(emptyList(), problems(keyring(), metadata(groupTrust(primary)), "$primary never\n"))
    }

    @Test
    fun `an expired key trusted only for exact versions passes and needs no ledger line`() {
        val exact =
            """
            <trusted-key id="$primary">
               <trusting group="org.example" name="lib" version="1.0"/>
               <trusting group="org.example" name="lib-jvm" version="1.0"/>
            </trusted-key>
            <trusted-key id="$sub" group="org.example" name="other" version="2.0"/>
            """.trimIndent()
        assertEquals(emptyList(), problems(keyring("2020-01-01" to "2021-01-01"), metadata(exact), ""))
    }

    @Test
    fun `a regex, a name without a version, or one wide scope among exact ones is wide`() {
        val ledger = "$primary 2026-06-01\n"
        val regex = """<trusted-key id="$primary" group="^org[.]example($|([.].*))" regex="true"/>"""
        val noVersion = """<trusted-key id="$primary" group="org.example" name="lib"/>"""
        val exactVersionRegex = """<trusted-key id="$primary" group="org.example" name="lib" version="1[.].*" regex="true"/>"""
        val mixed =
            """
            <trusted-key id="$primary">
               <trusting group="org.example" name="lib" version="1.0"/>
               <trusting group="org.other"/>
            </trusted-key>
            """.trimIndent()
        for (tk in listOf(regex, noVersion, exactVersionRegex, mixed)) {
            assertEquals(1, problems(keyring(), metadata(tk), ledger).size, tk)
        }
    }

    @Test
    fun `a subkey's expiry comes from its newest binding signature in the keyring`() {
        val ledger = "$primary never\n"
        // Extended: the 2026 binding moves the expiry from 2026-06-01 to 2030-01-01.
        assertEquals(emptyList(), problems(keyring("2020-01-01" to "2026-06-01", "2026-01-01" to "2030-01-01"), metadata(groupTrust(sub)), ledger))
        // The newest binding sets 2027-02-01, which is within the window, whatever the older one said.
        val found = problems(keyring("2020-01-01" to "2030-01-01", "2026-01-01" to "2027-02-01"), metadata(groupTrust(sub)), ledger)
        assertEquals(1, found.size, found.toString())
        assertTrue("expires on 2027-02-01" in found[0], found[0])
    }

    @Test
    fun `a subkey expires no later than its primary key`() {
        val found = problems(keyring("2020-01-01" to "2030-01-01"), metadata(groupTrust(sub)), "$primary 2027-03-01\n")
        assertEquals(1, found.size, found.toString())
        assertTrue("expires on 2027-03-01" in found[0], found[0])
    }

    @Test
    fun `a wide key whose primary the ledger misses fails, and so does a ledger line nothing needs`() {
        val missing = problems(keyring(), metadata(groupTrust(sub)), "")
        assertEquals(1, missing.size, missing.toString())
        assertTrue("$primary, which ${KeyExpiry.LEDGER} does not list" in missing[0], missing[0])

        val stale = problems(keyring(), metadata(), "$primary never\n")
        assertEquals(1, stale.size, stale.toString())
        assertTrue("remove the line" in stale[0], stale[0])
    }

    @Test
    fun `a wide key missing from the keyring fails`() {
        val other = "0123456789ABCDEF0123456789ABCDEF01234567"
        val found = problems(keyring(), metadata(groupTrust(other)), "")
        assertEquals(1, found.size, found.toString())
        assertTrue("missing from gradle/verification-keyring.keys" in found[0], found[0])
    }

    @Test
    fun `a 64-bit key ID resolves to its key`() {
        assertEquals(1, problems(keyring(), metadata(groupTrust(primary.takeLast(16))), "$primary 2026-01-01\n").size)
        assertEquals(emptyList(), problems(keyring(), metadata(groupTrust(primary.takeLast(16))), "$primary never\n"))
    }

    @Test
    fun `malformed input fails with what to fix`() {
        assertTrue(problems(keyring(), metadata(), "$primary 2027-13-01\n").single().startsWith("${KeyExpiry.LEDGER}: line 1"))
        assertTrue(problems(keyring(), metadata(), "${primary.lowercase()} never\n").single().startsWith("${KeyExpiry.LEDGER}: line 1"))
        assertTrue("repeats" in problems(keyring(), metadata(), "$primary never\n$primary never\n").single())
        assertTrue(problems("no keys here", metadata(), "").single().startsWith("gradle/verification-keyring.keys"))
        val v6 = armor(packet(6, byteArrayOf(6) + primaryBody.copyOfRange(1, primaryBody.size)))
        assertTrue("version 6" in problems(v6, metadata(), "").single())
    }

    @Test
    fun `the day checked can move ahead but never back, and a malformed one fails`() {
        val now = LocalDate.of(2026, 12, 4)
        assertEquals(now, KeyExpiry.effectiveToday(now, null))
        assertEquals(LocalDate.of(2027, 1, 11), KeyExpiry.effectiveToday(now, "2027-01-11"))
        assertEquals(now, KeyExpiry.effectiveToday(now, "2026-12-03"))
        assertEquals(now, KeyExpiry.effectiveToday(now, "2020-01-01"))
        assertEquals(now, KeyExpiry.effectiveToday(now, "2026-12-04"))
        for (bad in listOf("", "2027-1-11", "2027-02-30", "tomorrow", "2027-01-11T00:00")) {
            val e = assertFailsWith<IllegalArgumentException>(bad) { KeyExpiry.effectiveToday(now, bad) }
            assertTrue("-Prevokt.keyExpiryToday=$bad is not yyyy-mm-dd" == e.message, e.message)
        }
    }

    @Test
    fun `every build's files are checked against the one ledger`() {
        val root = KeyExpiry.Build("gradle", keyring(), metadata())
        val consumer = KeyExpiry.Build("consumers/android-consumer/gradle", keyring(), metadata(groupTrust(primary)))
        // The consumer's group trust needs the primary's line, so the line is not stale even though the root trusts nothing widely.
        assertEquals(emptyList(), KeyExpiry.problems(listOf(root, consumer), "$primary never\n", today))
        val found = KeyExpiry.problems(listOf(root, consumer), "$primary 2027-02-01\n", today)
        assertEquals(1, found.size, found.toString())
        assertTrue(found[0].startsWith("consumers/android-consumer/gradle/verification-metadata.xml: trusted key $primary expires on 2027-02-01"), found[0])
        val missing = KeyExpiry.problems(listOf(root, consumer), "", today)
        assertTrue(missing.single().startsWith("consumers/android-consumer/gradle/verification-metadata.xml:"), missing.single())
        val malformed = KeyExpiry.problems(listOf(root, KeyExpiry.Build("consumers/android-consumer/gradle", "none", metadata())), "", today)
        assertTrue(malformed.single().startsWith("consumers/android-consumer/gradle/verification-keyring.keys:"), malformed.single())
    }

    @Test
    fun `the Android consumer's committed metadata trusts every key for exact versions only`() {
        val trusted = KeyExpiry.parseTrustedKeys(File("../../consumers/android-consumer/gradle/verification-metadata.xml").readText())
        assertTrue(trusted.isNotEmpty())
        assertEquals(emptyList(), trusted.filter { it.wide })
    }

    @Test
    fun `the committed keyring gives Kotlin's signing subkey its 2027-04-11 expiry`() {
        val keys = KeyExpiry.parseKeyring(File("../../gradle/verification-keyring.keys").readText())
        val kotlin = keys.single { it.fingerprint == "6F538074CCEBF35F28AF9B066A0975F8B1127B83" }
        assertEquals("2FBA29D08D2E25EE84C132C30729A0AFF8999A87", kotlin.primary)
        assertEquals(LocalDate.of(2027, 4, 11), kotlin.expiry?.atOffset(ZoneOffset.UTC)?.toLocalDate())
        // Gradle's export keeps no primary-key self-signature, which is why the ledger exists.
        assertEquals(null, keys.single { it.fingerprint == kotlin.primary }.expiry)
    }
}
