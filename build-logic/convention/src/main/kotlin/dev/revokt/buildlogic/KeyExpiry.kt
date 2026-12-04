// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.w3c.dom.Element
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Base64
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

/**
 * docs/dev/deps.md "Expired and expiring keys" (#446, #468): Gradle's dependency verification reads no key expiry, so a
 * key that `gradle/verification-metadata.xml` trusts beyond exact versions (a group, a name, or a regex) must not be
 * expired or expire within [WINDOW_DAYS] days. A key's expiry is the earlier of its own and its primary key's: a
 * subkey's comes from its newest binding signature in `gradle/verification-keyring.keys`; a primary key's from
 * `gradle/verification-key-expiry.txt`, because Gradle's export keeps no self-signature to read it from. The same holds
 * for every build with its own verification files (consumers/android-consumer, #464). No network.
 */
internal object KeyExpiry {
    const val WINDOW_DAYS = 90L
    const val LEDGER = "gradle/verification-key-expiry.txt"
    private const val DEPS = "docs/dev/deps.md \"Expired and expiring keys\""

    /** A public key or subkey from the keyring; [expiry] is its own, null when it never expires. */
    data class Key(val fingerprint: String, val primary: String, val expiry: Instant?)

    /** One `<trusted-key>`: [wide] when any of its scopes is not an exact, non-regex group, name and version. */
    data class TrustedKey(val id: String, val wide: Boolean, val scopes: List<String>)

    /** One build's verification files: [dir] is where they live (`gradle` or `consumers/android-consumer/gradle`). */
    data class Build(val dir: String, val keyringText: String, val metadataText: String)

    /** [problems] for the root build alone. */
    fun problems(keyringText: String, metadataText: String, ledgerText: String, today: LocalDate): List<String> =
        problems(listOf(Build("gradle", keyringText, metadataText)), ledgerText, today)

    /**
     * Every reason the build must stop, each with what to do; empty when every widely trusted key of every [builds] is
     * good past the window. One ledger serves them all: a line is needed when any build trusts its key widely.
     */
    fun problems(builds: List<Build>, ledgerText: String, today: LocalDate): List<String> {
        val ledger = try {
            parseLedger(ledgerText)
        } catch (e: IllegalArgumentException) {
            return listOf("$LEDGER: ${e.message}.")
        }
        val found = mutableListOf<String>()
        val neededPrimaries = mutableSetOf<String>()
        for (build in builds) found += problems(build, ledger, today, neededPrimaries)
        for (stale in ledger.keys - neededPrimaries) {
            found += "$LEDGER lists $stale, which is not the primary key of any key trusted beyond exact versions: remove the line."
        }
        return found
    }

    private fun problems(build: Build, ledger: Map<String, LocalDate?>, today: LocalDate, neededPrimaries: MutableSet<String>): List<String> {
        val keyringPath = "${build.dir}/verification-keyring.keys"
        val metadataPath = "${build.dir}/verification-metadata.xml"
        val keys = try {
            parseKeyring(build.keyringText)
        } catch (e: IllegalArgumentException) {
            return listOf("$keyringPath: ${e.message}; regenerate it with the recipe in docs/dev/deps.md.")
        }
        val trusted = try {
            parseTrustedKeys(build.metadataText)
        } catch (e: IllegalArgumentException) {
            return listOf("$metadataPath: ${e.message}.")
        }
        val found = mutableListOf<String>()
        val deadline = today.plusDays(WINDOW_DAYS)
        for (tk in trusted.filter { it.wide }) {
            val matches = keys.filter { it.fingerprint == tk.id || (tk.id.length == 16 && it.fingerprint.endsWith(tk.id)) }
            val key = matches.singleOrNull()
            if (key == null) {
                found += "$metadataPath: trusted key ${tk.id} is ${if (matches.isEmpty()) "missing from" else "ambiguous in"} $keyringPath: " +
                    "export it with the recipe in docs/dev/deps.md (--export-keys), or name it by its full fingerprint."
                continue
            }
            neededPrimaries += key.primary
            if (key.primary !in ledger) {
                found += "$metadataPath: trusted key ${tk.id} (${tk.scopes.joinToString()}) has primary key ${key.primary}, which $LEDGER does not list: " +
                    "read the primary key's expiry from a key server (the script in $DEPS) and add the line \"${key.primary} <yyyy-mm-dd or never>\"."
                continue
            }
            val own = key.expiry?.atOffset(ZoneOffset.UTC)?.toLocalDate()
            val expiry = listOfNotNull(own, ledger.getValue(key.primary)).minOrNull() ?: continue
            if (!expiry.isAfter(deadline)) {
                val state = if (expiry.isAfter(today)) "expires on $expiry, within $WINDOW_DAYS days of $today" else "expired on $expiry"
                found += "$metadataPath: trusted key ${tk.id} $state, yet is trusted for ${tk.scopes.joinToString()}: trust it only for the exact group, " +
                    "name and version of each file it signed while valid, checked by gpg --verify, or take the owner's extended expiry " +
                    "($DEPS)."
            }
        }
        return found
    }

    /**
     * The day to check as of: [requested] (`-Prevokt.keyExpiryToday`) when it is later than [now], else [now], so the
     * property can look ahead but never hide an expiry. A value that is not `yyyy-mm-dd` is an error.
     */
    fun effectiveToday(now: LocalDate, requested: String?): LocalDate {
        if (requested == null) return now
        val date = runCatching { LocalDate.parse(requested) }
            .getOrElse { e -> throw IllegalArgumentException("-Prevokt.keyExpiryToday=$requested is not yyyy-mm-dd", e) }
        return maxOf(now, date)
    }

    /** `<fingerprint> <yyyy-mm-dd | never>` per line; `#` starts a comment. Null means the primary key never expires. */
    fun parseLedger(text: String): Map<String, LocalDate?> {
        val out = linkedMapOf<String, LocalDate?>()
        text.lineSequence().forEachIndexed { i, raw ->
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) return@forEachIndexed
            val parts = line.split(Regex("\\s+"))
            require(parts.size == 2 && FINGERPRINT.matches(parts[0])) {
                "line ${i + 1} is \"$raw\"; write \"<40 upper-case hex digit fingerprint> <yyyy-mm-dd or never>\""
            }
            val date = if (parts[1] == "never") {
                null
            } else {
                runCatching { LocalDate.parse(parts[1]) }.getOrElse { e -> throw IllegalArgumentException("line ${i + 1}: \"${parts[1]}\" is neither yyyy-mm-dd nor never", e) }
            }
            require(parts[0] !in out) { "line ${i + 1} repeats ${parts[0]}" }
            out[parts[0]] = date
        }
        return out
    }

    fun parseTrustedKeys(xml: String): List<TrustedKey> {
        val factory = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = true
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        }
        val doc = try {
            factory.newDocumentBuilder().parse(ByteArrayInputStream(xml.toByteArray()))
        } catch (e: org.xml.sax.SAXException) {
            throw IllegalArgumentException("not well-formed XML (${e.message})", e)
        }
        val ns = "https://schema.gradle.org/dependency-verification"
        val lists = doc.getElementsByTagNameNS(ns, "trusted-keys")
        if (lists.length == 0) return emptyList()
        val out = mutableListOf<TrustedKey>()
        val children = lists.item(0).childNodes
        for (i in 0 until children.length) {
            val tk = children.item(i) as? Element ?: continue
            if (tk.localName != "trusted-key") continue
            val id = tk.getAttribute("id").uppercase()
            require(FINGERPRINT.matches(id) || LONG_ID.matches(id)) { "trusted-key id \"$id\" is neither a fingerprint nor a 64-bit key ID" }
            val scopes = mutableListOf<Element>()
            if (SCOPE_ATTRIBUTES.any { tk.hasAttribute(it) }) scopes += tk
            val trusting = tk.getElementsByTagNameNS(ns, "trusting")
            for (j in 0 until trusting.length) scopes += trusting.item(j) as Element
            val exact = scopes.isNotEmpty() && scopes.all { s ->
                s.getAttribute("regex") != "true" && listOf("group", "name", "version").all { s.getAttribute(it).isNotEmpty() }
            }
            val described = scopes.map { s -> SCOPE_ATTRIBUTES.filter { s.hasAttribute(it) }.joinToString(" ") { "$it=${s.getAttribute(it)}" } }
            out += TrustedKey(id, !exact, described.ifEmpty { listOf("everything") })
        }
        return out
    }

    /**
     * Reads every v4 public key and subkey packet of the armored blocks, and each subkey's newest binding signature
     * (class 0x18) for its key-expiration subpacket. Signatures are not verified: the keyring is a reviewed, committed file.
     */
    fun parseKeyring(text: String): List<Key> {
        val blocks = Regex("-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", RegexOption.DOT_MATCHES_ALL).findAll(text).toList()
        require(blocks.isNotEmpty()) { "no PGP public key block" }
        val keys = mutableListOf<Key>()
        for (block in blocks) {
            val body = block.groupValues[1].lines().map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("=") && ':' !in it }
                .joinToString("")
            val bytes = try {
                Base64.getDecoder().decode(body)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("a key block is not valid base64", e)
            }
            var primary: String? = null
            var current: Triple<String, Long, MutableList<Pair<Long, Long?>>>? = null
            fun close() {
                val c = current ?: return
                val p = primary ?: return
                val newest = c.third.maxByOrNull { it.first }?.second
                keys += Key(c.first, p, newest?.takeIf { it > 0 }?.let { Instant.ofEpochSecond(c.second + it) })
            }
            for ((tag, packet) in packets(bytes)) {
                when (tag) {
                    TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY -> {
                        require(packet.isNotEmpty() && packet[0].toInt() == 4) { "a key packet of version ${packet.firstOrNull()?.toInt()} (only version 4 is read)" }
                        require(packet.size >= 6) { "a truncated key packet" }
                        close()
                        val fingerprint = fingerprint(packet)
                        if (tag == TAG_PUBLIC_KEY) primary = fingerprint
                        requireNotNull(primary) { "a subkey before any primary key" }
                        current = Triple(fingerprint, u32(packet, 1), mutableListOf())
                    }
                    TAG_SIGNATURE -> {
                        val c = current ?: continue
                        if (c.first == primary) continue // primary-key self-signatures: Gradle's export has none; the ledger holds the expiry
                        bindingExpiry(packet)?.let { c.third += it }
                    }
                }
            }
            close()
        }
        return keys
    }

    /** (creation time, key-expiration seconds or null) of a v4 subkey binding signature; null for any other signature. */
    private fun bindingExpiry(sig: ByteArray): Pair<Long, Long?>? {
        if (sig.size < 6 || sig[0].toInt() != 4 || (sig[1].toInt() and 0xff) != SIG_SUBKEY_BINDING) return null
        val hashedLength = u16(sig, 4)
        require(6 + hashedLength <= sig.size) { "a truncated signature packet" }
        var created: Long? = null
        var expires: Long? = null
        var i = 6
        val end = 6 + hashedLength
        while (i < end) {
            val first = sig[i].toInt() and 0xff
            val (length, header) = when {
                first < 192 -> first to 1
                first < 255 -> {
                    require(i + 1 < end) { "a truncated signature subpacket" }
                    (((first - 192) shl 8) + (sig[i + 1].toInt() and 0xff) + 192) to 2
                }
                else -> {
                    require(i + 4 < end) { "a truncated signature subpacket" }
                    u32(sig, i + 1).toInt() to 5
                }
            }
            val start = i + header
            require(length >= 1 && start + length <= end) { "a truncated signature subpacket" }
            val type = sig[start].toInt() and 0x7f
            if (type == SUBPACKET_CREATED && length == 5) created = u32(sig, start + 1)
            if (type == SUBPACKET_KEY_EXPIRES && length == 5) expires = u32(sig, start + 1)
            i = start + length
        }
        return created?.let { it to expires }
    }

    private fun packets(data: ByteArray): List<Pair<Int, ByteArray>> {
        val out = mutableListOf<Pair<Int, ByteArray>>()
        var i = 0
        while (i < data.size) {
            val ctb = data[i].toInt() and 0xff
            require(ctb and 0x80 != 0) { "a malformed packet header at byte $i" }
            var tag: Int
            var length: Int
            if (ctb and 0x40 != 0) {
                tag = ctb and 0x3f
                require(i + 1 < data.size) { "a truncated packet header" }
                val first = data[i + 1].toInt() and 0xff
                when {
                    first < 192 -> { length = first; i += 2 }
                    first < 224 -> {
                        require(i + 2 < data.size) { "a truncated packet header" }
                        length = ((first - 192) shl 8) + (data[i + 2].toInt() and 0xff) + 192; i += 3
                    }
                    first == 255 -> {
                        require(i + 5 < data.size) { "a truncated packet header" }
                        length = u32(data, i + 2).toInt(); i += 6
                    }
                    else -> throw IllegalArgumentException("a partial-length packet, which no key packet uses")
                }
            } else {
                tag = (ctb shr 2) and 0x0f
                when (ctb and 3) {
                    0 -> { require(i + 1 < data.size) { "a truncated packet header" }; length = data[i + 1].toInt() and 0xff; i += 2 }
                    1 -> { require(i + 2 < data.size) { "a truncated packet header" }; length = u16(data, i + 1); i += 3 }
                    2 -> { require(i + 4 < data.size) { "a truncated packet header" }; length = u32(data, i + 1).toInt(); i += 5 }
                    else -> throw IllegalArgumentException("an indeterminate-length packet, which no key packet uses")
                }
            }
            require(length >= 0 && i + length <= data.size) { "a packet runs past the end of its block" }
            out += tag to data.copyOfRange(i, i + length)
            i += length
        }
        return out
    }

    /** RFC 4880 §12.2: SHA-1 over 0x99, the two-octet length and the v4 key packet body. */
    private fun fingerprint(packet: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(byteArrayOf(0x99.toByte(), (packet.size shr 8).toByte(), packet.size.toByte()))
        return md.digest(packet).joinToString("") { "%02X".format(it) }
    }

    private fun u16(b: ByteArray, at: Int): Int = ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)

    private fun u32(b: ByteArray, at: Int): Long =
        ((b[at].toLong() and 0xff) shl 24) or ((b[at + 1].toLong() and 0xff) shl 16) or ((b[at + 2].toLong() and 0xff) shl 8) or (b[at + 3].toLong() and 0xff)

    private val FINGERPRINT = Regex("[0-9A-F]{40}")
    private val LONG_ID = Regex("[0-9A-F]{16}")
    private val SCOPE_ATTRIBUTES = listOf("group", "name", "version", "file", "regex")
    private const val TAG_SIGNATURE = 2
    private const val TAG_PUBLIC_KEY = 6
    private const val TAG_PUBLIC_SUBKEY = 14
    private const val SIG_SUBKEY_BINDING = 0x18
    private const val SUBPACKET_CREATED = 2
    private const val SUBPACKET_KEY_EXPIRES = 9
}

/**
 * Fails when a key trusted beyond exact versions is expired or expires within [KeyExpiry.WINDOW_DAYS] days (#468). On
 * `check` and in the nightly, so the warning comes before the deadline. `-Prevokt.keyExpiryToday=yyyy-mm-dd` checks as
 * of a later day (a date before today is ignored, so it can look ahead but never hide an expiry).
 */
abstract class VerifyKeyExpiryTask : DefaultTask() {
    /** Each build's verification directory, relative to [rootDir]: `gradle`, `consumers/android-consumer/gradle`. */
    @get:Input
    abstract val verificationDirs: ListProperty<String>

    /** The `verification-keyring.keys` and `verification-metadata.xml` of each of [verificationDirs]. */
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val verificationFiles: ConfigurableFileCollection

    @get:Internal
    abstract val rootDir: DirectoryProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val ledger: RegularFileProperty

    @get:Input
    @get:Optional
    abstract val asOf: Property<String>

    init {
        // The verdict depends on the date, so the task never counts as up to date.
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun verify() {
        val today = try {
            KeyExpiry.effectiveToday(LocalDate.now(ZoneOffset.UTC), asOf.orNull)
        } catch (e: IllegalArgumentException) {
            throw GradleException("verifyKeyExpiry: ${e.message}.", e)
        }
        val root = rootDir.get().asFile
        val builds = verificationDirs.get().map { dir ->
            KeyExpiry.Build(dir, root.resolve("$dir/verification-keyring.keys").readText(), root.resolve("$dir/verification-metadata.xml").readText())
        }
        val found = KeyExpiry.problems(builds, ledger.get().asFile.readText(), today)
        if (found.isNotEmpty()) throw GradleException("verifyKeyExpiry (as of $today):\n" + found.joinToString("\n") { "  - $it" })
    }
}
