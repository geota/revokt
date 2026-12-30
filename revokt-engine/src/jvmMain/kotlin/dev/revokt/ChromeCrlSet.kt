// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.fetch.StrictUrl
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString

/**
 * Chrome's CRLSet component as an opt-in source (crlset.md): where the update check goes, the hosts a CRX may come
 * from, the two pins its CRX3 proofs must carry, the `User-Agent`, the source id and the cohort. No preset and no
 * default configuration fetches a CRLSet: a consumer opts in with `sources { crlSet(ChromeCrlSet.FULL) }` or
 * [ANDROID_LOW_MEMORY], which differ only in the cohort ("Auto full" and "Auto androidlowmem"), and [newBuilder] keeps
 * it. Recommended: [FULL] for backends, [ANDROID_LOW_MEMORY] for Android apps.
 *
 * A value type: equality is by content. A configuration input only, with no public getters: the engine reads its
 * values, as it reads [MozillaRemoteSettings]'s. The https and no-userinfo rule on [Builder.updateUrl] is checked when
 * the `Revokt` is built (spec §4 R); [Builder.build] checks the allowed domains and the pins.
 */
public class ChromeCrlSet private constructor(
    builder: Builder,
) {
    // The constructor takes its Builder, so the accessor Kotlin emits for the nested Builder keeps one signature as
    // fields are added (the class is growable).

    /**
     * The update check's base, to which the check's query is appended (crlset.md "The update check"); `Revokt.Builder`
     * checks it under spec §4's R source-URL rule.
     */
    @RevoktInternalApi
    public val updateUrl: String = builder.updateUrl

    /**
     * The domains a CRX's host must be under, read as [MozillaRemoteSettings]'s allowed domains are: a host is allowed
     * when it equals an entry or ends with `.` and an entry, compared exactly. Default `google.com` and `gvt1.com`.
     */
    internal val allowedDomains: Set<String> = buildSet { addAll(builder.allowedDomains) }

    /** The CRLSet key's SPKI SHA-256 (Chromium's `kCrlSetPublicKeySHA256`): the required CRX3 proof, and the app id. */
    internal val crlSetKeySha256: ByteString = builder.crlSetKeySha256

    /** Google's CRX3 publisher key's SPKI SHA-256 (Chromium's `kPublisherKeyHash`): the publisher proof. */
    internal val publisherKeySha256: ByteString = builder.publisherKeySha256

    /** The `User-Agent` sent with both requests. */
    internal val userAgent: String = builder.userAgent

    /** The source's name: its `updater.json` key and `SyncResult.sourceId`. Default `chrome-crlset`. */
    internal val sourceId: String = builder.sourceId

    /** The cohort the update check asks for, which also names the store's keys (crlset.md "The cohort"). */
    internal val cohort: Cohort = builder.cohort

    init {
        for (domain in allowedDomains) {
            require(StrictUrl.isHostName(domain)) {
                "allowedDomains entry \"$domain\" is not a DNS host name: LDH labels of 1 to 63 characters that " +
                    "start and end with a letter or digit, separated by single dots, at most 253 characters, no " +
                    "trailing dot, and a last label that starts with a letter (crlset.md, spec §4)"
            }
            require('.' in domain) {
                "allowedDomains entry \"$domain\" is a single label, which would allow a whole top-level domain " +
                    "(crlset.md, spec §4)"
            }
        }
        require(crlSetKeySha256.size == SHA256_BYTES) { "crlSetKeySha256 is not a SHA-256 (crlset.md)" }
        require(publisherKeySha256.size == SHA256_BYTES) { "publisherKeySha256 is not a SHA-256 (crlset.md)" }
        // One proof would satisfy both required-key clauses of CRX3 verification (#540's review).
        require(crlSetKeySha256 != publisherKeySha256) {
            "crlSetKeySha256 equals publisherKeySha256: a CRX must carry two distinct proofs (crlset.md)"
        }
    }

    /**
     * The CRLSet component's id, `hfnkpimlhhgieaddgfemjhofmfblmnib` with the default pin: the first 16 bytes of
     * [crlSetKeySha256], each nibble as a letter from `a` to `p` (Chromium's `crx_file::id_util`).
     */
    internal val appId: String =
        buildString {
            for (i in 0 until APP_ID_BYTES) {
                val b = crlSetKeySha256[i].toInt() and BYTE_MASK
                append('a' + (b ushr NIBBLE_BITS))
                append('a' + (b and NIBBLE_MASK))
            }
        }

    /** A builder holding this source's values, its cohort included. */
    public fun newBuilder(): Builder =
        Builder
            .of(cohort)
            .updateUrl(updateUrl)
            .allowedDomains(allowedDomains)
            .crlSetKeySha256(crlSetKeySha256.toByteArray())
            .publisherKeySha256(publisherKeySha256.toByteArray())
            .userAgent(userAgent)
            .sourceId(sourceId)

    override fun equals(other: Any?): Boolean = other is ChromeCrlSet && fields() == other.fields()

    override fun hashCode(): Int = fields().hashCode()

    override fun toString(): String =
        "ChromeCrlSet(cohort=$cohort, updateUrl=$updateUrl, allowedDomains=$allowedDomains, " +
            "crlSetKeySha256=${crlSetKeySha256.hex()}, publisherKeySha256=${publisherKeySha256.hex()}, " +
            "userAgent=$userAgent, sourceId=$sourceId)"

    private fun fields(): List<Any?> =
        listOf(cohort, updateUrl, allowedDomains, crlSetKeySha256, publisherKeySha256, userAgent, sourceId)

    /**
     * Google's two CRLSet cohorts (crlset.md "The cohort"): [tag] is the update check's `tag`, and [segment] the store's
     * key segment in place of a CRLite channel (`crlset/full/`, `crlset/android-low-memory/`).
     */
    internal enum class Cohort(
        val tag: String?,
        val segment: String,
    ) {
        FULL("force_full", "full"),
        ANDROID_LOW_MEMORY(null, "android-low-memory"),
    }

    /**
     * Builds a [ChromeCrlSet] from a preset's values through [newBuilder], keeping its cohort. [build] throws
     * [IllegalArgumentException] for an [allowedDomains] entry that is a single label or not a DNS host name (as
     * [MozillaRemoteSettings.Builder.build]), a pin that is not 32 bytes, and two equal pins.
     */
    public class Builder private constructor(
        internal val cohort: Cohort,
    ) {
        internal var updateUrl: String = DEFAULT_UPDATE_URL
            private set
        internal var allowedDomains: Set<String> = DEFAULT_ALLOWED_DOMAINS
            private set
        internal var crlSetKeySha256: ByteString = CRLSET_KEY_SHA256
            private set
        internal var publisherKeySha256: ByteString = PUBLISHER_KEY_SHA256
            private set
        internal var userAgent: String = DEFAULT_USER_AGENT
            private set
        internal var sourceId: String = DEFAULT_SOURCE_ID
            private set

        /** The update check's base URL: default `https://clients2.google.com/service/update2/crx`. */
        public fun updateUrl(url: String): Builder = apply { updateUrl = url }

        /** Replaces the allowed CRX hosts' domains with a copy of [domains]. */
        public fun allowedDomains(domains: Set<String>): Builder = apply { allowedDomains = domains.toSet() }

        /** The CRLSet key's SPKI SHA-256, a copy of [hash]. */
        public fun crlSetKeySha256(hash: ByteArray): Builder = apply { crlSetKeySha256 = hash.toByteString() }

        /** The CRX3 publisher key's SPKI SHA-256, a copy of [hash]. */
        public fun publisherKeySha256(hash: ByteArray): Builder = apply { publisherKeySha256 = hash.toByteString() }

        public fun userAgent(ua: String): Builder = apply { userAgent = ua }

        public fun sourceId(id: String): Builder = apply { sourceId = id }

        public fun build(): ChromeCrlSet = ChromeCrlSet(this)

        internal companion object {
            /** The constructor is private because Java can call an `internal` one. */
            @JvmSynthetic
            internal fun of(cohort: Cohort): Builder = Builder(cohort)
        }
    }

    public companion object {
        private const val SHA256_BYTES = 32
        private const val APP_ID_BYTES = 16
        private const val BYTE_MASK = 0xFF
        private const val NIBBLE_BITS = 4
        private const val NIBBLE_MASK = 0x0F

        private const val DEFAULT_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
        private val DEFAULT_ALLOWED_DOMAINS = setOf("google.com", "gvt1.com")
        private const val DEFAULT_USER_AGENT = "revokt"
        private const val DEFAULT_SOURCE_ID = "chrome-crlset"

        /** Chromium's `kCrlSetPublicKeySHA256` (RSA-2048; crlset.md "The pins"). */
        private val CRLSET_KEY_SHA256: ByteString =
            "75daf8cb77684033654c97e5c51bcd817b1eeb112ce1a4338cf5725eedb84397".decodeHex()

        /** Chromium's `kPublisherKeyHash`, Google's CRX3 publisher key "ecdsa_2017_public" (P-256). */
        private val PUBLISHER_KEY_SHA256: ByteString =
            "61f7f2a6bfcf74cd0bc1fe2497cc9b04254c658f79f2145392867ea8366367cf".decodeHex()

        /** The "Auto full" cohort (`tag=force_full`): every serial, for backends. */
        @JvmField
        public val FULL: ChromeCrlSet = Builder.of(Cohort.FULL).build()

        /** The "Auto androidlowmem" cohort (no tag): the same blocked SPKIs and a small serial list, for Android apps. */
        @JvmField
        public val ANDROID_LOW_MEMORY: ChromeCrlSet = Builder.of(Cohort.ANDROID_LOW_MEMORY).build()
    }
}
