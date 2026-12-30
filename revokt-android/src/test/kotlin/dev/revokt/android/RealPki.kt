// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.android

import dev.revokt.RevoktTestingApi
import dev.revokt.testing.CertSpec
import dev.revokt.testing.SymKey
import dev.revokt.testing.SymName
import dev.revokt.testing.World
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Really signed P-256 certificates for the chain-cleaner tests: OkHttp's cleaner and revokt's port both verify every
 * link with `X509Certificate.verify`, so the certificates must carry real signatures. [render] signs a §9.1 world
 * (revokt-testing's `ChainGenerator`) with one real key per symbolic key, so the generated shapes (reordered,
 * duplicated, unrelated and decoy certificates) become real chains; a certificate the world leaves unsigned gets a
 * signature by a key no certificate holds.
 */
internal class RealPki {
    private val keys = HashMap<SymKey, KeyPair>()
    private val stranger: KeyPair = newKeys()
    private var serial = 0x1000

    /** A self-signed certificate named `CN=[cn]`: a CA, of [pathLen] when given, or with no basicConstraints unless [ca]. */
    fun root(
        cn: String,
        keys: KeyPair = newKeys(),
        ca: Boolean = true,
        pathLen: Int? = null,
    ): Issued {
        val name = name(cn)
        return Issued(certificate(name, name, keys, keys, if (ca) limits(pathLen) else null, serial++), keys, name)
    }

    /** A certificate `CN=[cn]` signed by [issuer] (its issuer field [issuer]'s subject), a CA when [ca]. */
    fun issue(
        cn: String,
        issuer: Issued,
        ca: Boolean,
        keys: KeyPair = newKeys(),
    ): Issued {
        val name = name(cn)
        return Issued(
            certificate(name, issuer.name, keys, issuer.keys, if (ca) limits() else null, serial++),
            keys,
            name,
        )
    }

    /** A certificate for [subject] with [subjectKeys], signed by [issuer] under [issuer]'s name. */
    fun issue(
        subject: Issued,
        issuer: Issued,
    ): Issued =
        Issued(
            certificate(subject.name, issuer.name, subject.keys, issuer.keys, limits(), serial++),
            subject.keys,
            subject.name,
        )

    /** [world]'s certificates, each signed with real keys: every DER the world holds maps to its real certificate. */
    fun render(world: World): Map<List<Byte>, X509Certificate> =
        world.specs.associate { spec -> spec.der.toList() to x509(real(spec)) }

    private fun real(spec: CertSpec): ByteArray {
        val subjectKeys = keyOf(spec.key)
        val signer = spec.signer?.let(::keyOf) ?: stranger
        return certificate(
            spec.subject.der(),
            spec.issuer.der(),
            subjectKeys,
            signer,
            if (spec.ca) limits() else null,
            spec.serial,
            spec,
        )
    }

    private fun keyOf(key: SymKey): KeyPair = keys.getOrPut(key, ::newKeys)

    class Issued(
        val der: ByteArray,
        val keys: KeyPair,
        val name: ByteArray,
    ) {
        val x509: X509Certificate = x509(der)
    }

    companion object {
        private val ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))

        fun newKeys(curve: String = "secp256r1"): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

        fun x509(der: ByteArray): X509Certificate =
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate

        /** A Name with one CN, as SymName writes it. */
        fun name(cn: String): ByteArray = SymName(cn).der()

        /** A CA's BasicConstraints, with [pathLen] when given. */
        private fun limits(pathLen: Int? = null): ByteArray =
            seq(tlv(0x01, byteArrayOf(-1)), pathLen?.let { tlv(0x02, byteArrayOf(it.toByte())) } ?: ByteArray(0))

        private fun certificate(
            subject: ByteArray,
            issuer: ByteArray,
            subjectKeys: KeyPair,
            signerKeys: KeyPair,
            basicConstraints: ByteArray?,
            serial: Int,
            spec: CertSpec? = null,
        ): ByteArray {
            val spki = subjectKeys.public.encoded
            val extensions =
                buildList {
                    if (basicConstraints != null) {
                        add(seq(oid("2.5.29.19"), tlv(0x01, byteArrayOf(-1)), tlv(0x04, basicConstraints)))
                    }
                    if (spec?.keyIdentifiers == true) {
                        add(seq(oid("2.5.29.14"), tlv(0x04, tlv(0x04, keyId(spki)))))
                        if (signerKeys !== subjectKeys) {
                            add(seq(oid("2.5.29.35"), tlv(0x04, seq(tlv(0x80, keyId(signerKeys.public.encoded))))))
                        }
                    }
                }
            val tbs =
                seq(
                    tlv(0xa0, tlv(0x02, byteArrayOf(2))),
                    tlv(0x02, BigInteger.valueOf(serial.toLong()).toByteArray()),
                    ECDSA_SHA256,
                    issuer,
                    seq(tlv(0x17, "260101000000Z".encodeToByteArray()), tlv(0x17, "360101000000Z".encodeToByteArray())),
                    subject,
                    spki,
                    if (extensions.isEmpty()) ByteArray(0) else tlv(0xa3, seq(*extensions.toTypedArray())),
                )
            val signature =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(signerKeys.private)
                    update(tbs)
                    sign()
                }
            return seq(tbs, ECDSA_SHA256, tlv(0x03, byteArrayOf(0) + signature))
        }

        private fun keyId(spki: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(spki).copyOf(20)

        fun tlv(
            tag: Int,
            vararg parts: ByteArray,
        ): ByteArray {
            val content = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
            val out = ByteArrayOutputStream()
            out.write(tag)
            val n = content.size
            when {
                n < 0x80 -> {
                    out.write(n)
                }

                n < 0x100 -> {
                    out.write(0x81)
                    out.write(n)
                }

                n < 0x10000 -> {
                    out.write(0x82)
                    out.write(n shr 8)
                    out.write(n and 0xff)
                }

                else -> {
                    out.write(0x83)
                    out.write(n shr 16)
                    out.write((n shr 8) and 0xff)
                    out.write(n and 0xff)
                }
            }
            out.write(content)
            return out.toByteArray()
        }

        fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, *parts)

        fun oid(dotted: String): ByteArray {
            val arcs = dotted.split('.').map { it.toLong() }
            val out = ByteArrayOutputStream()
            out.write((arcs[0] * 40 + arcs[1]).toInt())
            for (arc in arcs.drop(2)) {
                val groups = ArrayList<Int>()
                var v = arc
                do {
                    groups.add(0, (v and 0x7f).toInt())
                    v = v shr 7
                } while (v > 0)
                groups.forEachIndexed { i, g -> out.write(if (i < groups.size - 1) g or 0x80 else g) }
            }
            return tlv(0x06, out.toByteArray())
        }
    }
}
