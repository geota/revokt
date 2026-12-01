// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.fetch

import dev.revokt.RevoktInternalApi
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The Android runtime probe (spec §4 R `PLATFORM_TRUST_MISMATCH`, which R `CIO_ON_ANDROID` shares): `android.os.Build`
 * resolves and `Build.VERSION.SDK_INT > 0`. The classes are defined in a loader of the test's own, so no other test in
 * this module sees an Android runtime.
 */
@Timeout(60)
class AndroidRuntimeTest {
    @Test
    fun `a plain JVM is not Android`() {
        assertFalse(isAndroidRuntime())
        assertFalse(isAndroidRuntime(FakeAndroid(sdkInt = null, build = false)))
    }

    @Test
    fun `android os Build with SDK_INT above 0 is Android`() {
        assertTrue(isAndroidRuntime(FakeAndroid(sdkInt = 34)))
        assertTrue(isAndroidRuntime(FakeAndroid(sdkInt = 1)))
    }

    @Test
    fun `SDK_INT 0, a missing VERSION or a missing Build is not Android`() {
        assertFalse(isAndroidRuntime(FakeAndroid(sdkInt = 0)))
        assertFalse(isAndroidRuntime(FakeAndroid(sdkInt = -1)))
        assertFalse(isAndroidRuntime(FakeAndroid(sdkInt = null)))
        assertFalse(isAndroidRuntime(FakeAndroid(sdkInt = 34, build = false)))
    }

    /** Defines `android.os.Build` (when [build]) and `android.os.Build$VERSION` with `SDK_INT` (when [sdkInt] is set). */
    private class FakeAndroid(
        private val sdkInt: Int?,
        private val build: Boolean = true,
    ) : ClassLoader(null) {
        override fun findClass(name: String): Class<*> {
            val bytes =
                when {
                    name == "android.os.Build" && build -> {
                        classFile("android/os/Build", sdkInt = null)
                    }

                    name == "android.os.Build\$VERSION" && sdkInt != null -> {
                        classFile(
                            "android/os/Build\$VERSION",
                            sdkInt,
                        )
                    }

                    else -> {
                        throw ClassNotFoundException(name)
                    }
                }
            return defineClass(name, bytes, 0, bytes.size)
        }
    }

    private companion object {
        /**
         * A minimal class file: a public class [internalName] extending Object, with no methods and, when [sdkInt] is
         * set, one `public static final int SDK_INT` whose `ConstantValue` is [sdkInt] (so no initialiser is needed).
         */
        fun classFile(
            internalName: String,
            sdkInt: Int?,
        ): ByteArray {
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { out ->
                out.writeInt(0xCAFEBABE.toInt())
                out.writeShort(0)
                out.writeShort(JAVA_8)
                // Constant pool: 1 this name, 2 this class, 3 Object name, 4 Object class, then the field's entries.
                out.writeShort(if (sdkInt == null) 5 else 9)
                out.utf8(internalName)
                out.classRef(1)
                out.utf8("java/lang/Object")
                out.classRef(3)
                if (sdkInt != null) {
                    out.utf8("SDK_INT") // 5
                    out.utf8("I") // 6
                    out.utf8("ConstantValue") // 7
                    out.writeByte(CONSTANT_INTEGER) // 8
                    out.writeInt(sdkInt)
                }
                out.writeShort(ACC_PUBLIC or ACC_SUPER)
                out.writeShort(2)
                out.writeShort(4)
                out.writeShort(0) // interfaces
                if (sdkInt == null) {
                    out.writeShort(0)
                } else {
                    out.writeShort(1)
                    out.writeShort(ACC_PUBLIC or ACC_STATIC or ACC_FINAL)
                    out.writeShort(5)
                    out.writeShort(6)
                    out.writeShort(1) // one attribute: ConstantValue
                    out.writeShort(7)
                    out.writeInt(2)
                    out.writeShort(8)
                }
                out.writeShort(0) // methods
                out.writeShort(0) // attributes
            }
            return bytes.toByteArray()
        }

        fun DataOutputStream.utf8(value: String) {
            writeByte(CONSTANT_UTF8)
            writeUTF(value)
        }

        fun DataOutputStream.classRef(nameIndex: Int) {
            writeByte(CONSTANT_CLASS)
            writeShort(nameIndex)
        }

        const val JAVA_8 = 52
        const val CONSTANT_UTF8 = 1
        const val CONSTANT_INTEGER = 3
        const val CONSTANT_CLASS = 7
        const val ACC_PUBLIC = 0x0001
        const val ACC_STATIC = 0x0008
        const val ACC_FINAL = 0x0010
        const val ACC_SUPER = 0x0020
    }
}
