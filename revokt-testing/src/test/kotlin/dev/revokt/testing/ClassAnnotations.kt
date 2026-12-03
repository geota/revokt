// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import java.io.DataInputStream

/**
 * The descriptors of the annotations on [type] itself, visible and invisible, read from its class file: revokt's opt-in
 * markers have `BINARY` retention, which Java reflection does not see. A minimal JVMS §4 reader: the constant pool,
 * then the fields and methods skipped, then the class's own attributes.
 */
internal fun classAnnotations(type: Class<*>): Set<String> {
    val resource = type.name.replace('.', '/') + ".class"
    val stream = checkNotNull(type.classLoader.getResourceAsStream(resource)) { "no class file for $type" }
    return DataInputStream(stream.buffered()).use { ClassFileReader(it).annotations() }
}

private class ClassFileReader(
    private val input: DataInputStream,
) {
    private val utf8 = HashMap<Int, String>()

    fun annotations(): Set<String> {
        check(input.readInt() == MAGIC) { "not a class file" }
        input.readUnsignedShort()
        input.readUnsignedShort()
        constantPool()
        input.readUnsignedShort() // access flags
        input.readUnsignedShort() // this
        input.readUnsignedShort() // super
        repeat(input.readUnsignedShort()) { input.readUnsignedShort() } // interfaces
        repeat(2) {
            // fields, then methods
            repeat(input.readUnsignedShort()) {
                repeat(3) { input.readUnsignedShort() }
                skipAttributes()
            }
        }
        val out = HashSet<String>()
        repeat(input.readUnsignedShort()) {
            val name = utf8.getValue(input.readUnsignedShort())
            val length = input.readInt()
            if (name == "RuntimeVisibleAnnotations" || name == "RuntimeInvisibleAnnotations") {
                repeat(input.readUnsignedShort()) { out += annotation() }
            } else {
                input.skipNBytes(length.toLong())
            }
        }
        return out
    }

    private fun constantPool() {
        val count = input.readUnsignedShort()
        var i = 1
        while (i < count) {
            when (val tag = input.readUnsignedByte()) {
                1 -> {
                    utf8[i] = input.readUTF()
                }

                3, 4 -> {
                    input.readInt()
                }

                5, 6 -> {
                    input.readLong()
                    i++
                }

                7, 8, 16, 19, 20 -> {
                    input.readUnsignedShort()
                }

                9, 10, 11, 12, 17, 18 -> {
                    input.readInt()
                }

                15 -> {
                    input.readUnsignedByte()
                    input.readUnsignedShort()
                }

                else -> {
                    error("constant pool tag $tag")
                }
            }
            i++
        }
    }

    private fun skipAttributes() {
        repeat(input.readUnsignedShort()) {
            input.readUnsignedShort()
            input.skipNBytes(input.readInt().toLong())
        }
    }

    /** One annotation: its type descriptor, its element values skipped. */
    private fun annotation(): String {
        val type = utf8.getValue(input.readUnsignedShort())
        repeat(input.readUnsignedShort()) {
            input.readUnsignedShort()
            elementValue()
        }
        return type
    }

    private fun elementValue() {
        when (val tag = input.readUnsignedByte().toChar()) {
            'B', 'C', 'D', 'F', 'I', 'J', 'S', 'Z', 's', 'c' -> input.readUnsignedShort()
            'e' -> repeat(2) { input.readUnsignedShort() }
            '@' -> annotation()
            '[' -> repeat(input.readUnsignedShort()) { elementValue() }
            else -> error("element value tag $tag")
        }
    }

    private companion object {
        const val MAGIC = 0xCAFEBABE.toInt()
    }
}
