package com.tessera.core.auth

/**
 * RFC 4648 base32 (A-Z, 2-7), no padding. This is an encoding utility only;
 * no cryptographic operation is implemented here.
 */
object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val output = StringBuilder((bytes.size * 8 + 4) / 5)
        var buffer = 0
        var bits = 0
        for (value in bytes) {
            buffer = (buffer shl 8) or (value.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                output.append(ALPHABET[(buffer shr bits) and 31])
            }
        }
        if (bits > 0) {
            output.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        }
        return output.toString()
    }

    fun decode(value: String): ByteArray {
        val normalized = value.trim().replace("=", "").replace("-", "").uppercase()
        if (normalized.isEmpty()) return ByteArray(0)
        val output = java.io.ByteArrayOutputStream((normalized.length * 5) / 8)
        var buffer = 0
        var bits = 0
        for (character in normalized) {
            val index = ALPHABET.indexOf(character)
            require(index >= 0) { "invalid base32 character" }
            buffer = (buffer shl 5) or index
            bits += 5
            if (bits >= 8) {
                bits -= 8
                output.write((buffer shr bits) and 0xff)
            }
        }
        return output.toByteArray()
    }
}
