package com.tessera.core.auth

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64

class RecoveryCodesTest {
    @Test
    fun generatesTenDistinct128BitCodesAndRunsHasherForEach() {
        val random = SecureRandom()
        val hasher = object : RecoveryCodeHasher {
            override fun hash(code: String): String = "test-hash:$code"
        }
        val set = RecoveryCodes.generate(random, hasher)
        assertEquals(10, set.codes.size)
        assertEquals(10, set.codes.toSet().size)
        assertEquals(10, set.hashes.size)
        set.codes.forEachIndexed { index, code ->
            assertEquals(16, Base32.decode(code).size)
            assertEquals("test-hash:$code", set.hashes[index])
        }
    }

    @Test
    fun argon2idHasherProducesPhcStringAtDocumentedParameters() {
        val hash = Argon2idRecoveryCodeHasher(SecureRandom()).hash("a-recovery-code")
        val parts = hash.split('$')
        assertEquals("", parts[0])
        assertEquals("argon2id", parts[1])
        assertEquals("v=19", parts[2])
        assertEquals("m=65536,t=3,p=1", parts[3])
        val decode = Base64.getDecoder()
        val salt = decode.decode(parts[4])
        val expected = decode.decode(parts[5])
        assertEquals(16, salt.size)
        assertEquals(32, expected.size)

        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(65_536)
            .withIterations(3)
            .withParallelism(1)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val actual = ByteArray(32)
        generator.generateBytes("a-recovery-code".toByteArray(Charsets.UTF_8), actual)
        assertArrayEquals(expected, actual)
        assertTrue(hash.startsWith("\$argon2id\$v=19\$m=65536,t=3,p=1\$"))
    }
}
