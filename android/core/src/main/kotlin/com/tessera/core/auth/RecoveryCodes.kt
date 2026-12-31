package com.tessera.core.auth

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.SecureRandom
import java.util.Base64

data class RecoveryCodeSet(
    val codes: List<String>,
    val hashes: List<String>,
)

interface RecoveryCodeHasher {
    fun hash(code: String): String
}

/**
 * Argon2id PHC encoder matching the parameters documented in
 * docs/crypto-spec.md: m=64 MiB, t=3, p=1, 16-byte salt, 32-byte output.
 *
 * The server stores only these encoded hashes and later verifies a recovered
 * plaintext code with the Node `argon2` package, which accepts this PHC format.
 */
class Argon2idRecoveryCodeHasher(
    private val random: SecureRandom = SecureRandom(),
    private val memoryKib: Int = DEFAULT_MEMORY_KIB,
    private val iterations: Int = DEFAULT_ITERATIONS,
    private val parallelism: Int = DEFAULT_PARALLELISM,
    private val hashBytes: Int = DEFAULT_HASH_BYTES,
    private val saltBytes: Int = DEFAULT_SALT_BYTES,
) : RecoveryCodeHasher {
    init {
        require(memoryKib >= 8 * parallelism) { "invalid Argon2 memory" }
        require(iterations >= 1) { "invalid Argon2 iterations" }
        require(parallelism >= 1) { "invalid Argon2 parallelism" }
        require(hashBytes in 16..64) { "invalid Argon2 output length" }
        require(saltBytes >= 8) { "invalid Argon2 salt length" }
    }

    override fun hash(code: String): String {
        val salt = ByteArray(saltBytes).also(random::nextBytes)
        val parameters = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(memoryKib)
            .withIterations(iterations)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(parameters)
        val output = ByteArray(hashBytes)
        generator.generateBytes(code.toByteArray(Charsets.UTF_8), output)
        val encoder = Base64.getEncoder().withoutPadding()
        return "$" + "argon2id" + "$" + "v=19" + "$" +
            "m=$memoryKib,t=$iterations,p=$parallelism" + "$" +
            encoder.encodeToString(salt) + "$" + encoder.encodeToString(output)
    }

    companion object {
        const val DEFAULT_MEMORY_KIB: Int = 64 * 1024
        const val DEFAULT_ITERATIONS: Int = 3
        const val DEFAULT_PARALLELISM: Int = 1
        const val DEFAULT_HASH_BYTES: Int = 32
        const val DEFAULT_SALT_BYTES: Int = 16
    }
}

/**
 * Generates 10 independent 128-bit codes and their Argon2id hashes. The
 * plaintext codes are returned once for the user to store; only the hashes
 * should be sent to the auth server.
 */
object RecoveryCodes {
    const val COUNT: Int = 10
    const val CODE_BYTES: Int = 16

    fun generate(
        random: SecureRandom = SecureRandom(),
        hasher: RecoveryCodeHasher = Argon2idRecoveryCodeHasher(),
    ): RecoveryCodeSet {
        val codes = List(COUNT) {
            Base32.encode(ByteArray(CODE_BYTES).also(random::nextBytes))
        }
        require(codes.toSet().size == COUNT) { "duplicate recovery code generated" }
        return RecoveryCodeSet(codes = codes, hashes = codes.map(hasher::hash))
    }
}
