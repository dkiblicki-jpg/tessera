package com.tessera.core.storage

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.security.ProviderException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * AES-256-GCM key whose raw bytes live only in Android Keystore. StrongBox is
 * requested when the device advertises it; otherwise the TEE-backed Keystore
 * key may be used. A software-only Keystore key is rejected.
 *
 * There is deliberately no software fallback in production. If no
 * hardware-backed key can be created, [HardwareKeyUnavailableException] is
 * thrown and the caller must refuse to open local storage.
 */
internal class AndroidKeystoreAes(
    private val context: Context,
    private val alias: String,
) {
    private val random = SecureRandom()

    @Synchronized
    fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(alias, null)
        if (existing is SecretKey) {
            if (!isHardwareBacked(existing)) {
                keyStore.deleteEntry(alias)
                throw HardwareKeyUnavailableException(
                    "Keystore key $alias is not hardware-backed; refusing production storage",
                )
            }
            return existing
        }

        var strongBoxAttempted = false
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            strongBoxAttempted = true
            try {
                val key = generate(preferStrongBox = true)
                if (isHardwareBacked(key)) return key
                keyStore.deleteEntry(alias)
            } catch (_: StrongBoxUnavailableException) {
                // StrongBox is available in principle but busy/unavailable for
                // this alias; TEE-backed Keystore remains hardware-backed.
            } catch (_: ProviderException) {
                // Same as above. Do not fall back to software; the final key
                // is checked with isInsideSecureHardware below.
            }
        }

        val key = try {
            generate(preferStrongBox = false)
        } catch (error: Exception) {
            if (strongBoxAttempted) {
                throw HardwareKeyUnavailableException(
                    "Unable to create a hardware-backed AES key (StrongBox attempted)",
                    error,
                )
            }
            throw HardwareKeyUnavailableException(
                "Unable to create a hardware-backed AES key",
                error,
            )
        }

        if (!isHardwareBacked(key)) {
            keyStore.deleteEntry(alias)
            throw HardwareKeyUnavailableException(
                "Device created only a software Keystore key; refusing production storage",
            )
        }
        return key
    }

    fun encrypt(plaintext: ByteArray): ByteArray {
        val key = getOrCreateKey()
        val iv = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + ciphertext.size).also { out ->
            out[0] = FORMAT_VERSION
            iv.copyInto(out, 1)
            ciphertext.copyInto(out, 1 + iv.size)
        }
    }

    fun decrypt(blob: ByteArray): ByteArray {
        if (blob.isEmpty() || blob[0] != FORMAT_VERSION || blob.size <= 1 + 12 + 16) {
            throw HardwareKeyUnavailableException("Malformed hardware-encrypted value")
        }
        val key = getOrCreateKey()
        val iv = blob.copyOfRange(1, 1 + 12)
        val ciphertext = blob.copyOfRange(1 + 12, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    @Synchronized
    fun deleteKey() {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    private fun generate(preferStrongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (preferStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    private fun isHardwareBacked(key: SecretKey): Boolean {
        return try {
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            info.isInsideSecureHardware
        } catch (_: Exception) {
            // If the platform cannot prove hardware backing, fail closed.
            false
        }
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val FORMAT_VERSION: Byte = 1
    }
}

class HardwareKeyUnavailableException(
    message: String,
    cause: Throwable? = null,
) : IllegalStateException(message, cause)

/**
 * Hardware-wrapped 256-bit database DEK. The wrapped value may be stored in
 * SharedPreferences; the plaintext DEK never is. Losing/removing the Keystore
 * key crypto-erases the database.
 */
class HardwareKeyVault(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val aes = AndroidKeystoreAes(context, KEY_ALIAS)

    @Synchronized
    fun getOrCreateDek(): ByteArray {
        val stored = prefs.getString(DEK_PREF, null)
        if (stored != null) {
            val wrapped = Base64.getDecoder().decode(stored)
            val dek = try {
                aes.decrypt(wrapped)
            } catch (error: Exception) {
                throw HardwareKeyUnavailableException(
                    "Unable to unwrap local database key; refusing to regenerate",
                    error,
                )
            }
            if (dek.size != 32) {
                throw HardwareKeyUnavailableException("Invalid local database key length")
            }
            return dek
        }

        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val wrapped = aes.encrypt(dek)
        prefs.edit().putString(DEK_PREF, Base64.getEncoder().encodeToString(wrapped)).apply()
        return dek
    }

    /**
     * Removes the wrapped DEK and the Keystore key. Local DB ciphertext becomes
     * unrecoverable; caller must also close/delete the DB files.
     */
    @Synchronized
    fun wipe() {
        prefs.edit().remove(DEK_PREF).commit()
        aes.deleteKey()
    }

    companion object {
        private const val PREFS_NAME = "tessera.keyvault"
        private const val KEY_ALIAS = "tessera.db.kek.v1"
        private const val DEK_PREF = "wrapped_dek_v1"
    }
}
