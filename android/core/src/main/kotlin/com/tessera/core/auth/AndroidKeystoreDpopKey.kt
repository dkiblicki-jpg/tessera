package com.tessera.core.auth

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.tessera.core.storage.HardwareKeyUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * P-256 DPoP key generated inside Android Keystore. The private key is
 * non-exportable and is used only through Signature. StrongBox is preferred;
 * software-only keys are refused.
 */
class AndroidKeystoreDpopKey private constructor(
    private val privateKey: PrivateKey,
    override val publicJwk: ECKey,
) : DpopSigningKey {
    override fun jwsSigner(): JWSSigner = ECDSASigner(privateKey, Curve.P_256)

    companion object {
        private const val ALIAS = "tessera.dpop.v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        fun getOrCreate(context: Context): AndroidKeystoreDpopKey {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = keyStore.getKey(ALIAS, null)
            if (existing is PrivateKey) {
                if (!isHardwareBacked(existing)) {
                    throw HardwareKeyUnavailableException(
                        "Existing DPoP key is not hardware-backed",
                    )
                }
                return fromPrivateKey(keyStore, existing)
            }

            if (context.packageManager.hasSystemFeature(
                    PackageManager.FEATURE_STRONGBOX_KEYSTORE,
                )
            ) {
                try {
                    generate(preferStrongBox = true)
                } catch (_: StrongBoxUnavailableException) {
                    // Fall through to TEE-backed Keystore.
                } catch (_: ProviderException) {
                    // Fall through; final key is hardware-checked.
                }
            }

            val key = keyStore.getKey(ALIAS, null) as? PrivateKey
                ?: generate(preferStrongBox = false)
            if (!isHardwareBacked(key)) {
                throw HardwareKeyUnavailableException(
                    "Keystore created only a software DPoP key; refusing reset",
                )
            }
            return fromPrivateKey(keyStore, key)
        }

        private fun generate(preferStrongBox: Boolean): PrivateKey {
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                ANDROID_KEYSTORE,
            )
            val builder = KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            if (preferStrongBox) builder.setIsStrongBoxBacked(true)
            generator.initialize(builder.build())
            return generator.generateKeyPair().private
        }

        private fun fromPrivateKey(
            keyStore: KeyStore,
            privateKey: PrivateKey,
        ): AndroidKeystoreDpopKey {
            val publicKey = keyStore.getCertificate(ALIAS)?.publicKey as? ECPublicKey
                ?: throw IllegalStateException("DPoP key certificate is missing")
            val jwk = ECKey.Builder(Curve.P_256, publicKey).build()
            return AndroidKeystoreDpopKey(privateKey, jwk)
        }

        private fun isHardwareBacked(key: PrivateKey): Boolean {
            return try {
                val factory = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                info.isInsideSecureHardware
            } catch (_: Exception) {
                false
            }
        }
    }
}
