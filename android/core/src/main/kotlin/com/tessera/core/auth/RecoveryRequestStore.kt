package com.tessera.core.auth

import android.content.Context
import com.tessera.core.storage.AndroidKeystoreAes
import org.json.JSONObject
import java.util.Base64

/**
 * Pending 72-hour full-recovery request. The claim secret is a bearer secret
 * and must never be written to plaintext SharedPreferences.
 */
data class PendingRecoveryRequest(
    val requestId: String,
    val claimSecret: String,
    val notBefore: String,
)

interface RecoveryRequestStore {
    fun save(request: PendingRecoveryRequest)
    fun load(): PendingRecoveryRequest?
    fun clear()
}

class RecoveryStoreException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

/**
 * Stores the pending recovery request encrypted under a hardware-backed
 * Android Keystore AES key, in a separate preference file and key alias from
 * auth tokens. No plaintext claim secret is persisted or logged.
 */
class EncryptedRecoveryRequestStore(context: Context) : RecoveryRequestStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val aes = AndroidKeystoreAes(context, KEY_ALIAS)

    @Synchronized
    override fun save(request: PendingRecoveryRequest) {
        val json = JSONObject()
            .put("request_id", request.requestId)
            .put("claim_secret", request.claimSecret)
            .put("not_before", request.notBefore)
            .toString()
        val ciphertext = aes.encrypt(json.toByteArray(Charsets.UTF_8))
        prefs.edit()
            .putString(PENDING_PREF, Base64.getEncoder().encodeToString(ciphertext))
            .commit()
    }

    @Synchronized
    override fun load(): PendingRecoveryRequest? {
        val stored = prefs.getString(PENDING_PREF, null) ?: return null
        val plaintext = try {
            aes.decrypt(Base64.getDecoder().decode(stored))
        } catch (error: Exception) {
            throw RecoveryStoreException("Unable to decrypt pending recovery request", error)
        }
        return try {
            val json = JSONObject(String(plaintext, Charsets.UTF_8))
            PendingRecoveryRequest(
                requestId = json.getString("request_id"),
                claimSecret = json.getString("claim_secret"),
                notBefore = json.getString("not_before"),
            )
        } catch (error: Exception) {
            throw RecoveryStoreException("Malformed pending recovery request", error)
        }
    }

    @Synchronized
    override fun clear() {
        prefs.edit().remove(PENDING_PREF).commit()
        aes.deleteKey()
    }

    companion object {
        private const val PREFS_NAME = "tessera.recovery"
        private const val PENDING_PREF = "pending_v1"
        private const val KEY_ALIAS = "tessera.recovery.v1"
    }
}
