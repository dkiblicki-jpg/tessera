package com.tessera.core.signal

/**
 * Raw persistence contract for the libsignal protocol store. Implementations
 * only store serialized libsignal records; they never create keys or implement
 * ratchet logic.
 */
interface SignalStoreBackend {
    fun loadLocalIdentity(): ByteArray?
    fun storeLocalIdentity(serialized: ByteArray)
    fun loadRegistrationId(): Int?
    fun storeRegistrationId(registrationId: Int)

    fun loadIdentity(address: String): StoredIdentity?
    fun saveIdentity(address: String, key: ByteArray, now: Long): IdentitySaveResult
    fun keyChange(address: String): StoredKeyChange?
    fun markIdentityVerified(address: String)

    fun loadPreKey(id: Int): ByteArray?
    fun storePreKey(id: Int, record: ByteArray)
    fun containsPreKey(id: Int): Boolean
    fun removePreKey(id: Int)

    fun loadSignedPreKey(id: Int): ByteArray?
    fun loadSignedPreKeys(): List<ByteArray>
    fun storeSignedPreKey(id: Int, record: ByteArray)
    fun containsSignedPreKey(id: Int): Boolean
    fun removeSignedPreKey(id: Int)

    fun loadKyberPreKey(id: Int): ByteArray?
    fun loadKyberPreKeys(): List<ByteArray>
    fun storeKyberPreKey(id: Int, record: ByteArray)
    fun containsKyberPreKey(id: Int): Boolean
    fun markKyberPreKeyUsed(id: Int)
    fun hasKyberPreKeyBeenUsed(id: Int): Boolean

    fun loadSession(address: String): ByteArray?
    fun listSessionAddresses(): List<String>
    fun storeSession(address: String, record: ByteArray)
    fun containsSession(address: String): Boolean
    fun deleteSession(address: String)
    fun deleteAllSessions(name: String)

    fun loadSenderKey(address: String, distributionId: String): ByteArray?
    fun storeSenderKey(address: String, distributionId: String, record: ByteArray)
}

data class StoredIdentity(
    val key: ByteArray,
    val verified: Boolean,
)

data class IdentitySaveResult(
    val replaced: Boolean,
    val previousKey: ByteArray?,
)

data class StoredKeyChange(
    val oldKey: ByteArray,
    val newKey: ByteArray,
    val detectedAt: Long,
    val verified: Boolean,
)
