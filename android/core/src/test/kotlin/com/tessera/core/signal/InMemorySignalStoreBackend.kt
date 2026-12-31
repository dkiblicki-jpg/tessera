package com.tessera.core.signal

import java.util.concurrent.ConcurrentHashMap

/**
 * Test-only storage backend. It stores the same serialized libsignal records
 * as the SQLCipher backend; no cryptographic operation is mocked.
 */
class InMemorySignalStoreBackend : SignalStoreBackend {
    private var localIdentity: ByteArray? = null
    private var registrationId: Int? = null
    private val identities = ConcurrentHashMap<String, StoredIdentity>()
    private val changes = ConcurrentHashMap<String, StoredKeyChange>()
    private val preKeys = ConcurrentHashMap<Int, ByteArray>()
    private val signedPreKeys = ConcurrentHashMap<Int, ByteArray>()
    private val kyberPreKeys = ConcurrentHashMap<Int, ByteArray>()
    private val kyberUsed = ConcurrentHashMap<Int, Boolean>()
    private val sessions = ConcurrentHashMap<String, ByteArray>()
    private val senderKeys = ConcurrentHashMap<String, ByteArray>()

    @Synchronized
    override fun loadLocalIdentity(): ByteArray? = localIdentity

    @Synchronized
    override fun storeLocalIdentity(serialized: ByteArray) {
        localIdentity = serialized
    }

    @Synchronized
    override fun loadRegistrationId(): Int? = registrationId

    @Synchronized
    override fun storeRegistrationId(registrationId: Int) {
        this.registrationId = registrationId
    }

    @Synchronized
    override fun loadIdentity(address: String): StoredIdentity? = identities[address]

    @Synchronized
    override fun saveIdentity(
        address: String,
        key: ByteArray,
        now: Long,
    ): IdentitySaveResult {
        val previous = identities[address]
        if (previous == null) {
            identities[address] = StoredIdentity(key, verified = false)
            return IdentitySaveResult(replaced = false, previousKey = null)
        }
        if (previous.key.contentEquals(key)) {
            return IdentitySaveResult(replaced = false, previousKey = null)
        }
        identities[address] = StoredIdentity(key, verified = false)
        changes[address] = StoredKeyChange(
            oldKey = previous.key,
            newKey = key,
            detectedAt = now,
            verified = false,
        )
        return IdentitySaveResult(replaced = true, previousKey = previous.key)
    }

    @Synchronized
    override fun keyChange(address: String): StoredKeyChange? = changes[address]

    @Synchronized
    override fun markIdentityVerified(address: String) {
        identities[address]?.let { identity ->
            identities[address] = identity.copy(verified = true)
        }
        changes[address]?.let { change ->
            changes[address] = change.copy(verified = true)
        }
    }

    override fun loadPreKey(id: Int): ByteArray? = preKeys[id]
    override fun storePreKey(id: Int, record: ByteArray) {
        preKeys[id] = record
    }
    override fun containsPreKey(id: Int): Boolean = preKeys.containsKey(id)
    override fun removePreKey(id: Int) {
        preKeys.remove(id)
    }

    override fun loadSignedPreKey(id: Int): ByteArray? = signedPreKeys[id]
    override fun loadSignedPreKeys(): List<ByteArray> = signedPreKeys.values.toList()
    override fun storeSignedPreKey(id: Int, record: ByteArray) {
        signedPreKeys[id] = record
    }
    override fun containsSignedPreKey(id: Int): Boolean = signedPreKeys.containsKey(id)
    override fun removeSignedPreKey(id: Int) {
        signedPreKeys.remove(id)
    }

    override fun loadKyberPreKey(id: Int): ByteArray? = kyberPreKeys[id]
    override fun loadKyberPreKeys(): List<ByteArray> = kyberPreKeys.values.toList()
    override fun storeKyberPreKey(id: Int, record: ByteArray) {
        kyberPreKeys[id] = record
        kyberUsed[id] = false
    }
    override fun containsKyberPreKey(id: Int): Boolean = kyberPreKeys.containsKey(id)
    override fun markKyberPreKeyUsed(id: Int) {
        kyberUsed[id] = true
    }
    override fun hasKyberPreKeyBeenUsed(id: Int): Boolean = kyberUsed[id] == true

    override fun loadSession(address: String): ByteArray? = sessions[address]
    override fun listSessionAddresses(): List<String> = sessions.keys.toList()
    override fun storeSession(address: String, record: ByteArray) {
        sessions[address] = record
    }
    override fun containsSession(address: String): Boolean = sessions.containsKey(address)
    override fun deleteSession(address: String) {
        sessions.remove(address)
    }
    override fun deleteAllSessions(name: String) {
        sessions.keys.removeIf { it.startsWith("$name:") }
    }

    override fun loadSenderKey(address: String, distributionId: String): ByteArray? =
        senderKeys["$address#$distributionId"]

    override fun storeSenderKey(address: String, distributionId: String, record: ByteArray) {
        senderKeys["$address#$distributionId"] = record
    }
}
