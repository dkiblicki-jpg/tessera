package com.tessera.core.signal

import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.IdentityKeyPair
import org.signal.libsignal.protocol.InvalidKeyIdException
import org.signal.libsignal.protocol.NoSessionException
import org.signal.libsignal.protocol.ReusedBaseKeyException
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.state.SignalProtocolStore
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.groups.state.SenderKeyRecord
import org.signal.libsignal.protocol.state.IdentityKeyStore
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SessionRecord
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import java.security.SecureRandom
import java.util.UUID

/**
 * Complete libsignal [SignalProtocolStore] over an arbitrary backend.
 *
 * Key-change handling: libsignal's [IdentityKeyStore] API expects the store to
 * report replaced identities. We persist the first-seen key, and on a
 * replacement we record the old/new pair and mark it unverified. [isTrusted]
 * intentionally reports true so libsignal can complete the cryptographic
 * processing and surface the replacement; the application layer must never
 * send while [isKeyChangePending] is true. [markIdentityVerified] is the only
 * way to clear that state. This is TOFU plus explicit verification, not a
 * silent key change.
 */
class TesseraSignalProtocolStore(
    private val backend: SignalStoreBackend,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val random: SecureRandom = SecureRandom(),
) : SignalProtocolStore {

    @Synchronized
    override fun getIdentityKeyPair(): IdentityKeyPair {
        val existing = backend.loadLocalIdentity()
        if (existing != null) return IdentityKeyPair(existing)
        val generated = IdentityKeyPair.generate()
        backend.storeLocalIdentity(generated.serialize())
        return generated
    }

    @Synchronized
    override fun getLocalRegistrationId(): Int {
        backend.loadRegistrationId()?.let { return it }
        val id = random.nextInt(16383) + 1
        backend.storeRegistrationId(id)
        return id
    }

    @Synchronized
    override fun saveIdentity(
        address: SignalProtocolAddress,
        identityKey: IdentityKey,
    ): IdentityKeyStore.IdentityChange {
        val key = addressKey(address)
        val result = backend.saveIdentity(key, identityKey.serialize(), clock())
        return if (result.replaced) {
            IdentityKeyStore.IdentityChange.REPLACED_EXISTING
        } else {
            IdentityKeyStore.IdentityChange.NEW_OR_UNCHANGED
        }
    }

    /**
     * Reports true so libsignal can process the message and report the
     * replacement through saveIdentity. Application send paths call
     * isKeyChangePending and must stop on a pending change.
     */
    override fun isTrustedIdentity(
        address: SignalProtocolAddress,
        identityKey: IdentityKey,
        direction: IdentityKeyStore.Direction,
    ): Boolean = true

    override fun getIdentity(address: SignalProtocolAddress): IdentityKey? =
        backend.loadIdentity(addressKey(address))?.let { IdentityKey(it.key) }

    override fun loadPreKey(preKeyId: Int): PreKeyRecord =
        backend.loadPreKey(preKeyId)?.let(::PreKeyRecord)
            ?: throw InvalidKeyIdException("prekey $preKeyId not found")

    override fun storePreKey(preKeyId: Int, record: PreKeyRecord) {
        backend.storePreKey(preKeyId, record.serialize())
    }

    override fun containsPreKey(preKeyId: Int): Boolean = backend.containsPreKey(preKeyId)

    override fun removePreKey(preKeyId: Int) {
        backend.removePreKey(preKeyId)
    }

    override fun loadSession(address: SignalProtocolAddress): SessionRecord {
        val serialized = backend.loadSession(addressKey(address)) ?: return SessionRecord()
        return SessionRecord(serialized)
    }

    override fun loadExistingSessions(
        addresses: MutableList<SignalProtocolAddress>,
    ): MutableList<SessionRecord> {
        val result = ArrayList<SessionRecord>(addresses.size)
        for (address in addresses) {
            val serialized = backend.loadSession(addressKey(address))
                ?: throw NoSessionException(address, "no session for ${address.name}")
            result += SessionRecord(serialized)
        }
        return result
    }

    override fun getSubDeviceSessions(name: String): MutableList<Int> {
        val prefix = "$name:"
        return backend.listSessionAddresses()
            .filter { it.startsWith(prefix) }
            .mapNotNull { it.removePrefix(prefix).toIntOrNull() }
            .filter { it != 0 }
            .toMutableList()
    }

    override fun storeSession(address: SignalProtocolAddress, record: SessionRecord) {
        backend.storeSession(addressKey(address), record.serialize())
    }

    override fun containsSession(address: SignalProtocolAddress): Boolean =
        backend.containsSession(addressKey(address))

    override fun deleteSession(address: SignalProtocolAddress) {
        backend.deleteSession(addressKey(address))
    }

    override fun deleteAllSessions(name: String) {
        backend.deleteAllSessions(name)
    }

    override fun loadSignedPreKey(signedPreKeyId: Int): SignedPreKeyRecord =
        backend.loadSignedPreKey(signedPreKeyId)?.let(::SignedPreKeyRecord)
            ?: throw InvalidKeyIdException("signed prekey $signedPreKeyId not found")

    override fun loadSignedPreKeys(): MutableList<SignedPreKeyRecord> =
        backend.loadSignedPreKeys().map(::SignedPreKeyRecord).toMutableList()

    override fun storeSignedPreKey(signedPreKeyId: Int, record: SignedPreKeyRecord) {
        backend.storeSignedPreKey(signedPreKeyId, record.serialize())
    }

    override fun containsSignedPreKey(signedPreKeyId: Int): Boolean =
        backend.containsSignedPreKey(signedPreKeyId)

    override fun removeSignedPreKey(signedPreKeyId: Int) {
        backend.removeSignedPreKey(signedPreKeyId)
    }

    override fun loadKyberPreKey(kyberPreKeyId: Int): KyberPreKeyRecord =
        backend.loadKyberPreKey(kyberPreKeyId)?.let(::KyberPreKeyRecord)
            ?: throw InvalidKeyIdException("kyber prekey $kyberPreKeyId not found")

    override fun loadKyberPreKeys(): MutableList<KyberPreKeyRecord> =
        backend.loadKyberPreKeys().map(::KyberPreKeyRecord).toMutableList()

    override fun storeKyberPreKey(kyberPreKeyId: Int, record: KyberPreKeyRecord) {
        backend.storeKyberPreKey(kyberPreKeyId, record.serialize())
    }

    override fun containsKyberPreKey(kyberPreKeyId: Int): Boolean =
        backend.containsKyberPreKey(kyberPreKeyId)

    override fun markKyberPreKeyUsed(
        kyberPreKeyId: Int,
        signedPreKeyId: Int,
        baseKey: ECPublicKey,
    ) {
        if (backend.hasKyberPreKeyBeenUsed(kyberPreKeyId)) {
            throw ReusedBaseKeyException()
        }
        backend.markKyberPreKeyUsed(kyberPreKeyId)
    }

    fun hasKyberPreKeyBeenUsed(kyberPreKeyId: Int): Boolean =
        backend.hasKyberPreKeyBeenUsed(kyberPreKeyId)

    override fun storeSenderKey(
        sender: SignalProtocolAddress,
        distributionId: UUID,
        record: SenderKeyRecord,
    ) {
        backend.storeSenderKey(addressKey(sender), distributionId.toString(), record.serialize())
    }

    override fun loadSenderKey(
        sender: SignalProtocolAddress,
        distributionId: UUID,
    ): SenderKeyRecord? =
        backend.loadSenderKey(addressKey(sender), distributionId.toString())
            ?.let(::SenderKeyRecord)

    fun isKeyChangePending(address: SignalProtocolAddress): Boolean =
        backend.keyChange(addressKey(address))?.verified == false

    fun keyChange(address: SignalProtocolAddress): StoredKeyChange? =
        backend.keyChange(addressKey(address))

    fun isIdentityVerified(address: SignalProtocolAddress): Boolean =
        backend.loadIdentity(addressKey(address))?.verified == true

    /** Clears the warning only after the user has compared the safety number. */
    fun markIdentityVerified(address: SignalProtocolAddress) {
        backend.markIdentityVerified(addressKey(address))
    }

    fun knownIdentity(address: SignalProtocolAddress): IdentityKey? =
        backend.loadIdentity(addressKey(address))?.let { IdentityKey(it.key) }

    companion object {
        fun addressKey(address: SignalProtocolAddress): String =
            "${address.name}:${address.deviceId}"
    }
}
