package com.tessera.core.signal

import com.tessera.core.auth.DevicePreKey
import com.tessera.core.auth.PreKeyBundleView
import org.signal.libsignal.protocol.IdentityKey
import org.signal.libsignal.protocol.SessionBuilder
import org.signal.libsignal.protocol.SessionCipher
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.kem.KEMKeyPair
import org.signal.libsignal.protocol.kem.KEMKeyType
import org.signal.libsignal.protocol.kem.KEMPublicKey
import org.signal.libsignal.protocol.ecc.ECPublicKey
import org.signal.libsignal.protocol.message.CiphertextMessage
import org.signal.libsignal.protocol.message.PreKeySignalMessage
import org.signal.libsignal.protocol.message.SignalMessage
import org.signal.libsignal.protocol.state.KyberPreKeyRecord
import org.signal.libsignal.protocol.state.PreKeyBundle
import org.signal.libsignal.protocol.state.PreKeyRecord
import org.signal.libsignal.protocol.state.SignedPreKeyRecord
import org.signal.libsignal.protocol.ecc.ECKeyPair
import java.security.SecureRandom
import java.util.Base64

data class SignalCiphertext(
    val type: Int,
    val bytes: ByteArray,
)

data class PreKeyUploadMaterial(
    val signedPreKey: DevicePreKey,
    val kyberPreKey: DevicePreKey,
    val oneTimePreKeys: List<DevicePreKey>,
)

class KeyChangePendingException(address: SignalProtocolAddress) :
    IllegalStateException("Identity key change for $address is not verified")

class UnknownSessionException(address: SignalProtocolAddress) :
    IllegalStateException("No E2EE session for $address")

class UnsupportedSignalMessageTypeException(type: Int) :
    IllegalArgumentException("Unsupported Signal ciphertext type $type")

/**
 * Thin orchestration over libsignal's SessionBuilder/SessionCipher. It never
 * implements X3DH/PQXDH, the Double Ratchet, prekey signatures or MAC logic;
 * those remain inside the official library.
 */
class SignalSessionManager(
    val store: TesseraSignalProtocolStore,
    val localAddress: SignalProtocolAddress,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val random: SecureRandom = SecureRandom(),
) {
    private val localIdentity: IdentityKey
        get() = store.getIdentityKeyPair().publicKey

    /**
     * Produces a public prekey bundle for the server. A fresh one-time prekey
     * is generated for every call; the server must consume it exactly once.
     * Signed and Kyber prekeys are created lazily if none exist.
     */
    @Synchronized
    fun createPreKeyBundle(): PreKeyBundle {
        val signedRecord = ensureSignedPreKey()
        val kyberRecord = ensureKyberPreKey()
        val oneTimeId = newId { store.containsPreKey(it) }
        val oneTimePair = ECKeyPair.generate()
        val oneTime = PreKeyRecord(oneTimeId, oneTimePair)
        store.storePreKey(oneTimeId, oneTime)

        val identity = store.getIdentityKeyPair()
        return PreKeyBundle(
            store.getLocalRegistrationId(),
            localAddress.deviceId,
            oneTimeId,
            oneTimePair.publicKey,
            signedRecord.id,
            signedRecord.keyPair.publicKey,
            signedRecord.signature,
            identity.publicKey,
            kyberRecord.id,
            kyberRecord.keyPair.publicKey,
            kyberRecord.signature,
        )
    }

    /**
     * Generates new one-time prekeys and returns the signed/Kyber records too.
     * The caller uploads only public material; private records remain in the
     * SQLCipher store. The server treats signed/Kyber records idempotently.
     */
    @Synchronized
    fun createPreKeyUpload(oneTimeCount: Int = 20): PreKeyUploadMaterial {
        require(oneTimeCount in 1..100) { "oneTimeCount must be 1..100" }
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val signedRecord = ensureSignedPreKey()
        val kyberRecord = ensureKyberPreKey()
        val oneTime = (0 until oneTimeCount).map {
            val id = newId { store.containsPreKey(it) }
            val pair = ECKeyPair.generate()
            store.storePreKey(id, PreKeyRecord(id, pair))
            DevicePreKey(
                id = id,
                publicKey = encoder.encodeToString(pair.publicKey.serialize()),
            )
        }
        return PreKeyUploadMaterial(
            signedPreKey = DevicePreKey(
                id = signedRecord.id,
                publicKey = encoder.encodeToString(signedRecord.keyPair.publicKey.serialize()),
                signature = encoder.encodeToString(signedRecord.signature),
            ),
            kyberPreKey = DevicePreKey(
                id = kyberRecord.id,
                publicKey = encoder.encodeToString(kyberRecord.keyPair.publicKey.serialize()),
                signature = encoder.encodeToString(kyberRecord.signature),
            ),
            oneTimePreKeys = oneTime,
        )
    }

    /**
     * Converts the server's public bundle to libsignal's PreKeyBundle and
     * establishes the session. Signed/Kyber signatures are verified inside
     * libsignal's SessionBuilder. A depleted one-time prekey is valid and
     * falls back to libsignal's non-OTK PQXDH path.
     */
    fun processServerPreKeyBundle(
        remoteAddress: SignalProtocolAddress,
        bundle: PreKeyBundleView,
    ): Boolean {
        val decoder = Base64.getUrlDecoder()
        val oneTime = bundle.oneTimePreKey
        val oneTimeKey = oneTime?.let { ECPublicKey(decoder.decode(it.publicKey)) }
        val libsignalBundle = PreKeyBundle(
            bundle.registrationId,
            bundle.deviceId,
            oneTime?.id ?: PreKeyBundle.NULL_PRE_KEY_ID,
            oneTimeKey,
            bundle.signedPreKey.id,
            ECPublicKey(decoder.decode(bundle.signedPreKey.publicKey)),
            decoder.decode(
                bundle.signedPreKey.signature
                    ?: throw IllegalArgumentException("signed prekey signature missing"),
            ),
            IdentityKey(decoder.decode(bundle.identityKey)),
            bundle.kyberPreKey.id,
            KEMPublicKey(decoder.decode(bundle.kyberPreKey.publicKey)),
            decoder.decode(
                bundle.kyberPreKey.signature
                    ?: throw IllegalArgumentException("kyber prekey signature missing"),
            ),
        )
        SessionBuilder(store, remoteAddress).process(libsignalBundle)
        return store.isKeyChangePending(remoteAddress)
    }

    /**
     * Processes a fetched bundle. The caller must show a warning before
     * sending if the returned flag is true or [TesseraSignalProtocolStore.
     * isKeyChangePending] is true.
     */
    fun processPreKeyBundle(
        remoteAddress: SignalProtocolAddress,
        bundle: PreKeyBundle,
    ): Boolean {
        SessionBuilder(store, remoteAddress).process(bundle)
        return store.isKeyChangePending(remoteAddress)
    }

    @Synchronized
    fun encrypt(
        remoteAddress: SignalProtocolAddress,
        plaintext: ByteArray,
    ): SignalCiphertext {
        if (store.isKeyChangePending(remoteAddress)) {
            throw KeyChangePendingException(remoteAddress)
        }
        if (!store.containsSession(remoteAddress)) {
            throw UnknownSessionException(remoteAddress)
        }
        val message: CiphertextMessage =
            SessionCipher(store, remoteAddress).encrypt(plaintext)
        return SignalCiphertext(message.type, message.serialize())
    }

    @Synchronized
    fun decrypt(
        remoteAddress: SignalProtocolAddress,
        message: SignalCiphertext,
    ): ByteArray {
        val cipher = SessionCipher(store, remoteAddress)
        return when (message.type) {
            CiphertextMessage.PREKEY_TYPE -> {
                val preKey = PreKeySignalMessage(message.bytes)
                cipher.decrypt(preKey)
            }

            CiphertextMessage.WHISPER_TYPE -> {
                val signal = SignalMessage(message.bytes)
                cipher.decrypt(signal)
            }

            else -> throw UnsupportedSignalMessageTypeException(message.type)
        }
    }

    @Synchronized
    fun safetyNumber(
        remoteAddress: SignalProtocolAddress,
        localAddressOverride: SignalProtocolAddress? = null,
    ): SafetyNumber {
        val remoteIdentity = store.getIdentity(remoteAddress)
            ?: throw IllegalStateException("No known identity for $remoteAddress")
        return SafetyNumbers.compute(
            localAddressOverride ?: localAddress,
            localIdentity,
            remoteAddress,
            remoteIdentity,
        )
    }

    @Synchronized
    fun markVerified(remoteAddress: SignalProtocolAddress) {
        store.markIdentityVerified(remoteAddress)
    }

    private fun ensureSignedPreKey(): SignedPreKeyRecord {
        store.loadSignedPreKeys().firstOrNull()?.let { return it }
        val identity = store.getIdentityKeyPair()
        val id = newId { store.containsSignedPreKey(it) }
        val pair = ECKeyPair.generate()
        val signature = identity.privateKey.calculateSignature(pair.publicKey.serialize())
        val record = SignedPreKeyRecord(id, clock(), pair, signature)
        store.storeSignedPreKey(id, record)
        return record
    }

    private fun ensureKyberPreKey(): KyberPreKeyRecord {
        store.loadKyberPreKeys().firstOrNull()?.let { return it }
        val identity = store.getIdentityKeyPair()
        val id = newId { store.containsKyberPreKey(it) }
        val pair = KEMKeyPair.generate(KEMKeyType.KYBER_1024)
        val signature = identity.privateKey.calculateSignature(pair.publicKey.serialize())
        val record = KyberPreKeyRecord(id, clock(), pair, signature)
        store.storeKyberPreKey(id, record)
        return record
    }

    private fun newId(exists: (Int) -> Boolean): Int {
        while (true) {
            val id = random.nextInt(1, Int.MAX_VALUE)
            if (!exists(id)) return id
        }
    }
}

/**
 * libsignal safety-number computation. The sorting of the two stable
 * identifiers makes both parties derive the same number regardless of who
 * computes it. The displayable and scannable forms are produced by libsignal.
 */
object SafetyNumbers {
    fun compute(
        localAddress: SignalProtocolAddress,
        localIdentity: IdentityKey,
        remoteAddress: SignalProtocolAddress,
        remoteIdentity: IdentityKey,
    ): SafetyNumber {
        val localStable = stableId(localAddress)
        val remoteStable = stableId(remoteAddress)
        val generator = org.signal.libsignal.protocol.fingerprint.NumericFingerprintGenerator(5200)
        val fingerprint = if (localStable.contentCompare(remoteStable) <= 0) {
            generator.createFor(2, localStable, localIdentity, remoteStable, remoteIdentity)
        } else {
            generator.createFor(2, remoteStable, remoteIdentity, localStable, localIdentity)
        }
        return SafetyNumber(
            displayText = fingerprint.displayableFingerprint.displayText,
            scannable = fingerprint.scannableFingerprint.serialized,
        )
    }

    private fun stableId(address: SignalProtocolAddress): ByteArray =
        "${address.name}:${address.deviceId}".toByteArray(Charsets.UTF_8)

    private fun ByteArray.contentCompare(other: ByteArray): Int {
        val common = minOf(size, other.size)
        for (index in 0 until common) {
            val left = this[index].toInt() and 0xff
            val right = other[index].toInt() and 0xff
            if (left != right) return left - right
        }
        return size - other.size
    }
}

data class SafetyNumber(
    val displayText: String,
    val scannable: ByteArray,
) {
    fun matches(other: SafetyNumber): Boolean =
        displayText == other.displayText && scannable.contentEquals(other.scannable)
}
