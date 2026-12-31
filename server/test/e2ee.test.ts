import {
  KEMKeyPair,
  IdentityKeyPair,
  PrivateKey,
  ProtocolAddress,
  PreKeyBundle,
  PreKeyRecord,
  PreKeySignalMessage,
  PublicKey,
  SessionRecord,
  SignalMessage,
  SignedPreKeyRecord,
  KyberPreKeyRecord,
  Direction,
  IdentityKeyStore,
  IdentityChange,
  PreKeyStore,
  SignedPreKeyStore,
  KyberPreKeyStore,
  SessionStore,
  processPreKeyBundle,
  signalDecrypt,
  signalDecryptPreKey,
  signalEncrypt,
} from '@signalapp/libsignal-client';
import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

class MemoryIdentityStore implements IdentityKeyStore {
  private readonly identities = new Map<string, PublicKey>();
  constructor(
    readonly identity: IdentityKeyPair,
    readonly registrationId: number,
  ) {}

  async getIdentityKey(): Promise<PrivateKey> {
    return this.identity.privateKey;
  }
  async getIdentityKeyPair(): Promise<IdentityKeyPair> {
    return this.identity;
  }
  async recordReceivedIdentity(): Promise<void> {
    // No-op for the reference test; production stores the received identity
    // separately so archived sessions cannot silently change it.
  }
  async getLocalRegistrationId(): Promise<number> {
    return this.registrationId;
  }
  async saveIdentity(
    name: ProtocolAddress,
    key: PublicKey,
  ): Promise<IdentityChange> {
    const existing = this.identities.get(name.toString());
    this.identities.set(name.toString(), key);
    return existing === undefined || existing.equals(key)
      ? IdentityChange.NewOrUnchanged
      : IdentityChange.ReplacedExisting;
  }
  async isTrustedIdentity(
    name: ProtocolAddress,
    key: PublicKey,
    _direction: Direction,
  ): Promise<boolean> {
    const existing = this.identities.get(name.toString());
    return existing === undefined || existing.equals(key);
  }
  async getIdentity(name: ProtocolAddress): Promise<PublicKey | null> {
    return this.identities.get(name.toString()) ?? null;
  }
}

class MemoryPreKeyStore implements PreKeyStore {
  readonly records = new Map<number, PreKeyRecord>();
  async savePreKey(id: number, record: PreKeyRecord): Promise<void> {
    this.records.set(id, record);
  }
  async getPreKey(id: number): Promise<PreKeyRecord> {
    const record = this.records.get(id);
    if (record === undefined) throw new Error('prekey not found');
    return record;
  }
  async removePreKey(id: number): Promise<void> {
    this.records.delete(id);
  }
}

class MemorySignedPreKeyStore implements SignedPreKeyStore {
  readonly records = new Map<number, SignedPreKeyRecord>();
  async saveSignedPreKey(id: number, record: SignedPreKeyRecord): Promise<void> {
    this.records.set(id, record);
  }
  async getSignedPreKey(id: number): Promise<SignedPreKeyRecord> {
    const record = this.records.get(id);
    if (record === undefined) throw new Error('signed prekey not found');
    return record;
  }
  async loadSignedPreKeys(): Promise<SignedPreKeyRecord[]> {
    return [...this.records.values()];
  }
  async containsSignedPreKey(id: number): Promise<boolean> {
    return this.records.has(id);
  }
  async removeSignedPreKey(id: number): Promise<void> {
    this.records.delete(id);
  }
}

class MemoryKyberPreKeyStore implements KyberPreKeyStore {
  readonly records = new Map<number, KyberPreKeyRecord>();
  async saveKyberPreKey(id: number, record: KyberPreKeyRecord): Promise<void> {
    this.records.set(id, record);
  }
  async getKyberPreKey(id: number): Promise<KyberPreKeyRecord> {
    const record = this.records.get(id);
    if (record === undefined) throw new Error('kyber prekey not found');
    return record;
  }
  async loadKyberPreKeys(): Promise<KyberPreKeyRecord[]> {
    return [...this.records.values()];
  }
  async containsKyberPreKey(id: number): Promise<boolean> {
    return this.records.has(id);
  }
  async markKyberPreKeyUsed(): Promise<void> {
    // The lab store keeps the record so a new test session can be replayed.
  }
}

class MemorySessionStore implements SessionStore {
  private readonly sessions = new Map<string, SessionRecord>();
  async saveSession(name: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.sessions.set(name.toString(), record);
  }
  async getSession(name: ProtocolAddress): Promise<SessionRecord | null> {
    return this.sessions.get(name.toString()) ?? null;
  }
  async getExistingSessions(addresses: ProtocolAddress[]): Promise<SessionRecord[]> {
    return addresses.map((address) => {
      const record = this.sessions.get(address.toString());
      if (record === undefined) throw new Error('session not found');
      return record;
    });
  }
  async getSubDeviceSessions(): Promise<number[]> {
    return [];
  }
  async storeSession(name: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.sessions.set(name.toString(), record);
  }
  async containsSession(name: ProtocolAddress): Promise<boolean> {
    return this.sessions.has(name.toString());
  }
  async deleteSession(name: ProtocolAddress): Promise<void> {
    this.sessions.delete(name.toString());
  }
  async deleteAllSessions(): Promise<void> {
    this.sessions.clear();
  }
}

describe('libsignal E2EE reference roundtrip', () => {
  it('encrypts end-to-end through opaque bytes that a relay cannot read', async () => {
    const bobAci = randomUUID();
    const aliceAci = randomUUID();
    const bobAddress = ProtocolAddress.new(bobAci, 1);
    const aliceAddress = ProtocolAddress.new(aliceAci, 1);

    const bobIdentity = IdentityKeyPair.generate();
    const bobRegistrationId = 4242;
    const bobSignedPrivate = PrivateKey.generate();
    const bobSignedPublic = bobSignedPrivate.getPublicKey();
    const bobSignedSignature = bobIdentity.privateKey.sign(
      bobSignedPublic.serialize(),
    );
    const bobSignedRecord = SignedPreKeyRecord.new(
      11,
      Date.now(),
      bobSignedPublic,
      bobSignedPrivate,
      bobSignedSignature,
    );

    const bobPreKeyPrivate = PrivateKey.generate();
    const bobPreKeyPublic = bobPreKeyPrivate.getPublicKey();
    const bobPreKeyRecord = PreKeyRecord.new(
      12,
      bobPreKeyPublic,
      bobPreKeyPrivate,
    );

    const bobKyber = KEMKeyPair.generate();
    const bobKyberPublic = bobKyber.getPublicKey();
    const bobKyberSignature = bobIdentity.privateKey.sign(
      bobKyberPublic.serialize(),
    );
    const bobKyberRecord = KyberPreKeyRecord.new(
      13,
      Date.now(),
      bobKyber,
      bobKyberSignature,
    );

    const bobIdentityStore = new MemoryIdentityStore(
      bobIdentity,
      bobRegistrationId,
    );
    const bobSessionStore = new MemorySessionStore();
    const bobPreKeyStore = new MemoryPreKeyStore();
    const bobSignedStore = new MemorySignedPreKeyStore();
    const bobKyberStore = new MemoryKyberPreKeyStore();
    await bobPreKeyStore.savePreKey(12, bobPreKeyRecord);
    await bobSignedStore.saveSignedPreKey(11, bobSignedRecord);
    await bobKyberStore.saveKyberPreKey(13, bobKyberRecord);

    const bundle = PreKeyBundle.new(
      bobRegistrationId,
      1,
      12,
      bobPreKeyPublic,
      11,
      bobSignedPublic,
      bobSignedSignature,
      bobIdentity.publicKey,
      13,
      bobKyberPublic,
      bobKyberSignature,
    );

    const aliceIdentity = IdentityKeyPair.generate();
    const aliceIdentityStore = new MemoryIdentityStore(
      aliceIdentity,
      5252,
    );
    const aliceSessionStore = new MemorySessionStore();

    await processPreKeyBundle(
      bundle,
      bobAddress,
      aliceAddress,
      aliceSessionStore,
      aliceIdentityStore,
    );

    const plaintext = Buffer.from(
      'confidential 1:1 message - must never reach the relay in plaintext',
      'utf8',
    );
    const encrypted = await signalEncrypt(
      plaintext,
      bobAddress,
      aliceAddress,
      aliceSessionStore,
      aliceIdentityStore,
    );
    const wire = Buffer.from(encrypted.serialize());
    expect(wire.includes(Buffer.from('confidential'))).toBe(false);

    let decrypted: Buffer;
    if (encrypted.type() === 3) {
      const preKeyMessage = PreKeySignalMessage.deserialize(wire);
      decrypted = Buffer.from(
        await signalDecryptPreKey(
          preKeyMessage,
          aliceAddress,
          bobAddress,
          bobSessionStore,
          bobIdentityStore,
          bobPreKeyStore,
          bobSignedStore,
          bobKyberStore,
        ),
      );
    } else {
      const message = SignalMessage.deserialize(wire);
      decrypted = Buffer.from(
        await signalDecrypt(
          message,
          aliceAddress,
          bobAddress,
          bobSessionStore,
          bobIdentityStore,
        ),
      );
    }
    expect(decrypted.equals(plaintext)).toBe(true);

    // Reply after the ratchet was established from the prekey message.
    const bobReply = await signalEncrypt(
      Buffer.from('reply'),
      aliceAddress,
      bobAddress,
      bobSessionStore,
      bobIdentityStore,
    );
    assert(bobReply.type() === 2, 'reply must be a ratchet message');
    const aliceReply = await signalDecrypt(
      SignalMessage.deserialize(Buffer.from(bobReply.serialize())),
      bobAddress,
      aliceAddress,
      aliceSessionStore,
      aliceIdentityStore,
    );
    expect(Buffer.from(aliceReply).toString('utf8')).toBe('reply');
  });
});
