import { randomUUID } from 'node:crypto';

export const MAX_ENVELOPE_BYTES = 1024 * 1024;
export const MAX_TTL_SECONDS = 7 * 24 * 60 * 60;
export const MIN_TTL_SECONDS = 60;
export const DEFAULT_TTL_SECONDS = MAX_TTL_SECONDS;
export const ROUTING_ID_BYTES = 16;

export interface EnvelopeInput {
  readonly id: string;
  readonly recipientRoutingId: Buffer;
  readonly ciphertext: Buffer;
  readonly ttlSeconds: number;
}

export interface StoredEnvelope {
  readonly id: string;
  readonly recipientRoutingId: Buffer;
  readonly ciphertext: Buffer;
  readonly size: number;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export interface EnvelopeMetadata {
  readonly id: string;
  readonly expiresAt: Date;
  readonly createdAt: Date;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isUuid(value: string): boolean {
  return UUID_RE.test(value);
}

export function assertEnvelopeInput(input: EnvelopeInput, now: Date): Date {
  if (!isUuid(input.id)) {
    throw new EnvelopeValidationError('invalid_envelope_id');
  }
  if (input.recipientRoutingId.length !== ROUTING_ID_BYTES) {
    throw new EnvelopeValidationError('invalid_routing_id');
  }
  if (
    !Number.isInteger(input.ttlSeconds) ||
    input.ttlSeconds < MIN_TTL_SECONDS ||
    input.ttlSeconds > MAX_TTL_SECONDS
  ) {
    throw new EnvelopeValidationError('invalid_ttl');
  }
  if (
    !Buffer.isBuffer(input.ciphertext) ||
    input.ciphertext.length === 0 ||
    input.ciphertext.length > MAX_ENVELOPE_BYTES
  ) {
    throw new EnvelopeValidationError('invalid_ciphertext_size');
  }
  if (!Number.isFinite(now.getTime())) {
    throw new EnvelopeValidationError('invalid_clock');
  }
  return new Date(now.getTime() + input.ttlSeconds * 1000);
}

export function encodeRoutingId(bytes: Buffer): string {
  if (bytes.length !== ROUTING_ID_BYTES) {
    throw new EnvelopeValidationError('invalid_routing_id');
  }
  return bytes.toString('base64url');
}

export function decodeRoutingId(value: string): Buffer {
  if (!/^[A-Za-z0-9_-]{22}$/.test(value)) {
    throw new EnvelopeValidationError('invalid_routing_id');
  }
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== ROUTING_ID_BYTES) {
    throw new EnvelopeValidationError('invalid_routing_id');
  }
  return bytes;
}

/**
 * Strict base64 decoding. Buffer.from(..., "base64") silently ignores invalid
 * characters, which makes size/validation checks ambiguous. The wire format
 * used by this service is base64url without padding.
 */
export function decodeCiphertextBase64Url(value: string): Buffer {
  if (typeof value !== 'string' || value.length === 0) {
    throw new EnvelopeValidationError('invalid_ciphertext_encoding');
  }
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new EnvelopeValidationError('invalid_ciphertext_encoding');
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.toString('base64url') !== value) {
    throw new EnvelopeValidationError('invalid_ciphertext_encoding');
  }
  if (decoded.length === 0 || decoded.length > MAX_ENVELOPE_BYTES) {
    throw new EnvelopeValidationError('invalid_ciphertext_size');
  }
  return decoded;
}

export function newEnvelopeId(): string {
  return randomUUID();
}

export class EnvelopeValidationError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.name = 'EnvelopeValidationError';
    this.code = code;
  }
}

export class EnvelopeQuotaError extends Error {
  constructor() {
    super('recipient_storage_full');
    this.name = 'EnvelopeQuotaError';
  }
}

export class EnvelopeConflictError extends Error {
  constructor() {
    super('envelope_id_conflict');
    this.name = 'EnvelopeConflictError';
  }
}
