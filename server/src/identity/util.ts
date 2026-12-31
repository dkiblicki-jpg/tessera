import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { parsePhoneNumberFromString } from 'libphonenumber-js';

export function normalizeE164(input: string): string {
  if (!input.startsWith('+')) {
    throw new IdentityInputError('invalid_phone');
  }
  const parsed = parsePhoneNumberFromString(input);
  if (parsed === undefined || !parsed.isValid()) {
    throw new IdentityInputError('invalid_phone');
  }
  return parsed.number;
}

export function base64urlEncode(value: Buffer | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

export function base64urlDecode(value: string, maxBytes?: number): Buffer {
  if (!/^[A-Za-z0-9_-]+$/u.test(value) || value.length % 4 === 1) {
    throw new IdentityInputError('invalid_base64url');
  }
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.toString('base64url') !== value) {
    throw new IdentityInputError('invalid_base64url');
  }
  if (maxBytes !== undefined && decoded.length > maxBytes) {
    throw new IdentityInputError('value_too_large');
  }
  return decoded;
}

export function sha256(value: Buffer | string): Buffer {
  return createHash('sha256').update(value).digest();
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export function ageMs(now: Date, then: Date): number {
  return now.getTime() - then.getTime();
}

export class IdentityInputError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'IdentityInputError';
  }
}

export class IdentityNotFoundError extends Error {
  constructor(readonly code = 'not_found') {
    super(code);
    this.name = 'IdentityNotFoundError';
  }
}

export class IdentityConflictError extends Error {
  constructor(readonly code = 'conflict') {
    super(code);
    this.name = 'IdentityConflictError';
  }
}

export class IdentityRateLimitError extends Error {
  constructor() {
    super('rate_limited');
    this.name = 'IdentityRateLimitError';
  }
}

export class IdentityAuthError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'IdentityAuthError';
  }
}

export class IdentityAttestationError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = 'IdentityAttestationError';
  }
}
