import { authenticator } from 'otplib';

const STEP_SECONDS = 30;

/**
 * Verifies RFC 6238 TOTP with a +/-1 step window and monotonic replay
 * protection. `lastUsedStep` is the last time-step consumed for the account.
 * The comparison is delegated to otplib; this wrapper only adds the replay
 * guard and deterministic clock injection for tests.
 */
export function verifyTotp(
  token: string,
  secretBase32: string,
  now: Date,
  lastUsedStep: number | null,
): { valid: boolean; matchedStep?: number; currentStep: number } {
  const currentStep = Math.floor(now.getTime() / 1000 / STEP_SECONDS);
  if (!/^[0-9]{6}$/u.test(token)) {
    return { valid: false, currentStep };
  }

  let instance: ReturnType<typeof authenticator.create>;
  try {
    instance = authenticator.create({
      ...authenticator.allOptions(),
      epoch: now.getTime(),
      window: 1,
    });
  } catch {
    return { valid: false, currentStep };
  }

  let delta: number | null;
  try {
    delta = instance.checkDelta(token, secretBase32);
  } catch {
    return { valid: false, currentStep };
  }
  if (delta === null) {
    return { valid: false, currentStep };
  }

  const matchedStep = currentStep + delta;
  if (lastUsedStep !== null && matchedStep <= lastUsedStep) {
    return { valid: false, currentStep };
  }
  return { valid: true, matchedStep, currentStep };
}

export function isLikelyTotpSecret(secretBase32: string): boolean {
  if (!/^[A-Z2-7]+=*$/iu.test(secretBase32)) return false;
  const normalized = secretBase32.replace(/=+$/u, '');
  if (normalized.length < 26) return false;
  try {
    authenticator.create({
      ...authenticator.allOptions(),
      window: 1,
    }).generate(normalized);
    return true;
  } catch {
    return false;
  }
}

export function currentTotpStep(now: Date): number {
  return Math.floor(now.getTime() / 1000 / STEP_SECONDS);
}
