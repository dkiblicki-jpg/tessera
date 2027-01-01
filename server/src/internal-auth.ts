import { jwtVerify, type JWTVerifyGetKey } from 'jose';
import { z } from 'zod';
import { AuthError, type DpopReplayStore } from './auth.js';

const InternalClaimsSchema = z.object({
  scope: z.string().min(1),
  jti: z.string().min(8).max(256),
  exp: z.number().int(),
});

export interface InternalAuthenticatorOptions {
  readonly jwks: JWTVerifyGetKey;
  readonly issuer: string;
  readonly audience: string;
  readonly replayStore: DpopReplayStore;
  readonly now?: () => Date;
}

/**
 * Verifies a short-lived, one-time internal service JWT minted by the auth
 * service for the relay drain hook. It is not a user token and is accepted
 * only by `/internal/*`; edge routing must never expose that prefix.
 */
export class InternalAuthenticator {
  private readonly now: () => Date;

  constructor(private readonly options: InternalAuthenticatorOptions) {
    this.now = options.now ?? (() => new Date());
  }

  async authenticate(
    authorization: string | undefined,
    requiredScope = 'relay.drain',
  ): Promise<{ jti: string }> {
    if (authorization === undefined) throw new AuthError('missing_internal_token');
    const match = /^Internal ([A-Za-z0-9._~+/=-]+)$/u.exec(authorization);
    if (match?.[1] === undefined) throw new AuthError('missing_internal_token');

    let payload: Record<string, unknown>;
    try {
      const verified = await jwtVerify(match[1], this.options.jwks, {
        issuer: this.options.issuer,
        audience: this.options.audience,
        algorithms: ['ES256'],
        typ: 'internal+jwt',
        clockTolerance: 5,
        currentDate: this.now(),
      });
      payload = verified.payload as Record<string, unknown>;
    } catch {
      throw new AuthError('invalid_internal_token');
    }

    const parsed = InternalClaimsSchema.safeParse(payload);
    if (!parsed.success) throw new AuthError('invalid_internal_token');
    if (!parsed.data.scope.split(/\s+/u).includes(requiredScope)) {
      throw new AuthError('insufficient_scope');
    }

    const nowMs = this.now().getTime();
    if (parsed.data.exp * 1000 <= nowMs) throw new AuthError('invalid_internal_token');
    const accepted = await this.options.replayStore.consume(
      'internal-service',
      parsed.data.jti,
      new Date(parsed.data.exp * 1000),
    );
    if (!accepted) throw new AuthError('internal_token_replayed');

    return { jti: parsed.data.jti };
  }
}
