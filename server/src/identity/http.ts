import { randomUUID } from 'node:crypto';
import Fastify, {
  LogController,
  type FastifyInstance,
  type FastifyRequest,
} from 'fastify';
import helmet from '@fastify/helmet';
import { z } from 'zod';
import type { Authenticator, AuthContext } from '../auth.js';
import { AuthError } from '../auth.js';
import {
  MAX_TTL_SECONDS,
  MIN_TTL_SECONDS,
  decodeCiphertextBase64Url,
  decodeRoutingId,
} from '../domain.js';
import type { KeyService } from './kms.js';
import type { IdentityService } from './service.js';
import type { IdentityConfig } from './config.js';
import type { DeviceRegistrationInput, PreKeyUploadInput } from './types.js';
import {
  federationMetadata,
  parseFederatedAddress,
  type FederationService,
} from '../federation/service.js';
import {
  IdentityAttestationError,
  IdentityAuthError,
  IdentityConflictError,
  IdentityInputError,
  IdentityNotFoundError,
  IdentityRateLimitError,
  safeEqual,
} from './util.js';

export interface AuthAppDeps {
  readonly service: IdentityService;
  readonly authenticator: Authenticator;
  readonly keys: KeyService;
  readonly config: IdentityConfig;
  readonly internalServiceToken?: string;
  readonly androidAssetLinkFingerprints?: string[];
  readonly federation?: FederationService;
  readonly federationKeys?: KeyService;
  readonly logger?: boolean;
}

const PhoneSchema = z.object({ phone: z.string().min(1).max(32) }).strict();
const FederationAddressQuery = z
  .object({ address: z.string().min(3).max(320) })
  .strict();
const FederationIdentityQuery = z
  .object({
    address: z.string().min(3).max(320),
    device: z.string().uuid(),
  })
  .strict();
const RemoteEnvelopeSchema = z
  .object({
    recipient_address: z.string().min(3).max(320),
    id: z.string().uuid(),
    recipient_routing_id: z.string(),
    ciphertext: z.string(),
    ttl_seconds: z.number().int().optional(),
  })
  .strict();
const VerifySmsSchema = z
  .object({
    challenge_id: z.string().uuid(),
    code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const InviteRedeemSchema = z
  .object({ code: z.string().min(24).max(256) })
  .strict();
const TicketSchema = z.object({ ticket: z.string().min(1) }).strict();
const DeviceStatusSchema = z.object({ device_id: z.string().uuid() }).strict();
const WebAuthnCompleteSchema = z
  .object({
    flow_id: z.string().uuid(),
    response: z.unknown(),
  })
  .strict();
const TotpEnrollSchema = z
  .object({
    ticket: z.string().min(1),
    secret_base32: z.string().min(1).max(256),
  })
  .strict();
const TotpConfirmSchema = z
  .object({
    ticket: z.string().min(1),
    code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const RecoverySchema = z
  .object({
    ticket: z.string().min(1),
    code_hashes: z.array(z.string().min(1)).length(10),
  })
  .strict();
const TotpResetSchema = z
  .object({
    secret_base32: z.string().min(16).max(128),
    code: z.string().regex(/^[0-9]{6}$/u),
    step_up_token: z.string().min(1),
  })
  .strict();
const RecoveryRotateSchema = z
  .object({
    code_hashes: z.array(z.string().min(1)).length(10),
    step_up_token: z.string().min(1),
  })
  .strict();
const RenameDeviceSchema = z.object({ name: z.string().min(1).max(64) }).strict();
const RenamePasskeySchema = z.object({ label: z.string().min(1).max(64) }).strict();
const DeviceSchema = z
  .object({
    name: z.string().min(1).max(64),
    platform: z.enum(['android', 'ios']),
    dpopJwk: z.record(z.string(), z.unknown()),
    identityKey: z.string().min(1),
    registrationId: z.number().int(),
    signedPreKey: z
      .object({
        id: z.number().int(),
        publicKey: z.string().min(1),
        signature: z.string().min(1),
      })
      .strict(),
    kyberPreKey: z
      .object({
        id: z.number().int(),
        publicKey: z.string().min(1),
        signature: z.string().min(1),
      })
      .strict(),
    oneTimePreKeys: z
      .array(
        z
          .object({
            id: z.number().int(),
            publicKey: z.string().min(1),
          })
          .strict(),
      )
      .max(100)
      .optional(),
    attestationToken: z.string().min(20).max(20000).optional(),
  })
  .strict();
const CompleteRegistrationSchema = z
  .object({
    ticket: z.string().min(1),
    device: DeviceSchema,
    recovery_confirmed: z.literal(true),
  })
  .strict();
const LoginTotpSchema = z
  .object({
    ticket: z.string().min(1),
    code: z.string().regex(/^[0-9]{6}$/u),
    device: DeviceSchema,
  })
  .strict();
const RefreshSchema = z
  .object({ refresh_token: z.string().min(20).max(4096) })
  .strict();
const StepUpOptionsSchema = z
  .object({ action: z.string().min(1).max(64) })
  .strict();
const StepUpVerifySchema = z
  .object({
    flow_id: z.string().uuid(),
    webauthn_response: z.unknown(),
    totp_code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const ApproveSchema = z.object({ step_up_token: z.string().min(1) }).strict();
const PushTokenSchema = z
  .object({
    provider: z.enum(['fcm', 'apns']),
    token: z.string().min(1).max(4096),
  })
  .strict();
const StepUpTokenSchema = z.object({ step_up_token: z.string().min(1) }).strict();
const RecoveryStartSchema = z
  .object({
    phone: z.string().min(1).max(32),
    codes: z.array(z.string().min(8).max(128)).length(2),
  })
  .strict();
const RecoveryClaimSchema = z
  .object({
    request_id: z.string().uuid(),
    claim_secret: z.string().min(16).max(256),
  })
  .strict();
const RecoveryCancelSchema = z.object({ request_id: z.string().uuid() }).strict();
const RecoverPasskeySchema = z
  .object({
    phone: z.string().min(1).max(32),
    totp_code: z.string().regex(/^[0-9]{6}$/u),
    recovery_code: z.string().min(8).max(128),
  })
  .strict();
const RecoverTotpSchema = z
  .object({
    ticket: z.string().min(1),
    recovery_code: z.string().min(8).max(128),
  })
  .strict();
const RecoverySmsStartSchema = z
  .object({
    ticket: z.string().min(1),
    phone: z.string().min(1).max(32),
  })
  .strict();
const RecoverySmsVerifySchema = z
  .object({
    ticket: z.string().min(1),
    phone: z.string().min(1).max(32),
    challenge_id: z.string().uuid(),
    code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const RecoveryPasskeySmsStartSchema = z
  .object({
    phone: z.string().min(1).max(32),
    totp_code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const RecoveryPasskeySmsVerifySchema = z
  .object({
    phone: z.string().min(1).max(32),
    challenge_id: z.string().uuid(),
    code: z.string().regex(/^[0-9]{6}$/u),
  })
  .strict();
const ResolveBundleQuery = z
  .object({ routing_id: z.string().regex(/^[A-Za-z0-9_-]{22}$/u) })
  .strict();
const PreKeySchema = z
  .object({
    id: z.number().int(),
    publicKey: z.string().min(1),
    signature: z.string().min(1).optional(),
  })
  .strict();
const PreKeyUploadSchema = z
  .object({
    signed_prekeys: z.array(PreKeySchema).max(100).optional(),
    kyber_prekeys: z.array(PreKeySchema).max(100).optional(),
    one_time_prekeys: z.array(PreKeySchema).max(100).optional(),
  })
  .strict();
const RevokeAllSchema = z
  .object({
    step_up_token: z.string().min(1),
    keep_current: z.boolean().optional(),
  })
  .strict();

interface IdParams extends Record<string, unknown> {
  id: string;
}

export function buildAuthApp(deps: AuthAppDeps): FastifyInstance {
  const app = Fastify({
    logger: deps.logger === true,
    logController: new LogController({ disableRequestLogging: true }),
    bodyLimit: 1024 * 1024,
    trustProxy: false,
    requestIdHeader: false,
    genReqId: () => randomUUID(),
  });

  app.register(helmet, {
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-site' },
    referrerPolicy: { policy: 'no-referrer' },
    hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  });

  app.addHook('onResponse', async (request, reply) => {
    request.log.info(
      {
        method: request.method,
        route: request.routeOptions.url ?? 'unmatched',
        statusCode: reply.statusCode,
        responseTimeMs: Math.round(reply.elapsedTime),
      },
      'auth_request_completed',
    );
  });

  app.addHook('onSend', async (request, reply, payload) => {
    if (request.url.startsWith('/v1/')) {
      reply.header('cache-control', 'no-store');
      reply.header('pragma', 'no-cache');
    }
    return payload;
  });

  app.get('/healthz', async () => ({ status: 'ok' }));
  app.get('/.well-known/jwks.json', async () => deps.keys.jwks());
  app.get('/.well-known/tessera-federation.json', async () =>
    federationMetadata(
      deps.config.rpId,
      `${deps.config.publicOrigin.replace(/\/$/u, '')}/_federation/v1`,
      await (deps.federationKeys ?? deps.keys).jwks(),
    ),
  );
  app.get('/.well-known/assetlinks.json', async (_request, reply) => {
    const fingerprints = deps.androidAssetLinkFingerprints ?? [];
    if (fingerprints.length === 0) {
      return reply.code(404).send({ error: 'not_found' });
    }
    return reply.type('application/json').send([
      {
        relation: ['delegate_permission/common.get_login_creds'],
        target: {
          namespace: 'android_app',
          package_name: 'com.tessera.app',
          sha256_cert_fingerprints: fingerprints,
        },
      },
    ]);
  });

  app.post('/v1/registration/sms/start', async (request, reply) => {
    const body = PhoneSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.startSms(body.data.phone);
    return reply.code(202).send(result);
  });

  app.post('/v1/registration/sms/verify', async (request, reply) => {
    const body = VerifySmsSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.verifySms(body.data.challenge_id, body.data.code);
    return reply.code(200).send(result);
  });

  app.post('/v1/registration/invite', async (request, reply) => {
    const body = InviteRedeemSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.redeemInvite(body.data.code);
    return reply.code(200).send(result);
  });

  app.post('/v1/auth/webauthn/register/begin', async (request, reply) => {
    const body = TicketSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(await deps.service.beginPasskeyRegistration(body.data.ticket));
  });

  app.post('/v1/auth/webauthn/register/complete', async (request, reply) => {
    const body = WebAuthnCompleteSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.completePasskeyRegistration({
        flowId: body.data.flow_id,
        response: body.data.response as never,
      }),
    );
  });

  app.post('/v1/auth/totp/enroll', async (request, reply) => {
    const body = TotpEnrollSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.enrollTotp(body.data.ticket, body.data.secret_base32),
    );
  });

  app.post('/v1/auth/totp/confirm', async (request, reply) => {
    const body = TotpConfirmSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.confirmTotpEnrollment(body.data.ticket, body.data.code),
    );
  });

  app.post('/v1/auth/recovery/start', async (request, reply) => {
    const body = RecoveryStartSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.startRecovery(body.data.phone, body.data.codes),
    );
  });

  app.post('/v1/auth/recovery/passkey', async (request, reply) => {
    const body = RecoverPasskeySchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.recoverPasskeyWithTotp(
        body.data.phone,
        body.data.totp_code,
        body.data.recovery_code,
      ),
    );
  });

  app.post('/v1/auth/recovery/totp', async (request, reply) => {
    const body = RecoverTotpSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.recoverTotpWithPasskey(
        body.data.ticket,
        body.data.recovery_code,
      ),
    );
  });

  app.post('/v1/auth/recovery/sms/start', async (request, reply) => {
    const body = RecoverySmsStartSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.startRecoverySms(body.data.ticket, body.data.phone),
    );
  });

  app.post('/v1/auth/recovery/sms/verify', async (request, reply) => {
    const body = RecoverySmsVerifySchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.verifyRecoverySms(
        body.data.ticket,
        body.data.phone,
        body.data.challenge_id,
        body.data.code,
      ),
    );
  });

  app.post('/v1/auth/recovery/passkey/sms/start', async (request, reply) => {
    const body = RecoveryPasskeySmsStartSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.startRecoveryPasskeySms(
        body.data.phone,
        body.data.totp_code,
      ),
    );
  });

  app.post('/v1/auth/recovery/passkey/sms/verify', async (request, reply) => {
    const body = RecoveryPasskeySmsVerifySchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.verifyRecoveryPasskeySms(
        body.data.phone,
        body.data.challenge_id,
        body.data.code,
      ),
    );
  });

  app.post('/internal/auth/device-status', async (request, reply) => {
    if (deps.internalServiceToken === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const authorization = singleHeader(request.headers.authorization);
    const expected = Buffer.from(`Bearer ${deps.internalServiceToken}`, 'utf8');
    if (
      authorization === undefined ||
      !safeEqual(Buffer.from(authorization, 'utf8'), expected)
    ) {
      return reply.code(401).send({ error: 'unauthorized' });
    }
    const body = DeviceStatusSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send({
      active: await deps.service.isDeviceActive(body.data.device_id),
    });
  });

  app.post('/v1/auth/recovery/claim', async (request, reply) => {
    const body = RecoveryClaimSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.claimRecovery(
        body.data.request_id,
        body.data.claim_secret,
      ),
    );
  });

  app.get('/v1/auth/recovery/requests', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send({
      items: await deps.service.listRecoveryRequests(auth),
    });
  });

  app.post('/v1/auth/recovery/cancel', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = RecoveryCancelSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    await deps.service.cancelRecovery(auth, body.data.request_id);
    return reply.code(204).send();
  });

  app.post('/v1/auth/recovery-codes', async (request, reply) => {
    const body = RecoverySchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.storeRecoveryCodes(body.data.ticket, body.data.code_hashes),
    );
  });

  app.post('/v1/registration/complete', async (request, reply) => {
    const body = CompleteRegistrationSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const tokens = await deps.service.completeRegistration(
      body.data.ticket,
      deviceInput(body.data.device),
    );
    return reply.code(201).send(tokens);
  });

  app.post('/v1/auth/webauthn/login/options', async (_request, reply) => {
    return reply.code(200).send(await deps.service.beginPasskeyLogin());
  });

  app.post('/v1/auth/webauthn/login/verify', async (request, reply) => {
    const body = WebAuthnCompleteSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.completePasskeyLogin({
        flowId: body.data.flow_id,
        response: body.data.response as never,
      }),
    );
  });

  app.post('/v1/auth/totp/verify', async (request, reply) => {
    const body = LoginTotpSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const tokens = await deps.service.verifyLoginTotp({
      ticket: body.data.ticket,
      code: body.data.code,
      device: deviceInput(body.data.device),
    });
    return reply.code(200).send(tokens);
  });

  app.post('/v1/auth/token/refresh', async (request, reply) => {
    const body = RefreshSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const proof = singleHeader(request.headers.dpop);
    if (proof === undefined) return reply.code(401).send({ error: 'unauthorized' });
    return reply.code(200).send(
      await deps.service.refresh(
        body.data.refresh_token,
        proof,
        '/v1/auth/token/refresh',
      ),
    );
  });

  app.post('/v1/auth/logout', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    await deps.service.logout(auth);
    return reply.code(204).send();
  });

  app.post<{ Params: IdParams }>(
    '/v1/devices/:id/keys',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = PreKeyUploadSchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      const input = preKeyUploadInput(body.data);
      return reply.code(200).send(
        await deps.service.uploadPreKeys(auth, request.params.id, input),
      );
    },
  );

  app.get<{ Params: IdParams }>('/v1/devices/:id/identity', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send(
      await deps.service.getDeviceIdentity(auth, request.params.id),
    );
  });

  app.get<{ Params: IdParams }>('/v1/devices/:id/bundle', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send(
      await deps.service.getPreKeyBundle(auth, request.params.id),
    );
  });

  app.get('/v1/devices/resolve', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const query = ResolveBundleQuery.safeParse(request.query);
    if (!query.success) return reply.code(400).send({ error: 'invalid_request' });
    let routingId: Buffer;
    try {
      routingId = decodeRoutingId(query.data.routing_id);
    } catch {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    return reply.code(200).send(
      await deps.service.resolvePreKeyBundle(auth, routingId),
    );
  });

  app.post('/v1/push-tokens', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = PushTokenSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.registerPushToken(
      auth,
      body.data.provider,
      body.data.token,
    );
    return reply.code(200).send(result);
  });

  app.delete('/v1/push-tokens', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    await deps.service.deletePushToken(auth);
    return reply.code(204).send();
  });

  app.get('/v1/devices', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send({ items: await deps.service.listDevices(auth) });
  });

  app.post('/v1/auth/step-up/options', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = StepUpOptionsSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.beginStepUp(auth, body.data.action),
    );
  });

  app.post('/v1/auth/step-up/verify', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = StepUpVerifySchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    return reply.code(200).send(
      await deps.service.verifyStepUp(
        auth,
        body.data.flow_id,
        body.data.webauthn_response as never,
        body.data.totp_code,
      ),
    );
  });

  app.post<{ Params: IdParams }>(
    '/v1/devices/:id/approve',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = ApproveSchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      await deps.service.approveDevice({
        auth,
        targetDeviceId: request.params.id,
        stepUpToken: body.data.step_up_token,
      });
      return reply.code(200).send({ status: 'active' });
    },
  );

  app.patch<{ Params: IdParams }>(
    '/v1/devices/:id',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = RenameDeviceSchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      await deps.service.renameDevice(auth, request.params.id, body.data.name);
      return reply.code(200).send({ status: 'renamed' });
    },
  );

  app.post<{ Params: IdParams }>(
    '/v1/devices/:id/revoke',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = StepUpTokenSchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      await deps.service.revokeDevice(
        auth,
        request.params.id,
        body.data.step_up_token,
      );
      return reply.code(204).send();
    },
  );

  app.post('/v1/devices/revoke-all', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = RevokeAllSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.revokeAllDevices(
      auth,
      body.data.step_up_token,
      body.data.keep_current ?? true,
    );
    return reply.code(200).send(result);
  });

  app.post('/v1/account/totp/reset', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = TotpResetSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.resetTotp(
      auth,
      body.data.secret_base32,
      body.data.code,
      body.data.step_up_token,
    );
    return reply.code(200).send(result);
  });

  app.post('/v1/account/recovery-codes/rotate', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = RecoveryRotateSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.rotateRecoveryCodes(
      auth,
      body.data.code_hashes,
      body.data.step_up_token,
    );
    return reply.code(200).send(result);
  });

  app.post('/v1/account/passkeys/begin', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = StepUpTokenSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.beginAddPasskey(auth, body.data.step_up_token);
    return reply.code(200).send(result);
  });

  app.post('/v1/account/passkeys/complete', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = WebAuthnCompleteSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    const result = await deps.service.completeAddPasskey(auth, {
      flowId: body.data.flow_id,
      response: body.data.response as never,
    });
    return reply.code(200).send(result);
  });

  app.get('/v1/account/passkeys', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send({ passkeys: await deps.service.listPasskeys(auth) });
  });

  app.patch<{ Params: IdParams }>(
    '/v1/account/passkeys/:id',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = RenamePasskeySchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      await deps.service.renamePasskey(auth, request.params.id, body.data.label);
      return reply.code(200).send({ status: 'renamed' });
    },
  );

  app.delete<{ Params: IdParams }>(
    '/v1/account/passkeys/:id',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      const body = StepUpTokenSchema.safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
      await deps.service.removePasskey(auth, request.params.id, body.data.step_up_token);
      return reply.code(200).send({ status: 'removed' });
    },
  );

  app.get('/v1/account/address', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    return reply.code(200).send(await deps.service.getOwnAddress(auth));
  });

  app.delete('/v1/account', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    const body = StepUpTokenSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    await deps.service.deleteAccount(auth, body.data.step_up_token);
    return reply.code(202).send({ status: 'deleted' });
  });

  app.get('/v1/federation/prekeys', async (request, reply) => {
    if (deps.federation === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const auth = await authenticate(request, deps.authenticator);
    const query = FederationAddressQuery.safeParse(request.query);
    if (!query.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    let address: { localpart: string; domain: string };
    try {
      address = parseFederatedAddress(query.data.address);
    } catch {
      return reply.code(400).send({ error: 'invalid_address' });
    }
    if (address.domain === deps.config.rpId) {
      return reply.code(400).send({ error: 'local_recipient' });
    }
    await deps.service.consumeFederationRate(
      auth,
      'federation-prekey',
      60,
      5 * 60,
    );
    try {
      const result = await deps.federation.resolvePeerPreKeys(
        address.domain,
        address.localpart,
      );
      return reply.code(200).send(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation prekey request failed');
      return reply.code(502).send({ error: 'federation_unavailable' });
    }
  });

  app.get('/v1/federation/identity', async (request, reply) => {
    if (deps.federation === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const auth = await authenticate(request, deps.authenticator);
    const query = FederationIdentityQuery.safeParse(request.query);
    if (!query.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    let address: { localpart: string; domain: string };
    try {
      address = parseFederatedAddress(query.data.address);
    } catch {
      return reply.code(400).send({ error: 'invalid_address' });
    }
    if (address.domain === deps.config.rpId) {
      return reply.code(400).send({ error: 'local_recipient' });
    }
    await deps.service.consumeFederationRate(
      auth,
      'federation-identity',
      120,
      5 * 60,
    );
    try {
      const identity = await deps.federation.resolvePeerDeviceIdentity(
        address.domain,
        address.localpart,
        query.data.device,
      );
      return reply.code(200).send(identity);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation identity request failed');
      return reply.code(502).send({ error: 'federation_unavailable' });
    }
  });

  app.post('/v1/federation/envelopes', async (request, reply) => {
    if (deps.federation === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const auth = await authenticate(request, deps.authenticator);
    const body = RemoteEnvelopeSchema.safeParse(request.body);
    if (!body.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    let address: { localpart: string; domain: string };
    try {
      address = parseFederatedAddress(body.data.recipient_address);
    } catch {
      return reply.code(400).send({ error: 'invalid_address' });
    }
    if (address.domain === deps.config.rpId) {
      return reply.code(400).send({ error: 'local_recipient' });
    }
    const ttlSeconds = body.data.ttl_seconds;
    if (
      ttlSeconds !== undefined &&
      (ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS)
    ) {
      return reply.code(400).send({ error: 'invalid_ttl' });
    }
    let ciphertextLength: number;
    try {
      ciphertextLength = decodeCiphertextBase64Url(body.data.ciphertext).length;
      decodeRoutingId(body.data.recipient_routing_id);
    } catch {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    if (ciphertextLength > 1024 * 1024) {
      return reply.code(413).send({ error: 'ciphertext_too_large' });
    }
    await deps.service.consumeFederationRate(
      auth,
      'federation-send',
      60,
      60,
    );
    try {
      const result = await deps.federation.submitEnvelope(address.domain, {
        id: body.data.id,
        recipient_routing_id: body.data.recipient_routing_id,
        ciphertext: body.data.ciphertext,
        ...(ttlSeconds === undefined ? {} : { ttl_seconds: ttlSeconds }),
      });
      return reply.code(201).send(result);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation send failed');
      return reply.code(502).send({ error: 'federation_unavailable' });
    }
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof AuthError) {
      reply.header('www-authenticate', 'DPoP');
      return reply.code(401).send({ error: 'unauthorized' });
    }
    if (error instanceof IdentityAuthError) {
      return reply.code(401).send({ error: 'unauthorized' });
    }
    if (error instanceof IdentityAttestationError) {
      return reply.code(403).send({ error: 'attestation_failed' });
    }
    if (error instanceof IdentityInputError) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    if (error instanceof IdentityConflictError) {
      return reply.code(409).send({ error: 'conflict' });
    }
    if (error instanceof IdentityNotFoundError) {
      return reply.code(404).send({ error: 'not_found' });
    }
    if (error instanceof IdentityRateLimitError) {
      return reply.code(429).send({ error: 'rate_limited' });
    }
    if (
      typeof error === 'object' &&
      error !== null &&
      'statusCode' in error &&
      typeof error.statusCode === 'number' &&
      error.statusCode >= 400 &&
      error.statusCode < 500
    ) {
      return reply.code(error.statusCode).send({ error: 'invalid_request' });
    }
    request.log.error({ event: 'unhandled_auth_error' }, 'unhandled_auth_error');
    return reply.code(500).send({ error: 'internal_error' });
  });

  app.setNotFoundHandler((_request, reply) =>
    reply.code(404).send({ error: 'not_found' }),
  );

  return app;
}

function preKeyUploadInput(
  input: z.infer<typeof PreKeyUploadSchema>,
): PreKeyUploadInput {
  const map = (
    keys: z.infer<typeof PreKeySchema>[] | undefined,
  ): Array<{ id: number; publicKey: string; signature?: string }> | undefined =>
    keys?.map((key) =>
      key.signature === undefined
        ? { id: key.id, publicKey: key.publicKey }
        : { id: key.id, publicKey: key.publicKey, signature: key.signature },
    );
  return {
    ...(input.signed_prekeys === undefined
      ? {}
      : { signed_prekeys: map(input.signed_prekeys) ?? [] }),
    ...(input.kyber_prekeys === undefined
      ? {}
      : { kyber_prekeys: map(input.kyber_prekeys) ?? [] }),
    ...(input.one_time_prekeys === undefined
      ? {}
      : { one_time_prekeys: map(input.one_time_prekeys) ?? [] }),
  };
}

function deviceInput(input: z.infer<typeof DeviceSchema>): DeviceRegistrationInput {
  return {
    name: input.name,
    platform: input.platform,
    dpopJwk: input.dpopJwk as never,
    identityKey: input.identityKey,
    registrationId: input.registrationId,
    signedPreKey: {
      id: input.signedPreKey.id,
      publicKey: input.signedPreKey.publicKey,
      signature: input.signedPreKey.signature,
    },
    kyberPreKey: {
      id: input.kyberPreKey.id,
      publicKey: input.kyberPreKey.publicKey,
      signature: input.kyberPreKey.signature,
    },
    ...(input.oneTimePreKeys === undefined
      ? {}
      : { oneTimePreKeys: input.oneTimePreKeys }),
    ...(input.attestationToken === undefined
      ? {}
      : { attestationToken: input.attestationToken }),
  };
}

async function authenticate(
  request: FastifyRequest,
  authenticator: Authenticator,
): Promise<AuthContext> {
  const authorization = singleHeader(request.headers.authorization);
  const dpop = singleHeader(request.headers.dpop);
  return authenticator.authenticate({
    method: request.method,
    path: request.raw.url ?? request.url,
    authorization,
    dpop,
  });
}

function singleHeader(value: string | string[] | undefined): string | undefined {
  if (value === undefined || Array.isArray(value)) return undefined;
  return value;
}
