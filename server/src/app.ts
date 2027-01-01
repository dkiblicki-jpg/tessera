import { randomUUID } from 'node:crypto';
import Fastify, {
  LogController,
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
} from 'fastify';
import helmet from '@fastify/helmet';
import websocket from '@fastify/websocket';
import { z } from 'zod';
import {
  AuthError,
  type Authenticator,
  type AuthContext,
} from './auth.js';
import type { InternalAuthenticator } from './internal-auth.js';
import type { RelayHub, RelaySocket } from './relay-hub.js';
import type { RelayRateLimiter } from './relay-rate-limit.js';
import type { RelayWakeBus } from './wake-bus.js';
import {
  DEFAULT_TTL_SECONDS,
  EnvelopeConflictError,
  EnvelopeQuotaError,
  EnvelopeValidationError,
  MAX_TTL_SECONDS,
  MIN_TTL_SECONDS,
  decodeCiphertextBase64Url,
  decodeRoutingId,
  isUuid,
} from './domain.js';
import { EnvelopeStore } from './envelope-store.js';
import type { WakePublisher } from './wake.js';

export interface AppDependencies {
  readonly authenticator: Authenticator;
  readonly store: EnvelopeStore;
  readonly wakePublisher: WakePublisher;
  readonly internalAuthenticator?: InternalAuthenticator;
  readonly hub?: RelayHub;
  readonly wakeBus?: RelayWakeBus;
  readonly rateLimiter?: RelayRateLimiter;
  readonly now?: () => Date;
  readonly logger?: boolean;
}

const EnvelopeBodySchema = z
  .object({
    id: z.string(),
    recipient_routing_id: z.string(),
    ciphertext: z.string(),
    ttl_seconds: z.number().int().optional(),
  })
  .strict();

const PullQuerySchema = z
  .object({
    limit: z.coerce.number().int().min(1).max(100).default(50),
  })
  .strict();

const DrainBodySchema = z
  .object({
    routing_ids: z.array(z.string()).min(1).max(127),
    reason: z.enum([
      'account.delete',
      'device.revoke',
      'device.revoke_all',
      'recovery.reset',
    ]),
  })
  .strict();

interface EnvelopeParams extends Record<string, unknown> {
  id: string;
}

export function buildApp(deps: AppDependencies): FastifyInstance {
  const now = deps.now ?? (() => new Date());
  const app = Fastify({
    logger: deps.logger === true,
    logController: new LogController({ disableRequestLogging: true }),
    bodyLimit: 2 * 1024 * 1024,
    trustProxy: false,
    requestIdHeader: false,
    genReqId: () => randomUUID(),
  });

  const enforceRate = async (
    scope: string,
    auth: AuthContext,
    limit: number,
    reply: FastifyReply,
  ): Promise<boolean> => {
    if (deps.rateLimiter === undefined) return true;
    const decision = await deps.rateLimiter.consume(
      scope,
      auth.deviceId,
      limit,
      60,
      now(),
    );
    if (decision.allowed) return true;
    reply.header('retry-after', String(decision.retryAfterSeconds));
    await reply.code(429).send({ error: 'rate_limited' });
    return false;
  };

  registerPlugins(app);
  app.register(websocket);

  app.addHook('onResponse', async (request, reply) => {
    // Deliberately no URL, query, headers, body or envelope id. Route template
    // is enough for latency/error metrics and cannot identify an envelope.
    request.log.info(
      {
        method: request.method,
        route: request.routeOptions.url ?? 'unmatched',
        statusCode: reply.statusCode,
        responseTimeMs: Math.round(reply.elapsedTime),
      },
      'request_completed',
    );
  });

  app.get('/healthz', async () => ({ status: 'ok' }));
  app.get('/readyz', async (_request, reply) => {
    try {
      const ready = await deps.store.ping();
      return ready ? { status: 'ready' } : reply.code(503).send({ status: 'unavailable' });
    } catch {
      return reply.code(503).send({ status: 'unavailable' });
    }
  });

  app.post('/v1/relay/envelopes', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    if (!(await enforceRate('upload', auth, 60, reply))) return;

    const parsed = EnvelopeBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }

    let ciphertext: Buffer;
    let recipientRoutingId: Buffer;
    try {
      ciphertext = decodeCiphertextBase64Url(parsed.data.ciphertext);
      recipientRoutingId = decodeRoutingId(parsed.data.recipient_routing_id);
    } catch (error) {
      if (error instanceof EnvelopeValidationError) {
        return reply.code(400).send({ error: error.code });
      }
      throw error;
    }

    if (ciphertext.length > 1024 * 1024) {
      return reply.code(413).send({ error: 'ciphertext_too_large' });
    }

    const ttlSeconds = parsed.data.ttl_seconds ?? DEFAULT_TTL_SECONDS;
    if (ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
      return reply.code(400).send({ error: 'invalid_ttl' });
    }
    if (!isUuid(parsed.data.id)) {
      return reply.code(400).send({ error: 'invalid_envelope_id' });
    }

    let result;
    try {
      result = await deps.store.insertEnvelope(
        {
          id: parsed.data.id,
          recipientRoutingId,
          ciphertext,
          ttlSeconds,
        },
        now(),
      );
    } catch (error) {
      if (error instanceof EnvelopeConflictError) {
        return reply.code(409).send({ error: 'envelope_id_conflict' });
      }
      if (error instanceof EnvelopeQuotaError) {
        return reply.code(429).send({ error: 'recipient_storage_full' });
      }
      if (error instanceof EnvelopeValidationError) {
        return reply.code(400).send({ error: error.code });
      }
      throw error;
    }

    if (result.inserted) {
      // Push is a hint, not a delivery guarantee. Its failure must not fail the
      // accepted envelope and must never put content/sender in a payload.
      void deps.wakePublisher.wake(recipientRoutingId).catch(() => {
        request.log.warn({ event: 'wake_failed' }, 'wake_failed');
      });
      if (deps.wakeBus !== undefined) {
        // Cross-instance LISTEN/NOTIFY fan-out. The bus listener on every
        // instance (including this one) feeds the local RelayHub.
        void deps.wakeBus.publish(recipientRoutingId).catch(() => {
          request.log.warn({ event: 'wake_bus_failed' }, 'wake_bus_failed');
        });
      } else {
        deps.hub?.publish(recipientRoutingId);
      }
    }

    reply.code(result.inserted ? 201 : 200);
    reply.header('cache-control', 'no-store');
    return {
      envelope_id: result.id,
      created_at: result.createdAt.toISOString(),
      expires_at: result.expiresAt.toISOString(),
    };
  });

  app.get('/v1/relay/envelopes', async (request, reply) => {
    const auth = await authenticate(request, deps.authenticator);
    if (!(await enforceRate('pull', auth, 120, reply))) return;
    const parsed = PullQuerySchema.safeParse(request.query);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }

    const items = await deps.store.pull(auth.routingId, now(), parsed.data.limit);
    reply.header('cache-control', 'no-store');
    return {
      items: items.map((item) => ({
        id: item.id,
        ciphertext: item.ciphertext.toString('base64url'),
        size: item.size,
        created_at: item.createdAt.toISOString(),
        expires_at: item.expiresAt.toISOString(),
      })),
    };
  });

  app.post<{ Params: EnvelopeParams }>(
    '/v1/relay/envelopes/:id/ack',
    async (request, reply) => {
      const auth = await authenticate(request, deps.authenticator);
      if (!(await enforceRate('ack', auth, 120, reply))) return;
      if (!isUuid(request.params.id)) {
        return reply.code(400).send({ error: 'invalid_envelope_id' });
      }

      // Idempotent and deliberately indistinguishable from "already deleted" /
      // "not yours". Authorization comes from the authenticated routing id.
      await deps.store.ack(request.params.id, auth.routingId);
      return reply.code(204).send();
    },
  );

  app.after(() => {
    if (deps.hub === undefined) return;
    app.get(
      '/v1/relay/ws',
      { websocket: true },
      (socket, request) => {
        void (async () => {
          let auth;
          try {
            auth = await authenticate(request, deps.authenticator);
          } catch {
            socket.close(1008, 'unauthorized');
            return;
          }
          const hub = deps.hub;
          if (hub === undefined) {
            socket.close(1011, 'unavailable');
            return;
          }
          const relaySocket = socket as unknown as RelaySocket;
          hub.subscribe(auth.routingId, relaySocket);
          socket.send(JSON.stringify({ type: 'connected' }));

          // Never keep a socket alive beyond the access token's exp.
          const tokenRemainingMs =
            auth.expiresAt === undefined
              ? 9 * 60 * 1000
              : Math.max(0, auth.expiresAt.getTime() - Date.now());
          const maxAge = setTimeout(
            () => socket.close(1001, 'reauth'),
            Math.min(9 * 60 * 1000, tokenRemainingMs),
          );
          const heartbeat = setInterval(() => {
            try {
              socket.ping();
            } catch {
              socket.close(1011, 'heartbeat');
            }
          }, 30_000);
          socket.on('close', () => {
            clearTimeout(maxAge);
            clearInterval(heartbeat);
          });
        })();
      },
    );
  });

  app.post('/internal/relay/envelopes', async (request, reply) => {
    if (deps.internalAuthenticator === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    await deps.internalAuthenticator.authenticate(
      singleHeader(request.headers.authorization),
      'relay.enqueue',
    );
    const parsed = EnvelopeBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    let ciphertext: Buffer;
    let recipientRoutingId: Buffer;
    try {
      ciphertext = decodeCiphertextBase64Url(parsed.data.ciphertext);
      recipientRoutingId = decodeRoutingId(parsed.data.recipient_routing_id);
    } catch (error) {
      if (error instanceof EnvelopeValidationError) {
        return reply.code(400).send({ error: error.code });
      }
      throw error;
    }
    if (ciphertext.length > 1024 * 1024) {
      return reply.code(413).send({ error: 'ciphertext_too_large' });
    }
    const ttlSeconds = parsed.data.ttl_seconds ?? DEFAULT_TTL_SECONDS;
    if (ttlSeconds < MIN_TTL_SECONDS || ttlSeconds > MAX_TTL_SECONDS) {
      return reply.code(400).send({ error: 'invalid_ttl' });
    }
    if (!isUuid(parsed.data.id)) {
      return reply.code(400).send({ error: 'invalid_envelope_id' });
    }
    const result = await deps.store.insertEnvelope(
      {
        id: parsed.data.id,
        recipientRoutingId,
        ciphertext,
        ttlSeconds,
      },
      now(),
    );
    if (result.inserted) {
      void deps.wakePublisher.wake(recipientRoutingId).catch(() => {
        request.log.warn({ event: 'wake_failed' }, 'wake_failed');
      });
      if (deps.wakeBus !== undefined) {
        void deps.wakeBus.publish(recipientRoutingId).catch(() => {
          request.log.warn({ event: 'wake_bus_failed' }, 'wake_bus_failed');
        });
      } else {
        deps.hub?.publish(recipientRoutingId);
      }
    }
    reply.header('cache-control', 'no-store');
    return reply.code(result.inserted ? 201 : 200).send({
      envelope_id: result.id,
      created_at: result.createdAt.toISOString(),
      expires_at: result.expiresAt.toISOString(),
    });
  });

  app.post('/internal/relay/drain', async (request, reply) => {
    if (deps.internalAuthenticator === undefined) {
      return reply.code(404).send({ error: 'not_found' });
    }
    await deps.internalAuthenticator.authenticate(
      singleHeader(request.headers.authorization),
    );
    const body = DrainBodySchema.safeParse(request.body);
    if (!body.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    let routingIds: Buffer[];
    try {
      routingIds = body.data.routing_ids.map((value) => decodeRoutingId(value));
    } catch {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const removed = await deps.store.drainRoutingIds(routingIds);
    deps.hub?.closeRoutingIds(routingIds);
    reply.header('cache-control', 'no-store');
    // Count only: routing ids are never logged or echoed.
    return reply.code(200).send({ removed });
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof AuthError) {
      reply.header('www-authenticate', 'DPoP');
      return reply.code(401).send({ error: 'unauthorized' });
    }
    if (error instanceof EnvelopeValidationError) {
      return reply.code(400).send({ error: error.code });
    }
    if (error instanceof EnvelopeConflictError) {
      return reply.code(409).send({ error: 'envelope_id_conflict' });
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

    request.log.error({ event: 'unhandled_error' }, 'unhandled_error');
    return reply.code(500).send({ error: 'internal_error' });
  });

  app.setNotFoundHandler((_request, reply) =>
    reply.code(404).send({ error: 'not_found' }),
  );

  return app;
}

function registerPlugins(app: FastifyInstance): void {
  app.register(helmet, {
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-site' },
    referrerPolicy: { policy: 'no-referrer' },
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true,
    },
  });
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
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    // Duplicate security headers are ambiguous; reject rather than pick one.
    return undefined;
  }
  return value;
}
