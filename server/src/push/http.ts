import { randomUUID } from 'node:crypto';
import Fastify, { LogController, type FastifyInstance } from 'fastify';
import helmet from '@fastify/helmet';
import { z } from 'zod';
import { decodeRoutingId } from '../domain.js';
import type { PushService } from './service.js';

const WakeSchema = z
  .object({ routing_id: z.string().regex(/^[A-Za-z0-9_-]{22}$/u) })
  .strict();

export interface PushAppDeps {
  readonly service: PushService;
  readonly logger?: boolean;
}

/**
 * Internal push service. There is no content-bearing API: it accepts an opaque
 * routing id and emits a generic wake through FCM/APNs. The endpoint must be
 * reachable only through mTLS/service mesh; `/internal/*` must never be exposed
 * by the public edge.
 */
export function buildPushApp(deps: PushAppDeps): FastifyInstance {
  const app = Fastify({
    logger: deps.logger === true,
    logController: new LogController({ disableRequestLogging: true }),
    bodyLimit: 16 * 1024,
    trustProxy: false,
    requestIdHeader: false,
    genReqId: () => randomUUID(),
  });

  app.register(helmet, {
    contentSecurityPolicy: false,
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
      'push_request_completed',
    );
  });

  app.get('/healthz', async () => ({ status: 'ok' }));

  app.post('/internal/push/wake', async (request, reply) => {
    const body = WakeSchema.safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: 'invalid_request' });
    let routingId: Buffer;
    try {
      routingId = decodeRoutingId(body.data.routing_id);
    } catch {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const sent = await deps.service.wake(routingId);
    // Best effort and deliberately indistinguishable to the internal caller.
    return reply.code(202).send({ accepted: true, sent });
  });

  app.setErrorHandler((_error, request, reply) => {
    request.log.error({ event: 'push_unhandled_error' }, 'push_unhandled_error');
    return reply.code(500).send({ error: 'internal_error' });
  });

  app.setNotFoundHandler((_request, reply) =>
    reply.code(404).send({ error: 'not_found' }),
  );

  return app;
}
