import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { decodeRoutingId } from '../domain.js';
import type { RelayEnqueuer } from '../identity/relay-enqueuer.js';
import type { IdentityService } from '../identity/service.js';
import {
  FEDERATION_RESPONSE_HEADER,
  type FederationService,
} from './service.js';

const ResolveBodySchema = z.object({
  localpart: z.string().min(1).max(64),
});

const RESOLVE_PATH = '/_federation/v1/resolve';
const PREKEYS_PATH = '/_federation/v1/prekeys';
const ENVELOPES_PATH = '/_federation/v1/envelopes';
const IDENTITY_PATH = '/_federation/v1/identity';

const DeviceIdentityBodySchema = z
  .object({
    localpart: z.string().min(1).max(64),
    device_uuid: z.string().uuid(),
  })
  .strict();

const EnvelopeBodySchema = z
  .object({
    id: z.string(),
    recipient_routing_id: z.string(),
    ciphertext: z.string(),
    ttl_seconds: z.number().int().optional(),
  })
  .strict();

export function registerFederationRoutes(
  app: FastifyInstance,
  deps: {
    federation: FederationService;
    identity: IdentityService;
    relayEnqueuer: RelayEnqueuer;
  },
): void {
  app.post(RESOLVE_PATH, async (request, reply) => {
    const body = request.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const parsed = ResolveBodySchema.safeParse(body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    try {
      const verified = await deps.federation.verifyIncoming(
        request.headers.authorization,
        'POST',
        RESOLVE_PATH,
        body,
      );
      const address = await deps.identity.resolveAddress(parsed.data.localpart);
      reply.header(
        FEDERATION_RESPONSE_HEADER,
        await deps.federation.signResponse(verified.jti, RESOLVE_PATH, address),
      );
      return reply.code(200).send(address);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      await deps.federation.noteIncomingFailure(
        request.headers.authorization,
        message,
      );
      if (message === 'address_not_found') {
        return reply.code(404).send({ error: 'address_not_found' });
      }
      if (message === 'rate_limited') {
        return reply.code(429).send({ error: 'rate_limited' });
      }
      if (
        message.startsWith('federation_auth_') ||
        message === 'federation_replay' ||
        message === 'federation_request_mismatch' ||
        message === 'federation_body_mismatch'
      ) {
        return reply.code(401).send({ error: 'federation_unauthorized' });
      }
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation resolve failed');
      return reply.code(500).send({ error: 'federation_error' });
    }
  });

  app.post(PREKEYS_PATH, async (request, reply) => {
    const body = request.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const parsed = ResolveBodySchema.safeParse(body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    try {
      const verified = await deps.federation.verifyIncoming(
        request.headers.authorization,
        'POST',
        PREKEYS_PATH,
        body,
      );
      const bundles = await deps.identity.resolvePreKeyBundles(parsed.data.localpart);
      reply.header(
        FEDERATION_RESPONSE_HEADER,
        await deps.federation.signResponse(verified.jti, PREKEYS_PATH, bundles),
      );
      return reply.code(200).send(bundles);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      await deps.federation.noteIncomingFailure(
        request.headers.authorization,
        message,
      );
      if (message === 'prekey_bundle_not_found') {
        return reply.code(404).send({ error: 'prekey_bundle_not_found' });
      }
      if (message === 'rate_limited') {
        return reply.code(429).send({ error: 'rate_limited' });
      }
      if (
        message.startsWith('federation_auth_') ||
        message === 'federation_replay' ||
        message === 'federation_request_mismatch' ||
        message === 'federation_body_mismatch'
      ) {
        return reply.code(401).send({ error: 'federation_unauthorized' });
      }
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation prekey lookup failed');
      return reply.code(500).send({ error: 'federation_error' });
    }
  });

  app.post(IDENTITY_PATH, async (request, reply) => {
    const body = request.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const parsed = DeviceIdentityBodySchema.safeParse(body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    try {
      const verified = await deps.federation.verifyIncoming(
        request.headers.authorization,
        'POST',
        IDENTITY_PATH,
        body,
      );
      const identity = await deps.identity.getFederatedDeviceIdentity(
        parsed.data.localpart,
        parsed.data.device_uuid,
      );
      reply.header(
        FEDERATION_RESPONSE_HEADER,
        await deps.federation.signResponse(verified.jti, IDENTITY_PATH, identity),
      );
      return reply.code(200).send(identity);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      await deps.federation.noteIncomingFailure(
        request.headers.authorization,
        message,
      );
      if (message === 'device_identity_not_found') {
        return reply.code(404).send({ error: 'device_identity_not_found' });
      }
      if (message === 'rate_limited') {
        return reply.code(429).send({ error: 'rate_limited' });
      }
      if (
        message.startsWith('federation_auth_') ||
        message === 'federation_replay' ||
        message === 'federation_request_mismatch' ||
        message === 'federation_body_mismatch'
      ) {
        return reply.code(401).send({ error: 'federation_unauthorized' });
      }
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      request.log.warn({ error: message }, 'federation identity lookup failed');
      return reply.code(500).send({ error: 'federation_error' });
    }
  });

  app.post(ENVELOPES_PATH, async (request, reply) => {
    const body = request.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    const parsed = EnvelopeBodySchema.safeParse(body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'invalid_request' });
    }
    try {
      const verified = await deps.federation.verifyIncoming(
        request.headers.authorization,
        'POST',
        ENVELOPES_PATH,
        body,
      );
      let routingId: Buffer;
      try {
        routingId = decodeRoutingId(parsed.data.recipient_routing_id);
      } catch {
        return reply.code(400).send({ error: 'invalid_request' });
      }
      if (!(await deps.identity.isActiveDeviceRoutingId(routingId))) {
        return reply.code(404).send({ error: 'recipient_not_found' });
      }
      const result = await deps.relayEnqueuer.enqueue({
        id: parsed.data.id,
        recipient_routing_id: parsed.data.recipient_routing_id,
        ciphertext: parsed.data.ciphertext,
        ...(parsed.data.ttl_seconds === undefined
          ? {}
          : { ttl_seconds: parsed.data.ttl_seconds }),
      });
      const responseBody = {
        envelope_id: result.envelope_id,
        created_at: result.created_at,
        expires_at: result.expires_at,
      };
      reply.header(
        FEDERATION_RESPONSE_HEADER,
        await deps.federation.signResponse(
          verified.jti,
          ENVELOPES_PATH,
          responseBody,
        ),
      );
      reply.header('cache-control', 'no-store');
      return reply.code(result.status).send(responseBody);
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      await deps.federation.noteIncomingFailure(
        request.headers.authorization,
        message,
      );
      if (
        message.startsWith('federation_auth_') ||
        message === 'federation_replay' ||
        message === 'federation_request_mismatch' ||
        message === 'federation_body_mismatch'
      ) {
        return reply.code(401).send({ error: 'federation_unauthorized' });
      }
      if (message === 'federation_peer_not_allowed') {
        return reply.code(403).send({ error: 'federation_not_allowed' });
      }
      if (message === 'rate_limited') {
        return reply.code(429).send({ error: 'rate_limited' });
      }
      if (message.startsWith('relay_enqueue_http_4')) {
        return reply.code(400).send({ error: 'invalid_request' });
      }
      request.log.warn({ error: message }, 'federation envelope delivery failed');
      return reply.code(500).send({ error: 'federation_error' });
    }
  });
}
