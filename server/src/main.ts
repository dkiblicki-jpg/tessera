import { createRemoteJWKSet } from 'jose';
import { buildApp } from './app.js';
import {
  DeviceAuthenticator,
  HttpDeviceStatusChecker,
  SqlDpopReplayStore,
} from './auth.js';
import { InternalAuthenticator } from './internal-auth.js';
import {
  DEFAULT_MAX_BYTES_PER_ROUTING,
  DEFAULT_MAX_ENVELOPES_PER_ROUTING,
  EnvelopeStore,
} from './envelope-store.js';
import { createPostgresSql } from './postgres.js';
import { RelayHub } from './relay-hub.js';
import { RelayRateLimiter } from './relay-rate-limit.js';
import { PostgresWakeBus } from './wake-bus.js';
import { HttpWakePublisher, NoopWakePublisher } from './wake.js';

interface RuntimeConfig {
  readonly databaseUrl: string;
  readonly jwksUrl: string;
  readonly authDeviceStatusUrl: string;
  readonly internalServiceToken: string;
  readonly issuer: string;
  readonly audience: string;
  readonly publicOrigin: string;
  readonly wakeUrl: string | undefined;
  readonly listenHost: string;
  readonly listenPort: number;
  readonly maxEnvelopesPerRouting: number;
  readonly maxBytesPerRouting: number;
}

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(`missing required environment variable: ${name}`);
  }
  return value;
}

function httpsUrl(name: string, value: string): string {
  const url = new URL(value);
  if (url.protocol !== 'https:' && url.hostname !== 'localhost') {
    throw new Error(`${name} must use HTTPS`);
  }
  return url.toString();
}

function internalUrl(name: string, value: string): string {
  const url = new URL(value);
  if (
    url.protocol !== 'https:' &&
    !(
      url.protocol === 'http:' &&
      (url.hostname === 'auth' ||
        url.hostname.startsWith('auth-') ||
        url.hostname === 'relay' ||
        url.hostname.startsWith('relay-') ||
        url.hostname === 'localhost' ||
        url.hostname === '127.0.0.1')
    )
  ) {
    throw new Error(`${name} must use HTTPS or the internal auth host`);
  }
  return url.toString();
}

function positiveInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1) {
    throw new Error(`${name} must be a positive integer`);
  }
  return value;
}

function loadConfig(): RuntimeConfig {
  return {
    databaseUrl: required('DATABASE_URL'),
    jwksUrl: internalUrl('AUTH_JWKS_URL', required('AUTH_JWKS_URL')),
    authDeviceStatusUrl: internalUrl(
      'AUTH_DEVICE_STATUS_URL',
      required('AUTH_DEVICE_STATUS_URL'),
    ),
    internalServiceToken: required('INTERNAL_SERVICE_TOKEN'),
    issuer: required('AUTH_ISSUER'),
    audience: required('AUTH_AUDIENCE'),
    publicOrigin: new URL(
      httpsUrl('PUBLIC_ORIGIN', required('PUBLIC_ORIGIN')),
    ).origin,
    wakeUrl:
      process.env.PUSH_WAKE_URL === undefined ||
      process.env.PUSH_WAKE_URL.trim() === ''
        ? undefined
        : httpsUrl('PUSH_WAKE_URL', process.env.PUSH_WAKE_URL),
    listenHost: process.env.LISTEN_HOST ?? '127.0.0.1',
    listenPort: Number(process.env.LISTEN_PORT ?? '8080'),
    maxEnvelopesPerRouting: positiveInt(
      'RELAY_MAX_ENVELOPES_PER_ROUTING',
      DEFAULT_MAX_ENVELOPES_PER_ROUTING,
    ),
    maxBytesPerRouting: positiveInt(
      'RELAY_MAX_BYTES_PER_ROUTING',
      DEFAULT_MAX_BYTES_PER_ROUTING,
    ),
  };
}

async function main(): Promise<void> {
  const config = loadConfig();
  if (!Number.isInteger(config.listenPort) || config.listenPort < 1) {
    throw new Error('LISTEN_PORT must be a valid port');
  }

  const sql = createPostgresSql(config.databaseUrl);
  const store = new EnvelopeStore(sql, {
    maxEnvelopesPerRouting: config.maxEnvelopesPerRouting,
    maxBytesPerRouting: config.maxBytesPerRouting,
  });
  const replayStore = new SqlDpopReplayStore(sql);
  const rateLimiter = new RelayRateLimiter(sql);
  const jwks = createRemoteJWKSet(new URL(config.jwksUrl));
  const deviceStatus = new HttpDeviceStatusChecker(
    config.authDeviceStatusUrl,
    config.internalServiceToken,
  );
  const authenticator = new DeviceAuthenticator({
    jwks,
    issuer: config.issuer,
    audience: config.audience,
    publicOrigin: config.publicOrigin,
    replayStore,
    isDeviceActive: (deviceId) => deviceStatus.isDeviceActive(deviceId),
  });
  const internalAuthenticator = new InternalAuthenticator({
    jwks,
    issuer: config.issuer,
    audience: `${config.audience}:internal`,
    replayStore,
  });
  const hub = new RelayHub();
  let wakeBus: PostgresWakeBus | undefined;
  try {
    wakeBus = new PostgresWakeBus(config.databaseUrl, hub);
    await wakeBus.start();
  } catch {
    // The WebSocket bus is a latency optimization, not a delivery guarantee.
    // Push and pull still work; run local-only rather than fail startup.
    if (wakeBus !== undefined) {
      await wakeBus.close().catch(() => undefined);
      wakeBus = undefined;
    }
    process.stderr.write('wake_bus_unavailable\n');
  }

  const app = buildApp({
    authenticator,
    store,
    wakePublisher:
      config.wakeUrl === undefined
        ? new NoopWakePublisher()
        : new HttpWakePublisher(config.wakeUrl),
    internalAuthenticator,
    hub,
    ...(wakeBus === undefined ? {} : { wakeBus }),
    rateLimiter,
    logger: true,
  });

  let sweeping = false;
  const sweep = async (): Promise<void> => {
    if (sweeping) return;
    sweeping = true;
    try {
      const now = new Date();
      const removed = await store.sweepExpired(now);
      const replays = await store.cleanupReplayCache(now);
      const limits = await rateLimiter.sweep(now);
      if (removed > 0 || replays > 0 || limits > 0) {
        app.log.info(
          { event: 'relay_sweep', removed, replays, limits },
          'relay_sweep',
        );
      }
    } catch {
      app.log.error({ event: 'relay_sweep_failed' }, 'relay_sweep_failed');
    } finally {
      sweeping = false;
    }
  };

  const sweeper = setInterval(() => void sweep(), 60_000);
  sweeper.unref();
  await sweep();

  const shutdown = async (signal: string): Promise<void> => {
    clearInterval(sweeper);
    app.log.info({ event: 'shutdown', signal }, 'shutdown');
    await app.close();
    await wakeBus?.close();
    await sql.close();
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: config.listenHost, port: config.listenPort });
}

main().catch((error: unknown) => {
  // Never print the error object: a misconfigured value could include a URL
  // with credentials. A classification is sufficient for operators.
  const classification =
    error instanceof Error && error.message.startsWith('missing required')
      ? error.message
      : 'startup_failed';
  process.stderr.write(`${classification}\n`);
  process.exitCode = 1;
});
