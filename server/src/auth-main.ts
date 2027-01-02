import { KMSClient } from '@aws-sdk/client-kms';
import {
  GetSecretValueCommand,
  SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import { createLocalJWKSet } from 'jose';
import { buildAuthApp } from './identity/http.js';
import { FederationService } from './federation/service.js';
import { registerFederationRoutes } from './federation/http.js';
import { AwsKmsKeyService } from './identity/aws-kms.js';
import {
  AppAttestVerifier,
  CompositeAttestationVerifier,
  PlayIntegrityVerifier,
  type AttestationVerifier,
} from './identity/attestation.js';
import { IdentityService } from './identity/service.js';
import { SqlDpopReplayStore, DeviceAuthenticator } from './auth.js';
import { createPostgresSql } from './postgres.js';
import { defaultIdentityConfig } from './identity/config.js';
import { HttpRelayRevoker } from './identity/relay-revoker.js';
import { HttpRelayEnqueuer } from './identity/relay-enqueuer.js';
import { TwilioSmsSender } from './identity/twilio-sms.js';
import type { SmsSender } from './identity/sms.js';

interface RuntimeConfig {
  readonly databaseUrl: string;
  readonly awsRegion: string;
  readonly kmsEncryptionKeyId: string;
  readonly kmsHmacKeyId: string;
  readonly kmsSigningKeyId: string;
  readonly federationKmsSigningKeyId: string;
  readonly twilioSecretArn: string;
  readonly playIntegritySecretArn: string;
  readonly playIntegrityPackageName: string;
  readonly appAttestBundleId: string;
  readonly appAttestTeamId: string;
  readonly appAttestAllowDevelopment: boolean;
  readonly relayInternalDrainUrl: string;
  readonly relayInternalEnqueueUrl: string;
  readonly internalServiceToken: string;
  readonly rpId: string;
  readonly rpName: string;
  readonly expectedOrigin: string;
  readonly additionalOrigins: string[];
  readonly androidAssetLinkFingerprints: string[];
  readonly publicOrigin: string;
  readonly issuer: string;
  readonly audience: string;
  readonly listenHost: string;
  readonly listenPort: number;
}

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(`missing required environment variable: ${name}`);
  }
  return value;
}

function internalUrl(name: string, value: string): string {
  const url = new URL(value);
  if (
    url.protocol !== 'https:' &&
    !(
      url.protocol === 'http:' &&
      (url.hostname === 'relay' ||
        url.hostname === 'localhost' ||
        url.hostname === '127.0.0.1')
    )
  ) {
    throw new Error(`${name} must use HTTPS or the internal relay host`);
  }
  return url.toString();
}

function httpsUrl(name: string, value: string): string {
  const url = new URL(value);
  if (url.protocol !== 'https:' && url.hostname !== 'localhost') {
    throw new Error(`${name} must use HTTPS`);
  }
  return url.toString();
}

function androidAssetLinkFingerprints(): string[] {
  return (process.env.ANDROID_ASSETLINKS_SHA256 ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value !== '')
    .map((value) => {
      const hex = value.replaceAll(':', '').toUpperCase();
      if (!/^[0-9A-F]{64}$/u.test(hex)) {
        throw new Error('ANDROID_ASSETLINKS_SHA256 entries must be SHA-256 hex fingerprints');
      }
      return hex.match(/.{2}/gu)?.join(':') ?? '';
    });
}

function androidOrigins(fingerprints: readonly string[]): string[] {
  return fingerprints.map((fingerprint) => {
    const hex = fingerprint.replaceAll(':', '');
    return `android:apk-key-hash:${Buffer.from(hex, 'hex').toString('base64url')}`;
  });
}

function additionalOrigins(): string[] {
  return (process.env.AUTH_ADDITIONAL_ORIGINS ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value !== '')
    .map((value) => {
      if (!value.startsWith('https://') && !value.startsWith('android:apk-key-hash:')) {
        throw new Error('AUTH_ADDITIONAL_ORIGINS entries must be https:// or android:apk-key-hash: origins');
      }
      return value;
    });
}

function loadConfig(): RuntimeConfig {
  const fingerprints = androidAssetLinkFingerprints();
  const relayDrainUrl = required('RELAY_INTERNAL_DRAIN_URL');
  const kmsSigningKeyId = required('KMS_SIGNING_KEY_ID');
  return {
    databaseUrl: required('DATABASE_URL'),
    awsRegion: required('AWS_REGION'),
    kmsEncryptionKeyId: required('KMS_ACCOUNT_ENCRYPTION_KEY_ID'),
    kmsHmacKeyId: required('KMS_HMAC_KEY_ID'),
    kmsSigningKeyId,
    federationKmsSigningKeyId:
      process.env.KMS_FEDERATION_SIGNING_KEY_ID ?? kmsSigningKeyId,
    twilioSecretArn: required('TWILIO_SECRET_ARN'),
    playIntegritySecretArn: required('PLAY_INTEGRITY_SECRET_ARN'),
    playIntegrityPackageName: required('PLAY_INTEGRITY_PACKAGE_NAME'),
    appAttestBundleId: required('APP_ATTEST_BUNDLE_ID'),
    appAttestTeamId: required('APP_ATTEST_TEAM_ID'),
    appAttestAllowDevelopment:
      process.env.APP_ATTEST_ALLOW_DEVELOPMENT === 'true',
    relayInternalDrainUrl: internalUrl('RELAY_INTERNAL_DRAIN_URL', relayDrainUrl),
    relayInternalEnqueueUrl: internalUrl(
      'RELAY_INTERNAL_ENQUEUE_URL',
      process.env.RELAY_INTERNAL_ENQUEUE_URL ??
        relayDrainUrl.replace(/\/drain$/u, '/envelopes'),
    ),
    internalServiceToken: required('INTERNAL_SERVICE_TOKEN'),
    rpId: required('AUTH_RP_ID'),
    rpName: process.env.AUTH_RP_NAME ?? 'Tessera',
    expectedOrigin: httpsUrl(
      'AUTH_EXPECTED_ORIGIN',
      required('AUTH_EXPECTED_ORIGIN'),
    ),
    additionalOrigins: [
      ...additionalOrigins(),
      ...androidOrigins(fingerprints),
    ],
    androidAssetLinkFingerprints: fingerprints,
    publicOrigin: httpsUrl('AUTH_PUBLIC_ORIGIN', required('AUTH_PUBLIC_ORIGIN')),
    issuer: required('AUTH_ISSUER'),
    audience: required('AUTH_AUDIENCE'),
    listenHost: process.env.LISTEN_HOST ?? '127.0.0.1',
    listenPort: Number(process.env.LISTEN_PORT ?? '8081'),
  };
}

async function loadSmsSender(config: RuntimeConfig): Promise<SmsSender> {
  const client = new SecretsManagerClient({ region: config.awsRegion });
  const response = await client.send(
    new GetSecretValueCommand({ SecretId: config.twilioSecretArn }),
  );
  if (response.SecretString === undefined) {
    throw new Error('twilio_secret_missing');
  }
  const parsed = JSON.parse(response.SecretString) as {
    accountSid?: string;
    authToken?: string;
    from?: string;
  };
  if (
    parsed.accountSid === undefined ||
    parsed.authToken === undefined ||
    parsed.from === undefined
  ) {
    throw new Error('twilio_secret_invalid');
  }
  return new TwilioSmsSender({
    accountSid: parsed.accountSid,
    authToken: parsed.authToken,
    from: parsed.from,
  });
}

async function loadAttestationVerifier(
  config: RuntimeConfig,
): Promise<AttestationVerifier> {
  const client = new SecretsManagerClient({ region: config.awsRegion });
  const response = await client.send(
    new GetSecretValueCommand({ SecretId: config.playIntegritySecretArn }),
  );
  if (response.SecretString === undefined) {
    throw new Error('play_integrity_secret_missing');
  }
  const parsed = JSON.parse(response.SecretString) as {
    client_email?: string;
    private_key?: string;
  };
  if (
    parsed.client_email === undefined ||
    parsed.private_key === undefined
  ) {
    throw new Error('play_integrity_secret_invalid');
  }
  const android = new PlayIntegrityVerifier({
    packageName: config.playIntegrityPackageName,
    clientEmail: parsed.client_email,
    privateKey: parsed.private_key,
  });
  const ios = new AppAttestVerifier({
    bundleIdentifier: config.appAttestBundleId,
    teamIdentifier: config.appAttestTeamId,
    allowDevelopmentEnvironment: config.appAttestAllowDevelopment,
  });
  return new CompositeAttestationVerifier(android, ios);
}

async function main(): Promise<void> {
  const config = loadConfig();
  if (!Number.isInteger(config.listenPort) || config.listenPort < 1) {
    throw new Error('invalid LISTEN_PORT');
  }

  const sql = createPostgresSql(config.databaseUrl);
  const replayStore = new SqlDpopReplayStore(sql);
  const kmsClient = new KMSClient({ region: config.awsRegion });
  const keys = new AwsKmsKeyService(kmsClient, {
    accountEncryptionKeyId: config.kmsEncryptionKeyId,
    hmacKeyId: config.kmsHmacKeyId,
    signingKeyId: config.kmsSigningKeyId,
  });
  const federationKeys = new AwsKmsKeyService(kmsClient, {
    accountEncryptionKeyId: config.kmsEncryptionKeyId,
    hmacKeyId: config.kmsHmacKeyId,
    signingKeyId: config.federationKmsSigningKeyId,
  });
  const sms = await loadSmsSender(config);
  const attestation = await loadAttestationVerifier(config);
  const identityConfig = defaultIdentityConfig({
    rpName: config.rpName,
    rpId: config.rpId,
    expectedOrigin: new URL(config.expectedOrigin).origin,
    additionalOrigins: config.additionalOrigins,
    publicOrigin: new URL(config.publicOrigin).origin,
    issuer: config.issuer,
    audience: config.audience,
  });
  const relayRevoker = new HttpRelayRevoker(
    config.relayInternalDrainUrl,
    keys,
    identityConfig.issuer,
    identityConfig.audience,
  );
  const relayEnqueuer = new HttpRelayEnqueuer(
    config.relayInternalEnqueueUrl,
    keys,
    identityConfig.issuer,
    identityConfig.audience,
  );

  const service = new IdentityService({
    sql,
    keys,
    sms,
    replayStore,
    config: identityConfig,
    relayRevoker,
    attestation,
  });
  const authenticator = new DeviceAuthenticator({
    jwks: createLocalJWKSet(await keys.jwks()),
    issuer: identityConfig.issuer,
    audience: identityConfig.audience,
    publicOrigin: identityConfig.publicOrigin,
    replayStore,
    isDeviceActive: (deviceId) => service.isDeviceUsable(deviceId),
  });
  const federation = new FederationService({
    sql,
    keys: federationKeys,
    ownDomain: identityConfig.rpId,
    rateLimitPerMinute: Number(
      process.env.FEDERATION_RATE_LIMIT_PER_MINUTE ?? '120',
    ),
  });
  const app = buildAuthApp({
    service,
    authenticator,
    keys,
    config: identityConfig,
    internalServiceToken: config.internalServiceToken,
    androidAssetLinkFingerprints: config.androidAssetLinkFingerprints,
    federation,
    federationKeys,
    logger: true,
  });
  registerFederationRoutes(app, {
    federation,
    identity: service,
    relayEnqueuer,
  });

  const cleanup = async (): Promise<void> => {
    try {
      await sql.query(`DELETE FROM dpop_replays WHERE expires_at <= now()`);
      await sql.query(`DELETE FROM federation_replays WHERE expires_at <= now()`);
      await sql.query(
        `DELETE FROM sms_challenges WHERE expires_at < now() - interval '1 day'`,
      );
      await sql.query(
        `DELETE FROM auth_challenges WHERE expires_at < now() - interval '1 day'`,
      );
      await sql.query(
        `DELETE FROM flow_tickets WHERE expires_at < now() - interval '1 day'`,
      );
      await sql.query(`DELETE FROM rate_limits WHERE expires_at <= now()`);
      await sql.query(
        `DELETE FROM recovery_requests
          WHERE (status = 'cancelled' AND cancelled_at < now() - interval '1 day')
             OR (status = 'claimed' AND claimed_at < now() - interval '30 days')
             OR (status = 'pending' AND expires_at < now() - interval '1 day')`,
      );
      await service.processPendingDrains(100, new Date());
    } catch {
      app.log.error({ event: 'auth_cleanup_failed' }, 'auth_cleanup_failed');
    }
  };
  const timer = setInterval(() => void cleanup(), 60_000);
  timer.unref();
  await cleanup();

  const shutdown = async (signal: string): Promise<void> => {
    clearInterval(timer);
    app.log.info({ event: 'shutdown', signal }, 'shutdown');
    await app.close();
    await sql.close();
  };
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
  process.once('SIGINT', () => void shutdown('SIGINT'));

  await app.listen({ host: config.listenHost, port: config.listenPort });
}

main().catch((error: unknown) => {
  const message =
    error instanceof Error && error.message.startsWith('missing required')
      ? error.message
      : 'startup_failed';
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
});
