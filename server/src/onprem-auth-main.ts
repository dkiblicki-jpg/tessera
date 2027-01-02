import { resolve } from 'node:path';
import { createLocalJWKSet } from 'jose';
import { CachedRevocationList } from '@attestkit/verifier';
import { buildAuthApp } from './identity/http.js';
import { IdentityService } from './identity/service.js';
import { SqlDpopReplayStore, DeviceAuthenticator } from './auth.js';
import { createPostgresSql } from './postgres.js';
import { defaultIdentityConfig } from './identity/config.js';
import { HttpRelayRevoker } from './identity/relay-revoker.js';
import { HttpRelayEnqueuer } from './identity/relay-enqueuer.js';
import { DisabledSmsSender } from './identity/sms.js';
import { loadLocalKmsFromFiles } from './identity/local-kms-file.js';
import { AdminService } from './admin/service.js';
import { BackupService } from './admin/backup.js';
import { registerAdminRoutes } from './admin/http.js';
import { FederationService } from './federation/service.js';
import { registerFederationRoutes } from './federation/http.js';
import {
  AndroidKeyAttestationVerifier,
  loadAndroidKeyAttestationRoots,
} from './identity/android-key-attestation.js';
import {
  AppAttestVerifier,
  CompositeAttestationVerifier,
} from './identity/attestation.js';

interface RuntimeConfig {
  readonly databaseUrl: string;
  readonly masterKeyPath: string;
  readonly jwtPrivateKeyPath: string;
  readonly federationJwtPrivateKeyPath: string;
  readonly fieldKeyId: string;
  readonly hmacKeyId: string;
  readonly signingKeyId: string;
  readonly federationSigningKeyId: string;
  readonly relayInternalDrainUrl: string;
  readonly relayInternalEnqueueUrl: string;
  readonly internalServiceToken: string;
  readonly rpId: string;
  readonly rpName: string;
  readonly expectedOrigin: string;
  readonly additionalOrigins: string[];
  readonly androidAssetLinkFingerprints: string[];
  readonly androidKeyAttestationRootsFile: string;
  readonly appAttestBundleId?: string;
  readonly appAttestTeamId?: string;
  readonly appAttestAllowDevelopment: boolean;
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
        url.hostname.startsWith('relay-') ||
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
  if (fingerprints.length === 0) {
    throw new Error('ANDROID_ASSETLINKS_SHA256 is required for Android Key Attestation');
  }
  const relayDrainUrl = required('RELAY_INTERNAL_DRAIN_URL');
  const jwtPrivateKeyPath = required('LOCAL_KMS_JWT_PRIVATE_KEY_FILE');
  const signingKeyId = required('LOCAL_KMS_SIGNING_KEY_ID');
  const appAttestBundleId = process.env.APP_ATTEST_BUNDLE_ID?.trim() || undefined;
  const appAttestTeamId = process.env.APP_ATTEST_TEAM_ID?.trim() || undefined;
  if ((appAttestBundleId === undefined) !== (appAttestTeamId === undefined)) {
    throw new Error(
      'APP_ATTEST_BUNDLE_ID and APP_ATTEST_TEAM_ID must be set together',
    );
  }
  return {
    databaseUrl: required('DATABASE_URL'),
    masterKeyPath: required('LOCAL_KMS_MASTER_KEY_FILE'),
    jwtPrivateKeyPath,
    federationJwtPrivateKeyPath:
      process.env.LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE ?? jwtPrivateKeyPath,
    fieldKeyId: required('LOCAL_KMS_FIELD_KEY_ID'),
    hmacKeyId: required('LOCAL_KMS_HMAC_KEY_ID'),
    signingKeyId,
    federationSigningKeyId:
      process.env.LOCAL_KMS_FEDERATION_SIGNING_KEY_ID ?? signingKeyId,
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
    androidKeyAttestationRootsFile: resolve(
      process.env.ANDROID_KEY_ATTESTATION_ROOTS_FILE ??
        'certs/android-key-attestation-roots/google-attestation-roots.json',
    ),
    ...(appAttestBundleId === undefined || appAttestTeamId === undefined
      ? {}
      : { appAttestBundleId, appAttestTeamId }),
    appAttestAllowDevelopment:
      process.env.APP_ATTEST_ALLOW_DEVELOPMENT === 'true',
    publicOrigin: httpsUrl('AUTH_PUBLIC_ORIGIN', required('AUTH_PUBLIC_ORIGIN')),
    issuer: required('AUTH_ISSUER'),
    audience: required('AUTH_AUDIENCE'),
    listenHost: process.env.LISTEN_HOST ?? '127.0.0.1',
    listenPort: Number(process.env.LISTEN_PORT ?? '8081'),
  };
}

async function main(): Promise<void> {
  const config = loadConfig();
  if (!Number.isInteger(config.listenPort) || config.listenPort < 1) {
    throw new Error('invalid LISTEN_PORT');
  }

  const sql = createPostgresSql(config.databaseUrl);
  const replayStore = new SqlDpopReplayStore(sql);
  const keys = loadLocalKmsFromFiles({
    masterKeyPath: config.masterKeyPath,
    jwtPrivateKeyPath: config.jwtPrivateKeyPath,
    fieldKeyId: config.fieldKeyId,
    hmacKeyId: config.hmacKeyId,
    signingKeyId: config.signingKeyId,
  });
  const federationKeys = loadLocalKmsFromFiles({
    masterKeyPath: config.masterKeyPath,
    jwtPrivateKeyPath: config.federationJwtPrivateKeyPath,
    fieldKeyId: config.fieldKeyId,
    hmacKeyId: config.hmacKeyId,
    signingKeyId: config.federationSigningKeyId,
  });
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

  // On-prem pilot: no SMS. Android uses hardware-backed Key Attestation;
  // iOS App Attest is enabled only when the operator supplies the signed
  // app's bundle/team identifiers.
  const androidAttestation = new AndroidKeyAttestationVerifier({
    trustedRoots: loadAndroidKeyAttestationRoots(
      config.androidKeyAttestationRootsFile,
    ),
    packageName: 'com.tessera.app',
    signingCertDigests: config.androidAssetLinkFingerprints,
    revocationList: new CachedRevocationList(),
  });
  const attestation =
    config.appAttestBundleId !== undefined &&
    config.appAttestTeamId !== undefined
      ? new CompositeAttestationVerifier(
          androidAttestation,
          new AppAttestVerifier({
            bundleIdentifier: config.appAttestBundleId,
            teamIdentifier: config.appAttestTeamId,
            allowDevelopmentEnvironment: config.appAttestAllowDevelopment,
          }),
        )
      : androidAttestation;
  const service = new IdentityService({
    sql,
    keys,
    sms: new DisabledSmsSender(),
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
  const backup = new BackupService(config.databaseUrl);
  const admin = new AdminService({
    sql,
    keys,
    identity: service,
    federation,
    isBackupAvailable: true,
    federationSigningKeyId: federationKeys.signingKeyId,
  });
  registerAdminRoutes(app, { service: admin, backup });
  app.log.warn(
    { event: 'onprem_pilot_mode' },
    'SMS is disabled; device attestation and invite-only onboarding are enabled',
  );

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
        `DELETE FROM registration_invites WHERE expires_at < now() - interval '1 day'`,
      );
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
