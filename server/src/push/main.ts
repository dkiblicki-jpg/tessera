import { KMSClient } from '@aws-sdk/client-kms';
import {
  GetSecretValueCommand,
  SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import { AwsKmsFieldCipher } from '../identity/aws-kms.js';
import { createPostgresSql } from '../postgres.js';
import { buildPushApp } from './http.js';
import { ApnsPushProvider } from './apns.js';
import { FcmPushProvider } from './fcm.js';
import { PushService } from './service.js';

interface PushRuntimeConfig {
  readonly databaseUrl: string;
  readonly awsRegion: string;
  readonly kmsEncryptionKeyId: string;
  readonly fcmSecretArn: string;
  readonly apnsSecretArn: string;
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

function loadConfig(): PushRuntimeConfig {
  return {
    databaseUrl: required('DATABASE_URL'),
    awsRegion: required('AWS_REGION'),
    kmsEncryptionKeyId: required('KMS_ACCOUNT_ENCRYPTION_KEY_ID'),
    fcmSecretArn: required('FCM_SECRET_ARN'),
    apnsSecretArn: required('APNS_SECRET_ARN'),
    listenHost: process.env.LISTEN_HOST ?? '127.0.0.1',
    listenPort: Number(process.env.LISTEN_PORT ?? '8082'),
  };
}

async function loadSecrets(
  config: PushRuntimeConfig,
): Promise<{ fcm: string; apns: string }> {
  const client = new SecretsManagerClient({ region: config.awsRegion });
  const [fcm, apns] = await Promise.all([
    client.send(new GetSecretValueCommand({ SecretId: config.fcmSecretArn })),
    client.send(new GetSecretValueCommand({ SecretId: config.apnsSecretArn })),
  ]);
  if (fcm.SecretString === undefined || apns.SecretString === undefined) {
    throw new Error('push_secret_missing');
  }
  return { fcm: fcm.SecretString, apns: apns.SecretString };
}

async function main(): Promise<void> {
  const config = loadConfig();
  if (!Number.isInteger(config.listenPort) || config.listenPort < 1) {
    throw new Error('invalid LISTEN_PORT');
  }
  const secrets = await loadSecrets(config);
  const fcmSecret = JSON.parse(secrets.fcm) as {
    projectId?: string;
    clientEmail?: string;
    privateKey?: string;
  };
  const apnsSecret = JSON.parse(secrets.apns) as {
    teamId?: string;
    keyId?: string;
    privateKey?: string;
    topic?: string;
    host?: string;
  };
  if (
    fcmSecret.projectId === undefined ||
    fcmSecret.clientEmail === undefined ||
    fcmSecret.privateKey === undefined ||
    apnsSecret.teamId === undefined ||
    apnsSecret.keyId === undefined ||
    apnsSecret.privateKey === undefined ||
    apnsSecret.topic === undefined
  ) {
    throw new Error('push_secret_invalid');
  }

  const sql = createPostgresSql(config.databaseUrl);
  const decryptor = new AwsKmsFieldCipher(
    new KMSClient({ region: config.awsRegion }),
    config.kmsEncryptionKeyId,
  );
  const service = new PushService({
    sql,
    decryptor,
    providers: {
      fcm: new FcmPushProvider({
        projectId: fcmSecret.projectId,
        clientEmail: fcmSecret.clientEmail,
        privateKey: fcmSecret.privateKey,
      }),
      apns: new ApnsPushProvider({
        teamId: apnsSecret.teamId,
        keyId: apnsSecret.keyId,
        privateKey: apnsSecret.privateKey,
        topic: apnsSecret.topic,
        ...(apnsSecret.host === undefined ? {} : { host: apnsSecret.host }),
      }),
    },
  });
  const app = buildPushApp({ service, logger: true });

  const shutdown = async (signal: string): Promise<void> => {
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
