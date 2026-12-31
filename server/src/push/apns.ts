import http2 from 'node:http2';
import { SignJWT, importPKCS8 } from 'jose';
import { InvalidPushTokenError, type PushProvider } from './service.js';

export interface ApnsConfig {
  readonly teamId: string;
  readonly keyId: string;
  readonly privateKey: string;
  readonly topic: string;
  readonly host?: string;
}

/**
 * APNs token-based HTTP/2 sender. The payload uses a generic localization key
 * and contains no sender/message/attachment data. The APNs JWT is short-lived
 * and cached in memory; the private key comes from Secrets Manager/KMS.
 */
export class ApnsPushProvider implements PushProvider {
  private readonly host: string;
  private readonly jwtSource: Promise<
    Awaited<ReturnType<typeof importPKCS8>>
  >;
  private cachedJwt?: { value: string; expiresAtMs: number };

  constructor(private readonly config: ApnsConfig) {
    if (!/^[A-Z0-9]{10}$/u.test(config.teamId)) throw new Error('invalid_apns_team_id');
    if (!/^[A-Z0-9]{10}$/u.test(config.keyId)) throw new Error('invalid_apns_key_id');
    if (!config.topic.includes('.')) throw new Error('invalid_apns_topic');
    this.host = config.host ?? 'https://api.push.apple.com';
    if (!this.host.startsWith('https://')) throw new Error('apns_host_must_be_https');
    this.jwtSource = importPKCS8(config.privateKey, 'ES256');
  }

  private async jwt(): Promise<string> {
    const now = Date.now();
    if (this.cachedJwt !== undefined && this.cachedJwt.expiresAtMs > now + 60_000) {
      return this.cachedJwt.value;
    }
    const key = await this.jwtSource;
    const value = await new SignJWT({ iss: this.config.teamId })
      .setProtectedHeader({ alg: 'ES256', kid: this.config.keyId })
      .setIssuedAt()
      .setExpirationTime('50m')
      .sign(key);
    this.cachedJwt = { value, expiresAtMs: now + 50 * 60 * 1000 };
    return value;
  }

  async sendWake(token: string): Promise<void> {
    if (!/^[0-9a-fA-F]{64,256}$/u.test(token)) throw new InvalidPushTokenError();
    const authorization = await this.jwt();
    const payload = JSON.stringify({
      aps: {
        alert: { 'loc-key': 'PUSH_GENERIC' },
        'content-available': 1,
      },
    });

    await new Promise<void>((resolve, reject) => {
      const client = http2.connect(this.host);
      let settled = false;
      const finish = (error?: Error): void => {
        if (settled) return;
        settled = true;
        client.close();
        if (error === undefined) resolve();
        else reject(error);
      };
      const timer = setTimeout(
        () => finish(new Error('apns_timeout')),
        10_000,
      );
      client.on('error', (error) => {
        clearTimeout(timer);
        finish(error);
      });
      const request = client.request({
        ':method': 'POST',
        ':path': `/3/device/${token}`,
        authorization: `bearer ${authorization}`,
        'apns-topic': this.config.topic,
        'apns-push-type': 'alert',
        'apns-priority': '10',
        'content-type': 'application/json',
      });
      request.on('response', (headers) => {
        const status = Number(headers[':status']);
        let body = '';
        request.setEncoding('utf8');
        request.on('data', (chunk: string) => {
          body += chunk;
        });
        request.on('end', () => {
          clearTimeout(timer);
          if (status === 200) finish();
          else if (status === 404 || status === 410) {
            finish(new InvalidPushTokenError());
          } else {
            // APNs error bodies are small provider diagnostics, not content.
            finish(new Error(`apns_http_${status}`));
          }
          void body;
        });
        request.on('error', (error) => {
          clearTimeout(timer);
          finish(error);
        });
      });
      request.on('error', (error) => {
        clearTimeout(timer);
        finish(error);
      });
      request.end(payload);
    });
  }
}
