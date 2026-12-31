import { JWT } from 'google-auth-library';
import { InvalidPushTokenError, type PushProvider } from './service.js';

export interface FcmConfig {
  readonly projectId: string;
  readonly clientEmail: string;
  readonly privateKey: string;
}

export interface FcmProviderOptions {
  readonly fetchImpl?: typeof fetch;
  readonly accessTokenProvider?: () => Promise<string>;
}

/**
 * FCM HTTP v1 sender. The payload is data-only and contains only a generic
 * wake signal; FCM never receives message text, sender identity, attachments
 * or message ids. Invalid/unregistered tokens are surfaced for deletion.
 */
export class FcmPushProvider implements PushProvider {
  private readonly fetchImpl: typeof fetch;
  private readonly accessTokenProvider: () => Promise<string>;
  private readonly endpoint: URL;

  constructor(config: FcmConfig, options: FcmProviderOptions = {}) {
    if (!/^[a-z0-9-]{1,100}$/u.test(config.projectId)) {
      throw new Error('invalid_fcm_project_id');
    }
    if (!config.clientEmail.includes('@')) throw new Error('invalid_fcm_client_email');
    if (!config.privateKey.includes('PRIVATE KEY')) {
      throw new Error('invalid_fcm_private_key');
    }
    this.fetchImpl = options.fetchImpl ?? fetch;
    if (options.accessTokenProvider !== undefined) {
      this.accessTokenProvider = options.accessTokenProvider;
    } else {
      const jwt = new JWT({
        email: config.clientEmail,
        key: config.privateKey,
        scopes: ['https://www.googleapis.com/auth/firebase.messaging'],
      });
      this.accessTokenProvider = async () => {
        const token = await jwt.getAccessToken();
        if (token.token === null || token.token === undefined) {
          throw new Error('fcm_access_token_unavailable');
        }
        return token.token;
      };
    }
    this.endpoint = new URL(
      `https://fcm.googleapis.com/v1/projects/${config.projectId}/messages:send`,
    );
  }

  async sendWake(token: string): Promise<void> {
    const accessToken = await this.accessTokenProvider();
    const response = await this.fetchImpl(this.endpoint, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${accessToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        message: {
          token,
          data: { t: 'wake' },
          android: { priority: 'high' },
        },
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (response.status === 404 || response.status === 410) {
      throw new InvalidPushTokenError();
    }
    if (!response.ok) throw new Error(`fcm_http_${response.status}`);
  }
}
