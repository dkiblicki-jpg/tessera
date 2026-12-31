import type { SmsMessage, SmsSender } from './sms.js';

export interface TwilioConfig {
  readonly accountSid: string;
  readonly authToken: string;
  readonly from: string;
}

/**
 * Minimal Twilio Messages API client. Credentials are loaded from AWS Secrets
 * Manager (or another KMS-backed secret store) and held only in memory. No
 * message body, phone number or token is logged.
 */
export class TwilioSmsSender implements SmsSender {
  private readonly endpoint: URL;

  constructor(
    private readonly config: TwilioConfig,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    if (!/^AC[0-9a-f]{32}$/iu.test(config.accountSid)) {
      throw new Error('invalid_twilio_account_sid');
    }
    if (config.authToken.length < 16) throw new Error('invalid_twilio_auth_token');
    if (!/^\+[1-9][0-9]{7,14}$/u.test(config.from)) {
      throw new Error('invalid_twilio_from');
    }
    this.endpoint = new URL(
      `https://api.twilio.com/2010-04-01/Accounts/${config.accountSid}/Messages.json`,
    );
  }

  async send(message: SmsMessage): Promise<void> {
    const body = new URLSearchParams({
      To: message.to,
      From: this.config.from,
      Body: message.body,
    });
    const authorization = Buffer.from(
      `${this.config.accountSid}:${this.config.authToken}`,
      'utf8',
    ).toString('base64');
    const response = await this.fetchImpl(this.endpoint, {
      method: 'POST',
      headers: {
        authorization: `Basic ${authorization}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body,
      signal: AbortSignal.timeout(10_000),
    });
    // Do not read/log the body: it contains the recipient number and message.
    if (!response.ok) throw new Error(`twilio_http_${response.status}`);
  }
}
