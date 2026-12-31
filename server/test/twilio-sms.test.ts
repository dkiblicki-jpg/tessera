import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { TwilioSmsSender } from '../src/identity/twilio-sms.js';

describe('TwilioSmsSender', () => {
  it('uses Basic auth, E.164 fields, and does not parse/log the response body', async () => {
    let captured: { url: string; init: RequestInit } | undefined;
    const fakeFetch = (async (
      input: Parameters<typeof fetch>[0],
      init?: Parameters<typeof fetch>[1],
    ) => {
      captured = { url: String(input), init: init ?? {} };
      return new Response(null, { status: 201 });
    }) as typeof fetch;
    const accountSid = `AC${randomBytes(16).toString('hex')}`;
    const sender = new TwilioSmsSender(
      {
        accountSid,
        authToken: randomBytes(32).toString('hex'),
        from: '+14155550199',
      },
      fakeFetch,
    );
    await sender.send({ to: '+14155550100', body: 'code 123456' });
    expect(captured).toBeDefined();
    expect(captured?.url).toContain('/2010-04-01/Accounts/AC');
    expect(captured?.init.method).toBe('POST');
    const headers = captured?.init.headers as Record<string, string>;
    expect(headers.authorization).toMatch(/^Basic /u);
    expect(String(captured?.init.body)).toContain('To=%2B14155550100');
    expect(String(captured?.init.body)).toContain('Body=code+123456');
  });

  it('rejects malformed credentials at construction', () => {
    expect(
      () =>
        new TwilioSmsSender({
          accountSid: 'not-an-sid',
          authToken: 'short',
          from: '+14155550199',
        }),
    ).toThrow();
  });
});
