import { describe, expect, it } from 'vitest';
import { HttpDeviceStatusChecker } from '../src/auth.js';
import { HttpRelayRevoker } from '../src/identity/relay-revoker.js';

const keys = {} as never;

describe('on-prem internal URLs', () => {
  it('allows the Docker service hostnames over HTTP but rejects external HTTP', () => {
    expect(
      () => new HttpRelayRevoker('http://relay:8080/internal/relay/drain', keys, 'i', 'a'),
    ).not.toThrow();
    expect(
      () => new HttpRelayRevoker('http://evil.example/drain', keys, 'i', 'a'),
    ).toThrow('relay drain endpoint must use HTTPS');
    expect(
      () => new HttpDeviceStatusChecker('http://auth:8081/internal/auth/device-status', 'token'),
    ).not.toThrow();
    expect(
      () => new HttpDeviceStatusChecker('http://evil.example/status', 'token'),
    ).toThrow('device status endpoint must use HTTPS');
  });
});
