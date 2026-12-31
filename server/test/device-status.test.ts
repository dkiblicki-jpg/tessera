import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HttpDeviceStatusChecker } from '../src/auth.js';

describe('relay device-status introspection', () => {
  let server: Server;
  let port: number;
  let active = true;
  let fail = false;
  let nowMs = 1_000_000;

  beforeAll(async () => {
    server = createServer((request, response) => {
      if (fail) {
        response.writeHead(503).end();
        return;
      }
      if (request.headers.authorization !== 'Bearer service-token') {
        response.writeHead(401).end();
        return;
      }
      let body = '';
      request.setEncoding('utf8');
      request.on('data', (chunk: string) => {
        body += chunk;
      });
      request.on('end', () => {
        const parsed = JSON.parse(body) as { device_id?: string };
        if (typeof parsed.device_id !== 'string') {
          response.writeHead(400).end();
          return;
        }
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify({ active }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = (server.address() as AddressInfo).port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('caches briefly, reflects revocation after the cache window, and fails closed', async () => {
    const checker = new HttpDeviceStatusChecker(
      `http://127.0.0.1:${port}/internal/auth/device-status`,
      'service-token',
      5_000,
      1_000,
      () => nowMs,
    );
    await expect(checker.isDeviceActive('device-1')).resolves.toBe(true);
    active = false;
    nowMs += 1_000;
    await expect(checker.isDeviceActive('device-1')).resolves.toBe(true);
    nowMs += 5_000;
    await expect(checker.isDeviceActive('device-1')).resolves.toBe(false);

    fail = true;
    await expect(checker.isDeviceActive('device-2')).rejects.toThrow();
  });
});
