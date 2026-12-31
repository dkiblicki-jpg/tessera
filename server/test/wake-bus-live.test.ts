import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { RelayHub, type RelaySocket } from '../src/relay-hub.js';
import { PostgresWakeBus } from '../src/wake-bus.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

class SpySocket implements RelaySocket {
  readyState = 1;
  readonly messages: string[] = [];
  private closeListener: (() => void) | undefined;

  send(data: string): void {
    this.messages.push(data);
  }

  close(): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closeListener?.();
  }

  on(event: 'close', listener: () => void): void {
    if (event === 'close') this.closeListener = listener;
  }
}

async function waitFor(predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) {
      throw new Error('timed out waiting for live LISTEN/NOTIFY wake');
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe.skipIf(databaseUrl === undefined)('live PostgreSQL wake bus', () => {
  it('delivers a generic wake across two independent bus instances', async () => {
    const routingId = randomBytes(16);
    const channel = `relay_wake_live_${randomBytes(8).toString('hex')}`;
    const publisherHub = new RelayHub();
    const subscriberHub = new RelayHub();
    const socket = new SpySocket();
    subscriberHub.subscribe(routingId, socket);
    const publisher = new PostgresWakeBus(databaseUrl!, publisherHub, channel);
    const subscriber = new PostgresWakeBus(databaseUrl!, subscriberHub, channel);

    await subscriber.start();
    try {
      await publisher.publish(routingId);
      await waitFor(() => socket.messages.length === 1);
      expect(socket.messages).toEqual(['{"type":"wake"}']);
    } finally {
      await publisher.close();
      await subscriber.close();
    }
  });
});
