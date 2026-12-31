import postgres from 'postgres';
import { decodeRoutingId } from './domain.js';
import type { RelayHub } from './relay-hub.js';

export interface RelayWakeBus {
  publish(routingId: Buffer): Promise<void>;
}

/**
 * Cross-instance WebSocket wake fan-out over PostgreSQL LISTEN/NOTIFY.
 * Only the opaque routing id base64url is placed in the notification; no
 * ciphertext, sender, message id or content is ever sent through this bus.
 * Delivery remains a best-effort latency hint: push and pull are the delivery
 * guarantees. The notification channel is not a durable queue.
 */
export class PostgresWakeBus implements RelayWakeBus {
  private readonly client;
  private listener: { unlisten(): Promise<void> } | undefined;

  constructor(
    databaseUrl: string,
    private readonly hub: RelayHub,
    private readonly channel = 'relay_wake',
  ) {
    if (!/^[a-z_][a-z0-9_]{0,62}$/u.test(channel)) {
      throw new Error('invalid relay wake channel');
    }
    this.client = postgres(databaseUrl, {
      max: 2,
      idle_timeout: 30,
      connect_timeout: 5,
      prepare: false,
      onnotice: () => undefined,
    });
  }

  async start(): Promise<void> {
    this.listener = await this.client.listen(this.channel, (payload) => {
      try {
        this.hub.publish(decodeRoutingId(payload));
      } catch {
        // A malformed notification is ignored; it cannot carry content.
      }
    });
  }

  async publish(routingId: Buffer): Promise<void> {
    await this.client.notify(this.channel, routingId.toString('base64url'));
  }

  async close(): Promise<void> {
    try {
      await this.listener?.unlisten();
    } catch {
      // Closing the client below still tears down the listener.
    }
    await this.client.end({ timeout: 5 });
  }
}
