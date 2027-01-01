export interface WakePublisher {
  /** Send a generic wake signal for a routing id. Contains no content/sender. */
  wake(routingId: Buffer): Promise<void>;
}

/** No-push deployment: WebSocket/pull remains available without FCM/APNs. */
export class NoopWakePublisher implements WakePublisher {
  async wake(_routingId: Buffer): Promise<void> {
    return;
  }
}

/**
 * Internal push-service client. The call carries only an opaque routing id;
 * the push service resolves it to an encrypted FCM/APNs token and sends a
 * generic payload. The endpoint must be reachable only through mTLS/service
 * mesh and must never be exposed to the internet.
 */
export class HttpWakePublisher implements WakePublisher {
  private readonly endpoint: URL;

  constructor(endpoint: string, private readonly timeoutMs = 500) {
    this.endpoint = new URL(endpoint);
    if (this.endpoint.protocol !== 'https:' && this.endpoint.hostname !== 'localhost') {
      throw new Error('wake publisher endpoint must use HTTPS');
    }
  }

  async wake(routingId: Buffer): Promise<void> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(this.endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ routing_id: routingId.toString('base64url') }),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`wake_http_${response.status}`);
      }
    } finally {
      clearTimeout(timer);
    }
  }
}
