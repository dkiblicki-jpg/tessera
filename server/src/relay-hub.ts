export interface RelaySocket {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  on(event: 'close', listener: () => void): void;
}

/**
 * In-process wake fan-out for authenticated WebSocket clients. It carries only
 * a generic wake signal; ciphertext is fetched via the authenticated pull API.
 * Connections are a best-effort latency hint. Push and periodic pull remain
 * the delivery guarantees, so a missed WebSocket frame cannot lose a message.
 *
 * Multi-instance deployments should use a shared bus (or sticky routing) for
 * the same optimization; correctness never depends on it.
 */
export class RelayHub {
  private readonly clients = new Map<string, Set<RelaySocket>>();

  subscribe(routingId: Buffer, socket: RelaySocket): () => void {
    const key = routingId.toString('base64url');
    let set = this.clients.get(key);
    if (set === undefined) {
      set = new Set();
      this.clients.set(key, set);
    }
    set.add(socket);
    let active = true;
    const unsubscribe = (): void => {
      if (!active) return;
      active = false;
      const current = this.clients.get(key);
      if (current === undefined) return;
      current.delete(socket);
      if (current.size === 0) this.clients.delete(key);
    };
    socket.on('close', unsubscribe);
    return unsubscribe;
  }

  publish(routingId: Buffer): void {
    const key = routingId.toString('base64url');
    const set = this.clients.get(key);
    if (set === undefined) return;
    const frame = JSON.stringify({ type: 'wake' });
    for (const socket of [...set]) {
      if (socket.readyState !== 1) {
        set.delete(socket);
        continue;
      }
      try {
        socket.send(frame);
      } catch {
        set.delete(socket);
      }
    }
    if (set.size === 0) this.clients.delete(key);
  }

  /**
   * Best-effort revocation: close WebSocket wake connections for the revoked
   * routing ids. Message content is never carried over these sockets; pull
   * requests are independently checked by device-status introspection.
   */
  closeRoutingIds(
    routingIds: readonly Buffer[],
    code = 1008,
    reason = 'device revoked',
  ): number {
    let closed = 0;
    for (const routingId of routingIds) {
      const key = routingId.toString('base64url');
      const set = this.clients.get(key);
      if (set === undefined) continue;
      this.clients.delete(key);
      for (const socket of [...set]) {
        try {
          socket.close(code, reason);
          closed += 1;
        } catch {
          // already closed
        }
      }
    }
    return closed;
  }

  connectionCount(): number {
    let count = 0;
    for (const set of this.clients.values()) count += set.size;
    return count;
  }
}
