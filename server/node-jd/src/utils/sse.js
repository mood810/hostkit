import pg from 'pg';
import { isUuid } from './crypto.js';

const CHANNEL = 'hostkit_telemetry';

export class TelemetryHub {
  constructor() {
    this.subs = new Map();
    this.listenerClient = null;
    this.crossReplica = false;
  }

  subscribe(serverId, handler) {
    let set = this.subs.get(serverId);
    if (!set) {
      set = new Set();
      this.subs.set(serverId, set);
    }
    set.add(handler);
    return () => {
      const current = this.subs.get(serverId);
      if (!current) return;
      current.delete(handler);
      if (current.size === 0) this.subs.delete(serverId);
    };
  }

  publishLocal(serverId) {
    const set = this.subs.get(serverId);
    if (!set) return;
    for (const handler of set) {
      try {
        handler();
      } catch {
        // ignore listener failure
      }
    }
  }

  async notify(pool, serverId) {
    this.publishLocal(serverId);
    if (!this.crossReplica || !pool) return;
    try {
      await pool.query('SELECT pg_notify($1, $2)', [CHANNEL, serverId]);
    } catch {
      // fallback to local delivery
    }
  }

  async startReplicaListener(connectionString) {
    if (!connectionString || this.listenerClient) return;
    const client = new pg.Client({ connectionString });
    client.on('notification', (msg) => {
      if (msg.channel === CHANNEL && isUuid(msg.payload)) {
        this.publishLocal(msg.payload);
      }
    });
    client.on('error', (err) => {
      console.warn('pg listen error:', err.message);
    });
    await client.connect();
    await client.query(`LISTEN ${CHANNEL}`);
    this.listenerClient = client;
    this.crossReplica = true;
  }

  async stop() {
    if (this.listenerClient) {
      try {
        await this.listenerClient.end();
      } catch {
        // ignore
      }
      this.listenerClient = null;
      this.crossReplica = false;
    }
  }
}
