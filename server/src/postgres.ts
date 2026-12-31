import postgres from 'postgres';
import type { Sql } from './sql.js';

export interface ManagedSql extends Sql {
  close(): Promise<void>;
}

export function createPostgresSql(connectionString: string): ManagedSql {
  if (!connectionString.startsWith('postgres://') &&
      !connectionString.startsWith('postgresql://')) {
    throw new Error('DATABASE_URL must be a PostgreSQL connection string');
  }

  const client = postgres(connectionString, {
    max: Number(process.env.DATABASE_POOL_SIZE ?? 10),
    idle_timeout: 30,
    connect_timeout: 5,
    prepare: true,
    onnotice: () => undefined,
  });

  const wrap = (
    executor: typeof client,
  ): ManagedSql => ({
    async query<T extends Record<string, unknown>>(
      text: string,
      params: readonly unknown[] = [],
    ) {
      const rows = await executor.unsafe<T[]>(text, params as never[]);
      return { rows };
    },
    async transaction<T>(fn: (tx: Sql) => Promise<T>): Promise<T> {
      return executor.begin(async (transactionClient) =>
        fn(wrap(transactionClient as unknown as typeof client)),
      ) as Promise<T>;
    },
    async close() {
      await client.end({ timeout: 5 });
    },
  });

  return wrap(client);
}
