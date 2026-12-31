export interface SqlQueryResult<T> {
  readonly rows: T[];
}

/**
 * Minimal SQL port. It is deliberately small so the relay store can be tested
 * against a real PostgreSQL-compatible engine (PGlite) while production uses
 * node-postgres via `createPostgresSql`.
 */
export interface Sql {
  query<T extends Record<string, unknown>>(
    text: string,
    params?: readonly unknown[],
  ): Promise<SqlQueryResult<T>>;
  /** Execute `fn` in a transaction; commits on resolve, rolls back on throw. */
  transaction<T>(fn: (tx: Sql) => Promise<T>): Promise<T>;
}
