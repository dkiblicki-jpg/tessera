import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // The suite creates several PGlite/PostgreSQL instances and fake TLS
    // servers in parallel; the Vitest 5s default is too tight on slower hosts.
    testTimeout: 15_000,
    hookTimeout: 30_000,
  },
});
