import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    // Fixed fake key so no test ever calls the OS credential store
    env: { MSTEAMS_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64') },
    include: ['src/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'text-summary', 'html'],
      include: ['src/**/*.ts'],
      exclude: [
        'src/**/*.test.ts',
        'src/test/**',
        'src/research/**',
        'src/browser/**',
        'src/__fixtures__/**',
        'src/types/**',
        'src/index.ts',
        'src/server.ts',
      ],
      thresholds: {
        statements: 90,
        branches: 90,
        functions: 90,
        lines: 90,
      },
    },
  },
});
