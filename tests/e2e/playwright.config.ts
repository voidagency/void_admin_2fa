import { defineConfig, devices } from '@playwright/test';

// Adresse du site à tester, donnée par run.sh. Aucune adresse de projet ici.
const baseURL = process.env.E2E_BASE_URL;
if (!baseURL) {
  throw new Error('E2E_BASE_URL manquant : lancer par ./run.sh (voir README.md).');
}

export default defineConfig({
  testDir: './specs',
  globalSetup: './global-setup.ts',
  // Les scénarios attendent parfois la fenêtre TOTP suivante (30 s).
  timeout: 5 * 60 * 1000,
  expect: { timeout: 30 * 1000 },
  // Un seul navigateur à la fois : comptes, flood et horloge partagés.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  outputDir: process.env.E2E_OUTPUT_DIR || 'test-results',
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: process.env.E2E_REPORT_DIR || 'playwright-report' }],
  ],
  use: {
    ...devices['Desktop Chrome'],
    viewport: { width: 1400, height: 1000 },
    baseURL,
    ignoreHTTPSErrors: true,
    locale: 'en-US',
    // Captures pour la relecture ; pas de trace : elle garderait les mots de
    // passe saisis et les secrets TOTP lus sur la page.
    trace: 'off',
    video: 'off',
    screenshot: 'on',
    actionTimeout: 60 * 1000,
    navigationTimeout: 60 * 1000,
  },
});
