import { expect, test } from '@playwright/test';
import { account, anonymous, submitPassword } from '../lib/twofa';

/**
 * 4. Compte du front sans rôle soumis : connexion inchangée.
 */
test('front account logs in without code', async ({ browser }) => {
  const context = await anonymous(browser);
  const page = await context.newPage();
  await submitPassword(page, account('FRONT'));
  await expect(page).not.toHaveURL(/\/tfa\/|\/security\/tfa|\/user\/login/);
  await expect(page.locator('input[name="code"]')).toHaveCount(0);
  await context.close();
});
