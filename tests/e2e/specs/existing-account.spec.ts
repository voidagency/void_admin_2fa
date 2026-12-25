import { expect, test } from '@playwright/test';
import { nextWindow, totp, wrongCode } from '../lib/totp';
import { account, anonymous, currentUid, enrol, generateRecoveryCodes, loginWithCode, logout, p, status, submitCode, submitPassword } from '../lib/twofa';

/**
 * 1. Compte existant d'un rôle soumis, jamais enrôlé.
 */
test('existing account: grace, enrolment, recovery codes, login with code', async ({ browser }) => {
  const who = account('EXISTING');
  const context = await anonymous(browser);
  const page = await context.newPage();

  // Grâce : connexion par mot de passe seul, renvoi vers l'enrôlement.
  await submitPassword(page, who);
  await expect(page).toHaveURL(/\/user\/\d+\/security\/tfa$/);
  await expect(page.locator('.messages')).toContainText('You are required to');
  const uid = await currentUid(page);
  await page.screenshot({ path: test.info().outputPath('1-grace-overview.png'), fullPage: true });

  // Accès sensible refusé, travail courant permis.
  expect(await status(page, '/admin/people')).toBe(403);
  expect(await status(page, '/admin/modules')).toBe(403);
  expect(await status(page, `/user/${uid}/edit`)).toBe(403);
  expect(await status(page, `/user/${uid}`)).toBe(200);
  expect(await status(page, '/securite/double-authentification')).toBe(200);

  // Enrôlement, puis codes de secours.
  const secret = await enrol(page, uid, who);
  const codes = await generateRecoveryCodes(page, uid, who);
  await page.screenshot({ path: test.info().outputPath('1-codes-saved.png'), fullPage: true });
  await page.goto(p(`/user/${uid}/security/tfa`));
  await expect(page.locator('.void-admin-2fa-codes-left')).toContainText(`${codes.length} recovery codes left`);

  // Reconnexion : mot de passe puis code ; accès complet.
  await logout(page);
  await loginWithCode(page, who, secret);
  expect(await status(page, '/admin/people')).not.toBe(403);

  // Mauvais code refusé.
  await logout(page);
  await submitPassword(page, who);
  await submitCode(page, wrongCode(secret));
  await expect(page.locator('.messages--error')).toContainText('Invalid application code');
  await expect(page).toHaveURL(/\/tfa\/\d+\//);

  // Code de secours : accepté une fois.
  const recoveryLogin = async () => {
    await logout(page);
    await submitPassword(page, who);
    await page.locator('a').filter({ hasText: /recovery code/i }).first().click();
    await page.locator('input[name="code"]').fill(codes[0]);
    await page.locator('form [type="submit"]').filter({ hasText: /Verify/ }).first().click();
    await page.waitForLoadState('domcontentloaded');
  };
  await recoveryLogin();
  await expect(page).not.toHaveURL(/\/tfa\/\d+\//);
  await recoveryLogin();
  await expect(page).toHaveURL(/\/tfa\/\d+\//);
  await expect(page.locator('.messages--error')).toBeVisible();

  await nextWindow();
  await submitCode(page, totp(secret));
  await context.close();
});
