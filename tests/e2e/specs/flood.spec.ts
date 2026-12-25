import { expect, test } from '@playwright/test';
import { nextWindow, totp, wrongCode } from '../lib/totp';
import { account, anonymous, currentUid, enrol, ERROR, logout, submitCode, submitPassword } from '../lib/twofa';

/**
 * 5. Flood : mots de passe (cœur, flood_control) et codes (tfa).
 *
 * Seuils lus par run.sh dans la config du site (E2E_USER_LIMIT,
 * E2E_TFA_THRESHOLD) ; les compteurs des comptes de test sont vidés avant et
 * après la suite.
 */
test('password flood of core: unchanged by the second factor', async ({ browser }) => {
  const limit = Number(process.env.E2E_USER_LIMIT || 5);
  const who = account('FLOODPW');
  const context = await anonymous(browser);
  const page = await context.newPage();
  for (let i = 0; i < limit; i++) {
    await submitPassword(page, { name: who.name, pass: 'wrong-password' });
  }
  await submitPassword(page, who);
  // Drupal 11 répond par une page nue (sans zone de messages), Drupal 10 par
  // un message d'erreur sur le formulaire : le texte suffit.
  await expect(page.locator('body')).toContainText('failed login attempts for this account');
  await context.close();
});

test('code flood of tfa: blocks the code step of the account', async ({ browser }) => {
  const threshold = Number(process.env.E2E_TFA_THRESHOLD || 6);
  const who = account('FLOODCODE');
  const context = await anonymous(browser);
  const page = await context.newPage();
  await submitPassword(page, who);
  const uid = await currentUid(page);
  const secret = await enrol(page, uid, who);
  await logout(page);

  await submitPassword(page, who);
  for (let i = 0; i < threshold; i++) {
    await submitCode(page, wrongCode(secret));
  }
  await nextWindow();
  await submitCode(page, totp(secret));
  await expect(page.locator(ERROR)).toContainText('Failed validation limit reached');

  // Depuis un autre navigateur (même IP) : le compte reste bloqué au code ;
  // le mot de passe, lui, passe toujours (compteurs séparés).
  const other = await (await anonymous(browser)).newPage();
  await submitPassword(other, who);
  await expect(other).toHaveURL(/\/tfa\/\d+\//);
  await submitCode(other, totp(secret, 1));
  await expect(other.locator(ERROR)).toContainText('Failed validation limit reached');
  await context.close();
});
