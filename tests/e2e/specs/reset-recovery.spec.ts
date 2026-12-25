import { expect, test } from '@playwright/test';
import { adminContext, issueRecoveryLink, resetSecondFactor } from '../lib/admin';
import { account, anonymous, currentUid, enrol, loginWithCode, logout, p, status, submitPassword } from '../lib/twofa';

/**
 * 3. Compte remis à zéro : pas de grâce, récupération par l'administrateur.
 */
test('reset account: no grace, recovery link, enrolment again', async ({ browser }) => {
  const who = account('RESET');
  const context = await anonymous(browser);
  const page = await context.newPage();

  // Enrôlé une première fois.
  await submitPassword(page, who);
  const uid = await currentUid(page);
  const first = await enrol(page, uid, who);
  await logout(page);
  await loginWithCode(page, who, first);
  await logout(page);

  // Téléphone perdu : l'administrateur remet à zéro.
  const admin = await (await adminContext(browser)).newPage();
  await resetSecondFactor(admin, uid);

  // Connexion refusée : aucune grâce.
  await submitPassword(page, who);
  await expect(page.locator('.messages--error')).toContainText('Ask an administrator for a recovery link');
  expect(await status(page, `/user/${uid}`)).not.toBe(200);

  // Lien de récupération, remis à la main.
  const link = await issueRecoveryLink(admin, uid);
  await page.goto(link);
  await page.screenshot({ path: test.info().outputPath('3-recovery-form.png'), fullPage: true });
  await page.locator('form [type="submit"]').filter({ hasText: /Set up two-factor authentication/ }).first().click();
  await expect(page).toHaveURL(new RegExp(`/user/${uid}/security/tfa$`));
  // Session limitée à l'enrôlement.
  await page.goto(p(`/user/${uid}`));
  await expect(page).toHaveURL(new RegExp(`/user/${uid}/security/tfa$`));

  const second = await enrol(page, uid, who);
  await logout(page);

  // Le lien ne resert pas.
  await page.goto(link);
  await page.locator('form [type="submit"]').filter({ hasText: /Set up two-factor authentication/ }).first().click();
  await expect(page.locator('.messages--error')).toContainText('not valid or was already used');

  await loginWithCode(page, who, second);
  await expect(page.locator('.messages--status')).toContainText('Last recovery link used on');
  await context.close();
});
