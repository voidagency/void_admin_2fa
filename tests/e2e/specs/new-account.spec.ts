import { expect, test } from '@playwright/test';
import { adminContext } from '../lib/admin';
import { account, anonymous, currentUid, enrol, fillSecret, loginWithCode, logout, p, STATUS, submitPassword, tfaOverview } from '../lib/twofa';

/**
 * 2. Nouveau compte webmaster créé par un administrateur.
 */
test('new account created by an administrator', async ({ browser }) => {
  const who = account('NEW');
  const admin = await (await adminContext(browser)).newPage();
  await admin.goto(p('/admin/people/create'));
  await admin.locator('input[name="mail"]').fill(`${who.name}@example.com`);
  await admin.locator('input[name="name"]').fill(who.name);
  // better_passwords peut proposer un mot de passe généré, coché par défaut :
  // les champs du mot de passe restent cachés tant que la case est cochée.
  const generate = admin.locator('#auto-generate-password');
  if (await generate.count() && await generate.isChecked()) {
    await generate.uncheck();
  }
  await fillSecret(admin.locator('input[name="pass[pass1]"]'), who.pass);
  await fillSecret(admin.locator('input[name="pass[pass2]"]'), who.pass);
  await admin.locator('input[name="roles[webmaster]"]').check();
  await admin.locator('form [type="submit"]').filter({ hasText: /Create new account/ }).first().click();
  await expect(admin.locator(STATUS)).toContainText('Created a new user account');

  const context = await anonymous(browser);
  const page = await context.newPage();
  await submitPassword(page, who);
  await expect(page).toHaveURL(tfaOverview());
  const uid = await currentUid(page);
  const secret = await enrol(page, uid, who);
  await logout(page);
  await loginWithCode(page, who, secret);
  await context.close();
});
