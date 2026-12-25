import { expect, test } from '@playwright/test';
import { adminContext } from '../lib/admin';
import { account, anonymous, currentUid, enrol, loginWithCode, logout, p, submitPassword } from '../lib/twofa';

/**
 * 2. Nouveau compte webmaster créé par un administrateur.
 */
test('new account created by an administrator', async ({ browser }) => {
  const who = account('NEW');
  const admin = await (await adminContext(browser)).newPage();
  await admin.goto(p('/admin/people/create'));
  await admin.locator('input[name="mail"]').fill(`${who.name}@example.com`);
  await admin.locator('input[name="name"]').fill(who.name);
  await admin.locator('input[name="pass[pass1]"]').fill(who.pass);
  await admin.locator('input[name="pass[pass2]"]').fill(who.pass);
  await admin.locator('input[name="roles[webmaster]"]').check();
  await admin.locator('form [type="submit"]').filter({ hasText: /Create new account/ }).first().click();
  await expect(admin.locator('.messages--status')).toContainText('Created a new user account');

  const context = await anonymous(browser);
  const page = await context.newPage();
  await submitPassword(page, who);
  await expect(page).toHaveURL(/\/user\/\d+\/security\/tfa$/);
  const uid = await currentUid(page);
  const secret = await enrol(page, uid, who);
  await logout(page);
  await loginWithCode(page, who, secret);
  await context.close();
});
