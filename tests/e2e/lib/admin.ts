import { expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { account, ERROR, fillSecret, p } from './twofa';

/** Contexte connecté comme l'administrateur enrôlé par global-setup. */
export async function adminContext(browser: Browser): Promise<BrowserContext> {
  const state = process.env.E2E_ADMIN_STATE;
  if (!state) {
    throw new Error('Session administrateur absente (global-setup).');
  }
  return browser.newContext({ ignoreHTTPSErrors: true, baseURL: process.env.E2E_BASE_URL, storageState: JSON.parse(state) });
}

/** Identifiant d'un compte, par la liste des comptes de l'administration. */
export async function uidOf(admin: Page, name: string): Promise<string> {
  await admin.goto(p(`/admin/people?user=${encodeURIComponent(name)}`));
  const href = await admin.locator('table a[href*="/user/"]').filter({ hasText: name }).first().getAttribute('href');
  const match = href?.match(/\/user\/(\d+)/);
  if (!match) {
    throw new Error(`Compte ${name} introuvable.`);
  }
  return match[1];
}

/** Remise à zéro du second facteur d'un compte, par le formulaire de tfa. */
export async function resetSecondFactor(admin: Page, uid: string): Promise<void> {
  await admin.goto(p(`/user/${uid}/security/tfa/disable`));
  await fillSecret(admin.locator('input[name="current_pass"]'), account('ADMIN').pass);
  await admin.locator('form [type="submit"]').filter({ hasText: /Disable/ }).first().click();
  await admin.waitForLoadState('domcontentloaded');
  await expect(admin.locator(ERROR)).toHaveCount(0);
}

/** Lien de récupération délivré depuis l'administration (opération du compte). */
export async function issueRecoveryLink(admin: Page, uid: string): Promise<string> {
  await admin.goto(p(`/user/${uid}/security/tfa/recovery-link`));
  await admin.locator('form [type="submit"]').filter({ hasText: /Confirm/ }).first().click();
  const message = await admin.locator('.messages').filter({ hasText: 'Recovery link' }).first().innerText();
  const match = message.match(/https?:\/\/\S+\/recuperation\/\d+\/\S+/);
  if (!match) {
    throw new Error('Lien de récupération absent du message.');
  }
  return match[0];
}
