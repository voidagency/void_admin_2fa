import { expect, type Browser, type BrowserContext, type Locator, type Page } from '@playwright/test';
import { nextWindow, totp } from './totp';

/**
 * Comptes préparés par run.sh. Les mots de passe arrivent par l'environnement
 * du processus (jamais dans un fichier) ; les secrets TOTP sont lus sur la
 * page d'enrôlement et gardés en mémoire.
 */
export interface Account {
  name: string;
  pass: string;
}

export function account(key: string): Account {
  const name = process.env[`E2E_${key}_NAME`];
  const pass = process.env[`E2E_${key}_PASS`];
  if (!name || !pass) {
    throw new Error(`E2E_${key}_NAME / E2E_${key}_PASS manquants : lancer par ./run.sh.`);
  }
  return { name, pass };
}

/**
 * Messages d'erreur et de statut, quel que soit le thème : classes du cœur
 * (--error, --status) ou des thèmes Bootstrap (--danger, --success).
 */
export const ERROR = '.messages--error, .messages--danger';
export const STATUS = '.messages--status, .messages--success';

/** Page de double authentification d'un compte, avec ou sans paramètres. */
export function tfaOverview(uid = '\\d+'): RegExp {
  return new RegExp(`/user/${uid}/security/tfa(\\?.*)?$`);
}

/**
 * Saisie d'un mot de passe ou d'un code de secours. fill() recopie la valeur
 * dans le message d'erreur de Playwright (journal, rapport) quand la saisie
 * échoue ; evaluate() ne recopie pas ses arguments.
 */
export async function fillSecret(field: Locator, value: string): Promise<void> {
  await field.waitFor({ state: 'visible' });
  await field.evaluate((el, v) => {
    const input = el as HTMLInputElement;
    input.value = v;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, value);
}

/** Préfixe de langue des chemins (E2E_PATH_PREFIX, ex. /fr), vide par défaut. */
export function p(path: string): string {
  return (process.env.E2E_PATH_PREFIX || '') + path;
}

/** Nouveau contexte anonyme. */
export async function anonymous(browser: Browser): Promise<BrowserContext> {
  return browser.newContext({ ignoreHTTPSErrors: true, baseURL: process.env.E2E_BASE_URL });
}

/** Mot de passe sur le formulaire de connexion de tfa. */
export async function submitPassword(page: Page, who: Account): Promise<void> {
  await page.goto(p('/user/login'));
  await page.locator('input[name="name"]').fill(who.name);
  await fillSecret(page.locator('input[name="pass"]'), who.pass);
  await page.locator('form#user-login-form [type="submit"]').first().click();
  await page.waitForLoadState('domcontentloaded');
}

/** Code sur la page de code de tfa (/tfa/{uid}/{hash}). */
export async function submitCode(page: Page, code: string): Promise<void> {
  await expect(page).toHaveURL(/\/tfa\/\d+\//);
  await page.locator('input[name="code"]').fill(code);
  await page.locator('form [type="submit"]').filter({ hasText: /Verify/ }).first().click();
  await page.waitForLoadState('domcontentloaded');
}

/** Connexion complète d'un compte enrôlé : mot de passe puis code. */
export async function loginWithCode(page: Page, who: Account, secret: string): Promise<void> {
  // tfa refuse un code déjà accepté : une fenêtre neuve à chaque connexion.
  await nextWindow();
  await submitPassword(page, who);
  await submitCode(page, totp(secret));
  await expect(page).not.toHaveURL(/\/tfa\/\d+\/|\/user\/login/);
}

/** Identifiant du compte connecté, lu sur la page de son compte. */
export async function currentUid(page: Page): Promise<string> {
  await page.goto(p('/user'));
  const match = page.url().match(/\/user\/(\d+)/);
  if (!match) {
    throw new Error(`Pas de compte connecté (${page.url()}).`);
  }
  return match[1];
}

/** Statut HTTP d'une page pour la session de la page. */
export async function status(page: Page, path: string): Promise<number> {
  const response = await page.goto(p(path));
  return response ? response.status() : 0;
}

/**
 * Enrôlement TOTP sur la page de tfa : mot de passe, secret lu à côté du QR
 * code (le « scan »), premier code. Rend le secret.
 */
export async function enrol(page: Page, uid: string, who: Account): Promise<string> {
  await page.goto(p(`/user/${uid}/security/tfa/tfa_totp`));
  await fillSecret(page.locator('input[name="current_pass"]'), who.pass);
  await page.locator('form [type="submit"]').filter({ hasText: /Confirm/ }).first().click();
  const seed = page.locator('input[name="seed"]');
  await expect(seed).toBeVisible();
  const secret = (await seed.inputValue()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await page.locator('input[name="code"]').fill(totp(secret));
  await page.locator('form [type="submit"]').filter({ hasText: /Verify and save/ }).first().click();
  await page.waitForLoadState('domcontentloaded');
  await expect(page.locator('input[name="seed"]')).toHaveCount(0);
  return secret;
}

/**
 * Codes de secours : avertissement, case obligatoire, enregistrement.
 * Rend les codes affichés.
 */
export async function generateRecoveryCodes(page: Page, uid: string, who: Account): Promise<string[]> {
  await page.goto(p(`/user/${uid}/security/tfa/tfa_recovery_code/1`));
  const pass = page.locator('input[name="current_pass"]');
  if (await pass.count()) {
    await fillSecret(pass, who.pass);
    await page.locator('form [type="submit"]').filter({ hasText: /Confirm/ }).first().click();
  }
  await expect(page.locator('.void-admin-2fa-codes-notice')).toContainText('Save these codes now');
  const codes = (await page.locator('.item-list li').allInnerTexts()).map((c) => c.replace(/\s/g, '')).filter((c) => /^\d{6,}$/.test(c));
  expect(codes.length).toBeGreaterThan(1);
  const save = page.locator('form [type="submit"]').filter({ hasText: /Save codes/ }).first();
  const checkbox = page.locator('input[name="void_admin_2fa_codes_saved"]');
  await expect(checkbox).toHaveAttribute('required', /.*/);
  // Sans la case : refusé (validation du navigateur ou de Drupal).
  await checkbox.evaluate((el: HTMLInputElement) => el.removeAttribute('required'));
  await save.click();
  await expect(page.locator('input[name="void_admin_2fa_codes_saved"]')).toBeVisible();
  await page.locator('input[name="void_admin_2fa_codes_saved"]').check();
  await page.locator('form [type="submit"]').filter({ hasText: /Save codes/ }).first().click();
  await page.waitForLoadState('domcontentloaded');
  return codes;
}

/** Déconnexion (page de confirmation du cœur). */
export async function logout(page: Page): Promise<void> {
  await page.goto(p('/user/logout/confirm'));
  // Le formulaire de confirmation, pas un autre formulaire du thème (recherche).
  const button = page.locator('form#user-logout-confirm [type="submit"]').first();
  if (await button.count()) {
    await button.click();
    await page.waitForLoadState('domcontentloaded');
  }
}
