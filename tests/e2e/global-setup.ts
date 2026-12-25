import { chromium, type FullConfig } from '@playwright/test';
import { account, currentUid, enrol, submitPassword } from './lib/twofa';

/**
 * Enrôle le compte administrateur des scénarios (première connexion, grâce,
 * enrôlement) dans un navigateur sans trace ni vidéo. La session et le secret
 * TOTP passent aux tests par la mémoire du processus, jamais par un fichier.
 */
export default async function globalSetup(config: FullConfig) {
  const baseURL = config.projects[0].use.baseURL as string;
  const admin = account('ADMIN');
  const browser = await chromium.launch();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, baseURL });
  const page = await context.newPage();
  await submitPassword(page, admin);
  const uid = await currentUid(page);
  const secret = await enrol(page, uid, admin);
  process.env.E2E_ADMIN_UID = uid;
  process.env.E2E_ADMIN_SECRET = secret;
  process.env.E2E_ADMIN_STATE = JSON.stringify(await context.storageState());
  await browser.close();
}
