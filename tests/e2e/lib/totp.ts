import { createHmac } from 'node:crypto';

/**
 * Codes TOTP (RFC 6238, SHA-1, 6 chiffres, 30 s), comme les applications.
 */
function base32Decode(input: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.replace(/[\s=]/g, '').toUpperCase();
  let bits = '';
  for (const char of clean) {
    const value = alphabet.indexOf(char);
    if (value < 0) {
      throw new Error('Secret TOTP invalide.');
    }
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

/** Code de la fenêtre courante, ou décalée de `windows` fenêtres. */
export function totp(secret: string, windows = 0, now = Date.now()): string {
  const counter = Math.floor(now / 1000 / 30) + windows;
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac('sha1', base32Decode(secret)).update(buffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, '0');
}

/**
 * Attend la fenêtre suivante : tfa refuse un code déjà accepté (rejeu).
 */
export async function nextWindow(): Promise<void> {
  const left = 30_000 - (Date.now() % 30_000);
  await new Promise((resolve) => setTimeout(resolve, left + 1_000));
}

/** Un code faux, différent des codes valides proches. */
export function wrongCode(secret: string): string {
  const valid = new Set([-2, -1, 0, 1, 2].map((w) => totp(secret, w)));
  let code = '000000';
  while (valid.has(code)) {
    code = String(Number(code) + 1).padStart(6, '0');
  }
  return code;
}
