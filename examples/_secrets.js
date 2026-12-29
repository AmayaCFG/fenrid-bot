// Loads credentials without making you paste huge strings into a terminal.
// Order of preference, per value: environment variable, then a local file.
//
//   cookie     -> $FENRID_COOKIE          or  fenrid-bot/.cookie.txt
//   passphrase -> $FENRID_E2EE_PASSPHRASE or  fenrid-bot/.passphrase.txt
//
// The .txt files are git-ignored. Paste the raw value in with a text editor
// (Notepad / VS Code) and save — no quoting or escaping needed.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

function load(envName, file) {
  const env = process.env[envName];
  if (env && env.trim()) return env.trim();
  try { const t = readFileSync(join(root, file), 'utf8').trim(); if (t) return t; } catch { /* no file */ }
  return undefined;
}

/**
 * Accept either a raw Cookie header, or a whole "Copy as cURL" command pasted from
 * DevTools (the reliable way to get the full, untruncated cookie incl. all chunks).
 */
function extractCookie(text) {
  if (!text) return text;
  if (!/\bcurl\b/i.test(text)) return text; // already a plain cookie string
  const flat = text.replace(/\\\r?\n/g, ' ').replace(/\^\r?\n/g, ' '); // unfold bash/cmd line-continuations
  const m =
    flat.match(/-H\s+(['"])cookie:\s*([\s\S]*?)\1/i) ||           // -H 'cookie: ...'
    flat.match(/--header\s+(['"])cookie:\s*([\s\S]*?)\1/i) ||     // --header 'cookie: ...'
    flat.match(/-b\s+(['"])([\s\S]*?)\1/i);                       // -b 'name=val; ...'
  return m ? m[2].trim() : text;
}

export const cookie = extractCookie(load('FENRID_COOKIE', '.cookie.txt'));
export const passphrase = load('FENRID_E2EE_PASSPHRASE', '.passphrase.txt');

export function requireCookie() {
  if (!cookie) {
    console.error('No cookie found. Put your Fenrid cookie in fenrid-bot/.cookie.txt (or set $FENRID_COOKIE).');
    process.exit(1);
  }
  return cookie;
}
