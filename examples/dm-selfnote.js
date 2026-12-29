// Send an encrypted self-note (Personal Notes) and read it back.
//
//   FENRID_COOKIE=...  FENRID_E2EE_PASSPHRASE=...  node examples/dm-selfnote.js
//
// The cookie is your login; the passphrase unlocks your E2EE identity. Keep both
// in env vars — never paste them anywhere public. A self-note is encrypted only to
// you, so this touches no one else.
import { Client } from '../src/index.js';
import { cookie, passphrase } from './_secrets.js';

if (!cookie || !passphrase) {
  console.error('Missing credentials. Put your cookie in fenrid-bot/.cookie.txt and your');
  console.error('E2EE passphrase in fenrid-bot/.passphrase.txt (or set the env vars).');
  process.exit(1);
}

const client = new Client({ cookie });
client.on('debug', (m) => console.log('[debug]', m));

await client.login();
console.log('Logged in as', client.user?.id);

// Unlock E2EE from the passphrase. Verifies the derived key against your published
// key history; set register:true once if this device has never been registered.
const id = await client.unlockE2EE(passphrase, { register: false });
console.log('E2EE device:', id.deviceId, 'verified:', id.verified);

// Encrypt + send a note to Personal Notes.
const sent = await client.sendSelfNote(`note from fenrid-bot @ ${new Date().toISOString()}`);
console.log('Sent:', sent?.message?.id ?? sent);

// Read the latest few notes back and decrypt them.
const cid = (await client.rest.openDM(client.user.id)).conversationId;
const { messages } = await client.rest.fetchDMMessages(cid, { limit: 5 });
for (const row of messages ?? []) {
  try { console.log('  <-', await client.decryptDM(row)); }
  catch (e) { console.log('  <- [could not decrypt]', e.message); }
}

client.destroy();
