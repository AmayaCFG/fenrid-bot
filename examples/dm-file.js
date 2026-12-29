// Send an encrypted self-note WITH a file attachment, then download + decrypt it back.
//
//   FENRID_COOKIE=...  FENRID_E2EE_PASSPHRASE=...  node examples/dm-file.js
//
// Everything is encrypted to you only (a self-note), so this touches no one else.
// Proves the full attachment path: encrypt file -> upload ciphertext -> manifest
// digest -> send -> fetch -> download ciphertext -> decrypt -> bytes match.
import { Client } from '../src/index.js';
import { cookie, passphrase } from './_secrets.js';

if (!cookie || !passphrase) {
  console.error('Missing credentials (.cookie.txt / .passphrase.txt or env vars).');
  process.exit(1);
}

const client = new Client({ cookie });
client.on('debug', (m) => console.log('[debug]', m));

await client.login();
console.log('Logged in as', client.user?.id);
const id = await client.unlockE2EE(passphrase, { register: false });
console.log('E2EE device:', id.deviceId, 'verified:', id.verified);

const cid = (await client.rest.openDM(client.user.id)).conversationId;

// Build a small in-memory file (any bytes work; the server only ever sees ciphertext).
const text = `attachment from fenrid-bot @ ${new Date().toISOString()}`;
const bytes = new TextEncoder().encode(text);

console.log('\nSending a self-note with 1 attachment...');
const sent = await client.sendDM(cid, 'here is a file 👇', {
  recipients: [client._me()],
  files: [{ bytes, name: 'hello.txt', type: 'text/plain' }],
});
console.log('Sent message id:', sent?.message?.id ?? JSON.stringify(sent).slice(0, 120));

// Read the latest message back, decrypt its text + its attachment.
const { messages } = await client.rest.fetchDMMessages(cid, { limit: 3 });
const row = (messages ?? []).find((m) => Array.isArray(m.attachments) && m.attachments.length) ?? messages?.[messages.length - 1];
if (!row) { console.log('No message with attachments found.'); client.destroy(); process.exit(0); }

console.log('\nDecrypting message + attachments:');
try { console.log('  text  <-', await client.decryptDM(row)); } catch (e) { console.log('  text  <- [failed]', e.message); }
for (const att of row.attachments ?? []) {
  try {
    const { bytes: fileBytes, metadata } = await client.decryptDMAttachment(att);
    const decoded = new TextDecoder().decode(fileBytes);
    const okMatch = decoded === text ? 'MATCH ✓' : 'mismatch ✗';
    console.log(`  file  <- ${metadata?.name ?? '(no name)'} (${fileBytes.byteLength}B): "${decoded}" [${okMatch}]`);
  } catch (e) {
    console.log('  file  <- [could not decrypt]', e.message);
  }
}

client.destroy();
