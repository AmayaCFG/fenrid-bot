// Send an encrypted DM to another user and read the conversation back.
//
//   # send a message:
//   node examples/dm-send.js <conversationId> "your message here"
//   # read-only (no message) — run this again after they reply:
//   node examples/dm-send.js <conversationId>
//
// Get <conversationId> from the DM's URL in the app: /channels/me/<conversationId>.
// Credentials come from .cookie.txt / .passphrase.txt (or the env vars), same as the
// self-note example. This sends a REAL message from your account — only DM someone who
// expects it (your own alt account or a consenting friend), and who has E2EE enabled.
import { Client } from '../src/index.js';
import { cookie, passphrase } from './_secrets.js';

const [conversationId, ...msgParts] = process.argv.slice(2);
const message = msgParts.join(' ').trim();

if (!cookie || !passphrase) { console.error('Missing credentials (.cookie.txt / .passphrase.txt).'); process.exit(1); }
if (!conversationId) { console.error('Usage: node examples/dm-send.js <conversationId> ["message"]'); process.exit(1); }

const client = new Client({ cookie });
client.on('debug', (m) => console.log('[debug]', m));

await client.login();
await client.unlockE2EE(passphrase);
console.log('You are', client.user.id, '| E2EE verified:', client.e2ee.verified);

// Who is this conversation with?
const list = await client.rest.listDMs();
const conv = (list.conversations || []).find((c) => c.id === conversationId);
if (!conv) {
  console.error('Conversation not found in your DM list. Check the id (it is the /channels/me/<id> part).');
  client.destroy(); process.exit(1);
}
const peer = conv.displayUser || {};
console.log(`Conversation with: ${peer.display_name || peer.username || '(unknown)'}  [${peer.id || peer.profile_id}]`);

// Send (if a message was given).
if (message) {
  const sent = await client.sendDM(conversationId, message);
  console.log('Sent message id:', sent?.message?.id ?? JSON.stringify(sent));
} else {
  console.log('(read-only — no message given)');
}

// Read the last dozen messages back, decrypting each.
const { messages } = await client.rest.fetchDMMessages(conversationId, { limit: 12 });
console.log(`\nLast ${messages?.length ?? 0} messages:`);
for (const row of messages ?? []) {
  const mine = row.author_id === client.user.id;
  const who = mine ? 'you' : (peer.display_name || peer.username || row.author_id);
  let text;
  try { text = await client.decryptDM(row); }
  catch (e) { text = `[could not decrypt: ${e.message}]`; }
  console.log(`  ${mine ? '->' : '<-'} ${who}: ${text ?? '[non-text/empty]'}`);
}

client.destroy();
