// A minimal ping bot. Run with: npm run ping
//
// 1. Open fenrid.com in a logged-in browser.
// 2. DevTools -> Network -> click any /api/ request -> copy the full `Cookie` request header.
// 3. Paste it into fenrid-bot/.cookie.txt with a text editor (no quoting needed), OR set the
//    FENRID_COOKIE env var. Keep it secret; it is your login.
//
// The bot replies "Pong!" to "!ping" in any channel it can see, and reacts to "!wave".

import { Client, Status } from '../src/index.js';
import { requireCookie } from './_secrets.js';

const cookie = requireCookie(); // reads FENRID_COOKIE or fenrid-bot/.cookie.txt; exits with a hint if missing

// Node 22+ has a global WebSocket. On older Node, uncomment:
// import ws from 'ws'; and pass { cookie, WebSocketImpl: ws }.
const client = new Client({ cookie });

client.on('debug', (m) => console.log('[debug]', m));
client.on('error', (e) => console.error('[error]', e.message));

client.on('ready', () => {
  console.log(`online as ${client.user?.id} — ${client.servers.size} servers, ${client.channels.size} channels`);
  client.setStatus(Status.ONLINE).catch(() => {});
});

client.on('messageCreate', async (m) => {
  // Ignore our own messages and other bots.
  if (m.author_id === client.user?.id || m.author?.bot) return;

  if (m.content === '!ping') {
    try { await client.reply(m, 'Pong! 🏓'); }
    catch (e) { console.error('reply failed:', e.message); }
  }
  if (m.content === '!wave') {
    try { await client.react(m, '👋'); }
    catch (e) { console.error('react failed:', e.message); }
  }
});

client.login();
console.log('connecting...');
