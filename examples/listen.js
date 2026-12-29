// Live event listener — proves the bot receives realtime gateway dispatches.
//   node examples/listen.js
// Leave it running, then post a message in any Fenrid channel/server you're in.
// You should see a [messageCreate] line appear. Ctrl+C to stop.
import { Client } from '../src/index.js';
import { cookie } from './_secrets.js';

if (!cookie) { console.error('No cookie (.cookie.txt).'); process.exit(1); }

const client = new Client({ cookie });
client.on('debug', (m) => console.log('[debug]', m));
client.on('error', (e) => console.log('[error]', e?.message || e));

client.on('ready', () => {
  console.log(`\nREADY — subscribed to ${client.servers.size} servers / ${client.channels.size} channels.`);
  console.log('Now post a message in one of your Fenrid channels. Waiting for events... (Ctrl+C to stop)\n');
});

// data is now the unwrapped payload; topic is the 2nd arg.
const name = (d) => d?.author?.display_name || d?.author?.username || d?.author_id || d?.user_id || '?';
const snip = (s) => (typeof s === 'string' ? (s.length > 80 ? s.slice(0, 80) + '…' : s) : '');
// High-frequency hydration/presence churn — hidden unless VERBOSE=1.
const NOISE = new Set(['GUILD_MEMBERS_REFRESH', 'GUILD_CREATE', 'SUBSCRIBED', 'UNSUBSCRIBED', 'PRESENCE_UPDATE', 'PRESENCE_DELETE', 'READ_STATE_UPDATE', 'SERVER_LIST_UPDATE']);
const verbose = process.env.VERBOSE === '1';

client.on('dispatch', (type, d, topic) => {
  switch (type) {
    case 'MESSAGE_CREATE': console.log(`[messageCreate] #${d.channel_id} ${name(d)}: ${snip(d.content)}`); return;
    case 'MESSAGE_UPDATE': console.log(`[messageUpdate] #${d.channel_id} ${name(d)}: ${snip(d.content)}`); return;
    case 'MESSAGE_DELETE': console.log(`[messageDelete] #${d.channel_id ?? (topic || '').split(':')[1] ?? '?'} id=${d.id ?? d.message_id}`); return;
    case 'TYPING_START':   console.log(`[typingStart]  #${d.channel_id} by ${name(d)}`); return;
    case 'READY': return; // handled above
  }
  if (NOISE.has(type) && !verbose) return;
  console.log(`[${type}]`, topic ? `(${topic})` : '', JSON.stringify(d)?.slice(0, 120));
});

await client.login();

// Keep the process alive until Ctrl+C (gateway timers are unref'd).
const keepAlive = setInterval(() => {}, 1 << 30);
process.on('SIGINT', () => { console.log('\nstopping…'); clearInterval(keepAlive); client.destroy(); process.exit(0); });
