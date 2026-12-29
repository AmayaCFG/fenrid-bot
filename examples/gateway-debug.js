// Verify the gateway stays connected (after the token-refresh fix). Run:
//   node examples/gateway-debug.js
// Watches ~46s (one full heartbeat cycle): expect READY, then a heartbeat ACK, and NO 4004.
import { Client } from '../src/index.js';
import { cookie } from './_secrets.js';

if (!cookie) { console.error('No cookie (.cookie.txt).'); process.exit(1); }

const client = new Client({ cookie });
let ready = false, acks = 0, closes = [];

client.on('debug', (m) => console.log('[debug]', m));
client.on('raw', (f) => { if (f.op === 11) acks++; });            // HEARTBEAT_ACK
client.on('ready', () => { ready = true; console.log('>>> READY — gateway connected and authenticated.'); });
client.on('disconnect', (c) => { closes.push(c.code); console.log('[close] code=', c.code, 'reason=', JSON.stringify(c.reason)); });
client.on('error', (e) => console.log('[error]', e?.message || e));

await client.login();
console.log('login() done; watching ~46s (heartbeat interval is ~41s)...');

setTimeout(() => {
  console.log(`\nSummary: ready=${ready}  heartbeatAcks=${acks}  closeCodes=[${closes.join(',')}]`);
  console.log(ready && !closes.includes(4004) ? 'FIXED: gateway holds a stable, authenticated connection.' : 'Still unstable — see close codes above.');
  client.destroy();
  process.exit(0);
}, 46000);
