# fenrid-bot

A Discord-style **account & bot API for [fenrid.com](https://fenrid.com)**, reverse-engineered from the shipped web client. It gives you Fenrid's **realtime gateway**, **~all of its REST surface**, and **end-to-end-encrypted DMs** with a clean, `discord.js`-style client — and hand-written TypeScript types for the whole public API.

The REST + gateway core has **zero runtime dependencies** on Node 22+ (global `fetch`, `WebSocket`, `crypto.subtle`); the optional E2EE-DM module adds `@noble/curves` + `@noble/hashes`.

> ⚠️ **Scope & rules — read this first.** Fenrid has no bot accounts yet, so this is a **self-bot**: it drives *your own* account. Fenrid's owner has said self-bots are allowed *until the official bot API ships, as long as they aren't abusive.* Keep it that way: honor rate limits (the client backs off automatically), don't mass-DM or mass-mention, never touch the anti-abuse systems (Fingerprint / CAPTCHA / PhotoDNA / device-trust), and only act where your account is allowed. **Your cookie is your login — treat it like a password.** Test on your own servers first.

---

## Features

| | |
|---|---|
| **Gateway client** | Fenrid's realtime protocol (Discord-shaped `{op,d,s,t}` frames, heartbeat, resume, topic subscriptions). Emits `messageCreate`, `reactionAdd`, `memberAdd`, `typingStart`, … |
| **REST client** | ~all of Fenrid's `/api/*` surface: messages, reactions, channels, servers, members, roles, bans, invites, emojis, friends, DMs, presence, notifications. |
| **High-level `Client`** | `discord.js`-style ergonomics (`client.reply`, `client.react`, `client.on(...)`, `client.servers`). |
| **E2EE DMs** | Full V3 direct-message encryption + V2 encrypted file attachments — interoperates with the real app. |
| **Uploads** | Avatars, banners, server icons/emoji, and chat/DM file attachments (presigned + multipart flows). |
| **TypeScript types** | Hand-written `.d.ts` for the whole public API — editors autocomplete everything. |
| **Production-ready** | Proactive gateway-token refresh (survives for days) and automatic HTTP-429 backoff. |

---

## Requirements

- **Node.js 22 or newer** (uses global `fetch`, `WebSocket`, `crypto.subtle`). On Node < 22, `npm i ws` and pass `WebSocketImpl` (see [Quick start](#quick-start)).
- **For E2EE DMs only:** `@noble/curves` + `@noble/hashes` (pulled by `npm install`). Skip the DM APIs and you never load them.
- A **Fenrid account** you control, and its session cookie.

---

## Setup

### 1. Install

```bash
git clone <this repo> && cd fenrid-bot
npm install          # pulls the two @noble packages used by the DM module
```

The gateway + REST core needs no runtime dependencies; `npm install` only fetches the E2EE crypto libs.

### 2. Get your session cookie

Your cookie **is** your login — the library reads both the REST session and the gateway token out of it.

1. Open **fenrid.com** while logged in → DevTools → **Network** tab.
2. Click any `…/api/…` request → right-click → **Copy → Copy as cURL**, or in **Headers** find the request **`Cookie`** header and copy its entire value.

> The whole-cookie value is long and chunked (`sb-…-auth-token.0`, `.1`, …). "Copy as cURL" is the reliable way to grab it untruncated — the credential loader accepts a pasted cURL command and extracts the cookie for you.

That cookie carries a short-lived Supabase access token (JWT) *and* a refresh token, so the library can keep the gateway connection alive on its own. If token derivation ever fails (e.g. the JWT is httpOnly-only), grab it explicitly and pass it as `token`.

### 3. Provide credentials

Never paste the cookie into chat or hard-code it. Use an environment variable **or** a local git-ignored file:

```bash
export FENRID_COOKIE='<your Cookie header>'          # macOS/Linux
$env:FENRID_COOKIE = '<your Cookie header>'           # PowerShell
```

…or save it to **`.cookie.txt`** in the project root (the examples' `_secrets.js` helper reads `.cookie.txt` or `FENRID_COOKIE`; both `.cookie.txt` and `.passphrase.txt` are git-ignored). Paste the raw value with a text editor — no shell quoting needed.

### 4. (Optional) E2EE passphrase — only for DMs

If you'll send or read DMs, provide your account E2EE passphrase the same way — env var or `.passphrase.txt`, **never** in code:

```bash
export FENRID_E2EE_PASSPHRASE='<your e2ee passphrase>'
```

### 5. Run an example

```bash
npm run ping        # a minimal !ping self-bot
npm run listen      # print live gateway events
npm run selfnote    # send yourself an E2EE "Personal Note" (no one else involved)
```

---

## Quick start

A minimal self-bot with the raw `Client`:

```js
import { Client } from 'fenrid-bot';

const client = new Client({ cookie: process.env.FENRID_COOKIE });

client.on('ready', () => console.log('online as', client.user.id));
client.on('messageCreate', (m) => {
  if (m.author_id === client.user.id || m.author?.bot) return;
  if (m.content === '!ping') client.reply(m, 'Pong!');
});

client.login();
```

On Node < 22:

```js
import ws from 'ws';
const client = new Client({ cookie, WebSocketImpl: ws });
```

---

## Gateway events

Handlers get `(data, topic)`. Topic-scoped dispatches arrive wrapped as `{ topic, payload }` and message events nest the row one level deeper; the client unwraps both, so `client.on('messageCreate', (msg) => msg.content)` just works. `topic` (e.g. `channel:<id>`, `dm:<id>`, `guild:<id>`) is the 2nd arg for routing. Use `client.on('raw', f => …)` for the untouched frame. Live listener: `npm run listen`.

Friendly event names (each also emitted raw):

`ready`, `resumed`, `messageCreate`, `messageUpdate`, `messageDelete`, `messageDeleteBulk`, `reactionAdd`, `reactionRemove`, `mentionCreate`, `typingStart`, `presenceUpdate`, `presenceDelete`, `channelPinsUpdate`, `channelUpdate`, `channelDelete`, `memberAdd`, `memberRemove`, `memberUpdate`, `roleDefinitionsChanged`, `guildEmojisUpdate`, `voiceStateUpdate`, `guildCreate`, `guildDelete`, `subscribed`, `readStateUpdate`, `serverListUpdate`, …

A **message** object is Discord-shaped: `{ id, channel_id, server_id, author_id, author:{ id, username, display_name, bot, … }, content, type, attachments[], embeds[], mentions[], mention_ids[], referenced_message, created_at, edited_at, … }`. Message `type`: `0` normal, `6` pin system message, `19` reply.

**History pages forward only.** `limit` returns the newest; `after_id`/`after_updated_at` fetch newer. There is no backward cursor (`before*` is rejected) — to walk older history, anchor and page forward.

---

## End-to-end encrypted DMs

Every Fenrid DM (and "Personal Notes") is end-to-end encrypted — the server never sees plaintext. `src/dm.js` is a faithful Node port of Fenrid's own `dm-e2ee-worker.mjs`, so messages it produces decrypt in the real app and vice-versa.

**Scheme (V3):** `aes-256-gcm + x25519-hkdf-sha256 + ed25519`. Your account key is derived from your passphrase via PBKDF2 (600k iterations) → HKDF → X25519; each message uses a random MEK (AES-256-GCM) wrapped per-recipient via ephemeral ECDH, signed with Ed25519.

```js
const client = new Client({ cookie: process.env.FENRID_COOKIE });
await client.login();
await client.unlockE2EE(process.env.FENRID_E2EE_PASSPHRASE);     // derives + verifies keys

await client.sendSelfNote('a private note');                      // encrypted to yourself
await client.sendDM(conversationId, 'hi', { recipientUserId });   // encrypted to you + them

const { messages } = await client.rest.fetchDMMessages(conversationId, { limit: 20 });
for (const row of messages) console.log(await client.decryptDM(row));
```

> 🔑 The passphrase unlocks your private key — read it from `FENRID_E2EE_PASSPHRASE`, never hard-code or log it. First time on a new device, call `unlockE2EE(pass, { register: true })` once to register + publish the device. Pure-crypto round-trip (no network): `npm run test:dm`. The self-note path is a good first live check (`npm run selfnote`) before DMing real people.

---

## Attachments & uploads

**Assets** (avatars, banners, server icons) use a presigned flow (`POST /api/assets/upload/session` → `PUT` bytes → submit the `uploadKey`). **Custom emoji** use a direct multipart `POST /api/servers/{id}/emojis` (≤256 KiB, content-safety scanned).

```js
await client.setAvatar('./me.png');                 // or { bytes, name, type }
await client.setBanner('./banner.png');
await client.rest.createEmoji(serverId, { name: 'kek', bytes, contentType: 'image/png' });
```

**Chat/DM file attachments** use `POST /api/chat/upload/session` → `PUT` → `finalize`. Downloads go through `GET /api/attachments/sign` for a short-lived signed URL (`client.rest.getAttachmentContent` does both). E2EE DM files are encrypted per-recipient (V2 scheme) with a manifest digest bound into the signed message — the client handles all of it:

```js
await client.sendDM(conversationId, 'here is a file 👇', {
  files: [{ path: './photo.png' }, { bytes, name: 'notes.txt', type: 'text/plain' }],
});
for (const row of (await client.rest.fetchDMMessages(conversationId, { limit: 10 })).messages) {
  for (const att of row.attachments ?? []) {
    const { bytes, metadata } = await client.decryptDMAttachment(att);   // downloads + decrypts
  }
}
```

Try it on yourself: `npm run dm-file`.

---

## Reliability & options

```js
const client = new Client({
  cookie,
  proactiveRefresh: true,   // default — refresh the gateway token ~2 min before expiry (survives for days)
  maxRetries: 3,            // default — auto-retry REST on HTTP 429, honoring Retry-After / cooldown_until
});
```

Observe backoff with `new RestClient({ cookie, onRateLimit: ({ path, waitMs, attempt }) => … })`.

---

## Examples

Each is a short, runnable script in [`examples/`](examples/) that reads your credentials from `FENRID_COOKIE` / `FENRID_E2EE_PASSPHRASE` (or `.cookie.txt` / `.passphrase.txt`):

| Script | What it shows |
|---|---|
| `npm run ping` | Minimal `!ping` → `Pong!` self-bot |
| `npm run listen` | Pretty-print live gateway events |
| `npm run gateway-debug` | Raw gateway frames for protocol debugging |
| `npm run selfnote` | Send yourself an E2EE Personal Note |
| `npm run dm-send` | Open + send an E2EE DM to a user |
| `npm run dm-file` | Send + decrypt an E2EE file attachment |

---

## Reference

### API surface

```js
import {
  Client,                 // high-level, discord.js-style
  RestClient, RestError,  // every mapped /api endpoint + cookie→token parsing
  GatewayClient,          // protocol rev 2: handshake, heartbeat, resume, subscribe
  // E2EE primitives (also wrapped by Client):
  deriveAccountKey, encryptMessageV3, decryptMessageV3, wrapContent, unwrapContent,
  encryptAttachmentV2, decryptAttachmentV2, finalizeAttachmentCrypto, computeAttachmentManifestDigest,
  // plus opcodes, dispatch events, channel types, topics, backoff (constants)
} from 'fenrid-bot';
```

### Discord → Fenrid capability map

Legend: ✅ full · 🟡 partial/caveat · ❌ not available

| Area | Notes | Status |
|---|---|---|
| Gateway identify/resume/heartbeat | op 2 / 6 / 10 / 1, protocol rev 2 | ✅ |
| Intents | none — you **SUBSCRIBE** to `guild:`/`channel:`/`dm:` topics (ops 100/101) | 🟡 topic-based |
| Message create/edit/delete/get | `/api/chat/server/messages` (history **forward-only**) | ✅ |
| Reactions (add/remove/list) | `/api/channels/{ch}/messages/{msg}/reactions/…` | ✅ |
| Pin / reply | `POST …/pins`; send with `replyToId` (reply = type 19) | ✅ |
| Channels (create/modify/delete/list/positions/overwrites) | `/api/chat/channels`, `/api/channels/{id}`, `/api/servers/{id}/channels` | ✅ |
| Members (get/nick/timeout/kick/roles) | keyed by per-server `member_id` | ✅ |
| Bans | keyed by `profile_id` | ✅ |
| Roles, invites, emojis | full CRUD; invites carry `uses` + `inviter` | ✅ |
| Guild create / template import / vanity / audit log | multipart create; imports Discord templates | ✅ 🟡 |
| Presence / custom status | `PATCH /api/users/me/status`, `/custom-status` | ✅ |
| DMs | always **E2EE** (V3); implemented in `src/dm.js` | ✅ |
| Friends & block list | Fenrid extras, no Discord equivalent | ✅ |
| Request members | `REQUEST_CHANNEL_MEMBERS` (op 105), channel-scoped | 🟡 |
| Voice | LiveKit; no occupancy events to a non-participant bot | 🟡 |
| **Bot accounts / tokens / OAuth2** | none yet — this is a self-bot | ❌ |
| **Slash commands / interactions / buttons / select-menus** | no interaction framework — use reactions + commands | ❌ |
| **Webhooks** | `webhook_id` exists on messages, no management API | ❌ |
| **Threads, scheduled events, stages, forums** | — | ❌ |

**Fenrid extras over Discord:** friends & friend requests, a first-class block list, Discord-template import, Stripe billing endpoints, LiveKit voice, and PhotoDNA/Fingerprint anti-abuse (never touch the last two).

### Project layout

```
fenrid-bot/
├─ src/
│  ├─ constants.js   opcodes, dispatch events, channel types, topics, backoff
│  ├─ rest.js        RestClient — every mapped /api endpoint + cookie→token parsing
│  ├─ gateway.js     GatewayClient — protocol rev 2: handshake, heartbeat, resume, subscribe
│  ├─ dm.js          V3 message crypto + V2 attachment crypto
│  ├─ client.js      Client — high-level, discord.js-style (unlockE2EE/sendDM/requestChannelMembers/…)
│  ├─ index.js       exports
│  └─ index.d.ts     TypeScript declarations for the whole public API
├─ examples/         short runnable scripts (ping, listen, DMs, uploads)
├─ test/             offline tests (no network, no account)
├─ LICENSE
└─ package.json
```

### Tests

All tests are offline (no network, no account) and run with Node's built-in assertions:

```bash
npm test                   # E2EE crypto round-trip + channel-members chunking (26 checks)
npm run check              # syntax-check every source file
npm run typecheck          # tsc against the .d.ts files
npm run test:dm            # just the E2EE crypto round-trip (15 checks)
npm run test:channelmembers # op-105 member-chunk assembly (11 checks)
```

### Confidence

Method + path for all routes, and the gateway protocol, are **confirmed** from the shipped bundle. Request bodies are confirmed live for: send/edit/delete/reply/pin message, permission overwrites, create channel, create/kick/ban/timeout/nick member, create role, create invite, friend request, open DM, set status, custom status, reactions, and the forward-only history pagination. The **E2EE DM crypto** is a line-for-line port of Fenrid's own worker and is live-verified for both self-notes and 2-recipient DMs (including decrypting another person's replies) and for encrypted file attachments. The **realtime gateway**, **avatar/emoji upload**, and **channel-member requests** are live-verified on a real server. The main live limitation is **voice occupancy** (not observable by a non-participant bot).

---

## License

[MIT](./LICENSE). Set the copyright holder in `LICENSE` to your name or GitHub handle before publishing.
