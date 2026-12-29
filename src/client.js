// High-level Fenrid bot client: discord.js-style ergonomics over the REST + gateway layers.
//
//   const client = new Client({ cookie });        // token auto-derived from the cookie
//   client.on('ready', () => console.log('online as', client.user.id));
//   client.on('messageCreate', (m) => { if (m.content === '!ping') client.reply(m, 'Pong!'); });
//   client.login();

import { EventEmitter } from 'node:events';
import { RestClient, parseSupabaseToken, parseSupabaseSession, refreshSupabaseToken, newNonce } from './rest.js';
import { GatewayClient } from './gateway.js';
import { EVENT_NAME_MAP, Topic, Status, Opcode } from './constants.js';
import { deriveAccountKey, encryptMessageV3, decryptMessageV3, wrapContent, unwrapContent,
  encryptAttachmentV2, finalizeAttachmentCrypto, decryptAttachmentV2, computeAttachmentManifestDigest } from './dm.js';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { basename, extname } from 'node:path';

/** Seconds until a JWT's `exp`, or 0 if unknown/expired. */
function jwtSecondsLeft(token) {
  try {
    const { exp } = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
    return exp ? exp - Math.floor(Date.now() / 1000) : 0;
  } catch { return 0; }
}

const MIME = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  svg: 'image/svg+xml', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', mp3: 'audio/mpeg',
  ogg: 'audio/ogg', wav: 'audio/wav', pdf: 'application/pdf', txt: 'text/plain', json: 'application/json',
  zip: 'application/zip',
};
function mimeByExt(name) {
  return MIME[extname(name).slice(1).toLowerCase()] || 'application/octet-stream';
}

export class Client extends EventEmitter {
  /**
   * @param {object} opts
   * @param {string} opts.cookie   Session Cookie header from a logged-in browser (required for REST).
   * @param {string} [opts.token]  Supabase access token for the gateway. Auto-derived from `cookie` if omitted.
   * @param {boolean} [opts.autoSubscribe=true]  Subscribe to every server + channel from bootstrap on ready.
   * @param {boolean} [opts.proactiveRefresh=true]  Refresh the gateway token shortly before it expires.
   * @param {number} [opts.maxRetries=3]  REST auto-retries on HTTP 429 (rate limit).
   * @param {Function} [opts.WebSocketImpl]
   */
  constructor({ cookie, token, autoSubscribe = true, proactiveRefresh = true, maxRetries = 3, WebSocketImpl } = {}) {
    super();
    this.rest = new RestClient({ cookie, maxRetries });
    const session = parseSupabaseSession(cookie);
    this.token = token || session?.access_token;
    this._refreshToken = session?.refresh_token || null; // used to mint fresh gateway tokens
    if (!this.token) {
      throw new Error(
        'Could not derive a gateway token from the cookie. Pass `token` explicitly ' +
        '(the Supabase access_token JWT). See the README "Credentials" section.'
      );
    }
    this.autoSubscribe = autoSubscribe;
    this.proactiveRefresh = proactiveRefresh;
    this._refreshTimer = null;
    this._WebSocketImpl = WebSocketImpl;

    this.gateway = null;
    this.e2ee = null;          // set by unlockE2EE(): { deviceId, publicKey, signingPublicKey, privateKey, userId }
    this.user = null;          // { id, publicId, roleIds }
    this.servers = new Map();  // id -> bootstrap server entry
    this.channels = new Map(); // id -> { id, serverId, lastMessageId }
    this._ownerCache = new Map(); // guildId -> owner user id (resolved from REST, see getServerOwnerId)
    this.ready = false;
  }

  /**
   * The server's owner user id. The gateway bootstrap only ships bare server stubs (no owner),
   * so this reads it from the member-profile endpoint (`server.owner_id`) using the bot's own
   * membership, and caches it per guild. Returns null if it can't be determined.
   * @returns {Promise<string|null>}
   */
  async getServerOwnerId(guildId) {
    const gid = String(guildId);
    if (this._ownerCache.has(gid)) return this._ownerCache.get(gid);
    const uid = this.user?.id;
    if (!uid) return null;
    try {
      const p = await this.rest.get(`/api/servers/${gid}/members/${uid}/profile`);
      const owner = p?.server?.owner_id ?? p?.server?.ownerId ?? null;
      if (owner) { this._ownerCache.set(gid, String(owner)); return String(owner); }
    } catch (e) { this.emit('debug', `getServerOwnerId ${gid}: ${e.message}`); }
    return null;
  }

  /**
   * A member's effective permissions in a server, read from the member-profile endpoint:
   * `{ ownerId, isOwner, canManageRoles, canKick, canBan, canTimeout }`, or null if unavailable.
   * Not cached (permissions can change); call sparingly.
   */
  async getMemberPermissions(guildId, userId) {
    try {
      const p = await this.rest.get(`/api/servers/${String(guildId)}/members/${String(userId)}/profile`);
      return {
        ownerId: p?.server?.owner_id ?? p?.server?.ownerId ?? null,
        isOwner: !!p?.actor_is_server_owner,
        canManageRoles: !!p?.can_manage_roles,
        canKick: !!p?.can_kick,
        canBan: !!p?.can_ban,
        canTimeout: !!p?.can_timeout,
      };
    } catch (e) { this.emit('debug', `getMemberPermissions ${guildId}/${userId}: ${e.message}`); return null; }
  }

  /**
   * Open (or reuse) a DM with a user and send an end-to-end-encrypted message to them.
   * Requires `unlockE2EE(passphrase)` first. Returns the send result.
   */
  async dmUser(userId, text, opts = {}) {
    this._requireE2EE();
    const conv = await this.rest.openDM(String(userId));
    const cid = conv?.conversationId || conv?.id;
    if (!cid) throw new Error('dmUser: could not open a DM conversation.');
    return this.sendDM(cid, text, { recipientUserId: String(userId), ...opts });
  }

  /**
   * Mint a fresh gateway access token from the refresh_token. The gateway validates the JWT
   * strictly (a stale one gets close code 4004), while the cookie's embedded token is often
   * already expired — so refresh before connecting, and again whenever the gateway reports 4004.
   */
  async _freshGatewayToken(force = false) {
    // Don't refresh a token that's still valid — refreshing rotates the Supabase refresh
    // token and can disturb the browser session it was copied from.
    if (!force && jwtSecondsLeft(this.token) > 60) return this.token;
    if (this._refreshToken) {
      try {
        const s = await refreshSupabaseToken({ refreshToken: this._refreshToken });
        this._refreshToken = s.refresh_token;
        this.token = s.access_token;
        return this.token;
      } catch (e) {
        this.emit('debug', 'gateway token refresh failed: ' + e.message);
        if (force) throw e;
      }
    }
    return this.token; // fall back to the cookie's (possibly stale) token
  }

  /**
   * Keep `this.token` fresh so reconnects never stall on a 4004. Refreshes ~2 minutes before
   * the JWT expires, then reschedules. No-op without a refresh token or when disabled. The
   * timer is unref'd, so it never keeps the process alive on its own.
   */
  _scheduleTokenRefresh() {
    clearTimeout(this._refreshTimer);
    if (!this.proactiveRefresh || !this._refreshToken) return;
    const delayMs = Math.max(30, jwtSecondsLeft(this.token) - 120) * 1000;
    this._refreshTimer = setTimeout(async () => {
      try { await this._freshGatewayToken(true); this.emit('debug', 'proactively refreshed gateway token'); }
      catch (e) { this.emit('debug', 'proactive token refresh failed: ' + e.message); }
      this._scheduleTokenRefresh();
    }, delayMs);
    this._refreshTimer.unref?.();
  }

  async login() {
    await this._freshGatewayToken();           // ensure the gateway gets a valid, unexpired JWT
    this.gateway = new GatewayClient({
      token: this.token,
      refreshToken: () => this._freshGatewayToken(true), // auto-refresh on a 4004
      WebSocketImpl: this._WebSocketImpl,
    });

    this.gateway.on('error', (e) => this.emit('error', e));
    this.gateway.on('debug', (m) => this.emit('debug', m));
    this.gateway.on('close', (c) => this.emit('disconnect', c));
    this.gateway.on('raw', (f) => this.emit('raw', f));

    this.gateway.on('dispatch', (type, raw) => {
      // Topic-scoped events arrive as { topic, payload }; READY and a few others are bare.
      const wrapped = raw && typeof raw === 'object' && 'payload' in raw && 'topic' in raw;
      let data = wrapped ? raw.payload : raw;
      const topic = wrapped ? raw.topic : undefined;
      // Message events nest the row as { changeCursor, domainCursor, message } — surface the row.
      if (data && typeof data === 'object' && data.message && typeof data.message === 'object') data = data.message;
      const friendly = EVENT_NAME_MAP[type] || type;
      if (type === 'READY') this._onReady(data).catch((e) => this.emit('error', e));
      // Emit the friendly name and the raw dispatch name; pass topic as a 2nd arg for routing.
      this.emit(friendly, data, topic);
      this.emit('dispatch', type, data, topic);
    });

    // Load bootstrap first so we know who we are and what to subscribe to.
    try {
      const boot = await this.rest.bootstrap();
      this._applyBootstrap(boot);
    } catch (e) {
      this.emit('error', new Error('bootstrap failed: ' + e.message));
    }

    this.gateway.connect();
    this._scheduleTokenRefresh();
    return this;
  }

  _applyBootstrap(boot) {
    if (!boot) return;
    this.user = { id: boot.userId, publicId: boot.publicId, roleIds: boot.roleIds || [] };
    this.servers.clear();
    this.channels.clear();
    for (const s of boot.servers || []) this.servers.set(s.id, s);
    for (const c of boot.channels || []) this.channels.set(c.id, c);
  }

  async _onReady() {
    this.ready = true;
    if (this.autoSubscribe) {
      for (const serverId of this.servers.keys()) this.gateway.subscribe(Topic.guild(serverId));
      for (const channelId of this.channels.keys()) this.gateway.subscribe(Topic.channel(channelId));
    }
    // 'ready' is emitted by the dispatch handler via EVENT_NAME_MAP; nothing else needed here.
  }

  // ---- convenience wrappers (delegate to REST) ------------------------------
  sendMessage(channelId, content, opts) { return this.rest.sendMessage(channelId, content, opts); }

  /**
   * Reply to a message object. By default pings the original author (like the UI's "@ ON");
   * pass { mention: false } to reply without pinging them.
   */
  reply(message, content, { mention = true, ...opts } = {}) {
    return this.rest.sendMessage(message.channel_id, content, {
      ...opts,
      replyToId: message.id,
      replyMentionAuthorId: mention ? message.author_id : undefined,
    });
  }
  editMessage(messageId, content) { return this.rest.editMessage(messageId, content); }
  deleteMessage(messageId) { return this.rest.deleteMessage(messageId); }
  fetchMessages(channelId, opts) { return this.rest.fetchMessages(channelId, opts); }
  react(message, emoji) { return this.rest.addReaction(message.channel_id, message.id, emoji); }
  unreact(message, emoji) { return this.rest.removeOwnReaction(message.channel_id, message.id, emoji); }

  setStatus(status = Status.ONLINE) { return this.rest.setStatus(status); }
  setCustomStatus(opts) { return this.rest.setCustomStatus(opts); }

  subscribe(topic) { this.gateway?.subscribe(topic); return this; }

  /**
   * Fetch a channel's member list over the gateway (op 105 REQUEST_CHANNEL_MEMBERS). BOTH
   * `guildId` and `channelId` are required (channel_id alone is rejected with 4051). Follows the
   * `cursor` pagination of successive CHANNEL_MEMBERS_CHUNK dispatches and resolves with the full
   * members array. Each member carries `{ id (= member_id), user_id, profile_id, username,
   * display_name, nick, role_ids, presence_status, joined_at, ... }`. Note these are the channel's
   * *access* members (who can see it), plus live `presence_status` — not voice-call occupants.
   * @returns {Promise<any[]>}
   */
  requestChannelMembers(guildId, channelId, { timeoutMs = 8000, maxChunks = 100 } = {}) {
    const gid = String(guildId), cid = String(channelId);
    if (!this.gateway) return Promise.reject(new Error('gateway not connected'));
    return new Promise((resolve, reject) => {
      const all = [];
      let chunks = 0, done = false;
      const finish = (err) => { if (done) return; done = true; this.removeListener('channelMembersChunk', onChunk); clearTimeout(timer); err ? reject(err) : resolve(all); };
      const onChunk = (payload) => {
        if (done || !payload || String(payload.guild_id) !== gid || String(payload.channel_id) !== cid) return;
        chunks++;
        for (const m of payload.members || []) all.push(m);
        if (payload.cursor == null || chunks >= maxChunks) return finish();
        this.gateway.send({ op: Opcode.REQUEST_CHANNEL_MEMBERS, d: { guild_id: gid, channel_id: cid, cursor: payload.cursor, nonce: `cm${this._cmNonce = (this._cmNonce || 0) + 1}` } });
      };
      const timer = setTimeout(() => finish(new Error('requestChannelMembers timed out')), timeoutMs);
      this.on('channelMembersChunk', onChunk);
      this.gateway.send({ op: Opcode.REQUEST_CHANNEL_MEMBERS, d: { guild_id: gid, channel_id: cid, nonce: `cm${this._cmNonce = (this._cmNonce || 0) + 1}` } });
    });
  }

  destroy() { clearTimeout(this._refreshTimer); this.gateway?.disconnect(); this.ready = false; }

  // ===== E2EE DMs ============================================================
  /**
   * Unlock the E2EE identity from the account passphrase. Derives the X25519/Ed25519
   * keypair and verifies it against your published key history. `userId` must be your
   * account UUID (= the author_id on your messages); defaults to client.user.id.
   * Pass { register: true } to (re)register this device + publish the key.
   */
  async unlockE2EE(passphrase, { userId, register = false, mode = 'unlock' } = {}) {
    const uid = userId || this.user?.id;
    if (!uid) throw new Error('unlockE2EE needs your account UUID (log in first, or pass userId).');
    this.e2ee = deriveAccountKey(passphrase, uid);
    this.e2ee.userId = uid;
    // Verify against the server's key history so a wrong passphrase/userId fails loudly.
    try {
      const hist = await this.rest.getKeyHistory();
      const match = (hist?.keyHistory || []).some((k) => k.keyId === this.e2ee.deviceId && k.publicKey === this.e2ee.publicKey);
      this.e2ee.verified = match;
      if (!match) this.emit('debug', 'E2EE: derived key not found in key history (passphrase/userId mismatch, or not yet published).');
    } catch (e) { this.emit('debug', 'E2EE: could not verify against key history: ' + e.message); }
    if (register) {
      await this.rest.registerDevice(this.e2ee);
      await this.rest.publishE2eeKey({ keyId: this.e2ee.deviceId, publicKey: this.e2ee.publicKey, signingPublicKey: this.e2ee.signingPublicKey, mode });
    }
    const { privateKey, ...safe } = this.e2ee;
    return safe;
  }

  _requireE2EE() { if (!this.e2ee) throw new Error('Call unlockE2EE(passphrase) first.'); return this.e2ee; }

  _me() { return { profileId: this.e2ee.userId, keyId: this.e2ee.deviceId, publicKey: this.e2ee.publicKey }; }

  /** Map a directory response to recipients: one active key per profile (the app expects exactly one). */
  _dirToRecipients(dir) {
    const list = Array.isArray(dir) ? dir : (dir?.devices || dir?.keys || []);
    const byProfile = new Map();
    for (const d of list) {
      if (!d.deviceId || !d.publicKey) continue;
      if (d.status && d.status !== 'active') continue;        // skip rotated/retired keys
      if (!byProfile.has(d.profileId)) byProfile.set(d.profileId, { profileId: d.profileId, keyId: d.deviceId, publicKey: d.publicKey });
    }
    return [...byProfile.values()];
  }

  /** Find the other participant's account UUID for a conversation (null for self-notes). */
  async resolvePeer(conversationId) {
    const list = await this.rest.listDMs();
    const conv = (list?.conversations || []).find((c) => c.id === conversationId);
    const u = conv?.displayUser || {};
    const peer = u.id || u.profile_id || null;
    return peer && peer !== this.e2ee?.userId ? peer : null;
  }

  /**
   * Encrypt + send a DM. If you don't pass `recipientUserId`/`recipients`, the other
   * participant is resolved from the conversation automatically (self-notes → just you).
   * Pass `files` (each { path } or { bytes, name, type, width?, height? }) to attach
   * end-to-end-encrypted files — each is encrypted per-recipient, uploaded, and bound
   * into the message via the attachment manifest digest.
   */
  async sendDM(conversationId, text, { recipientUserId, replyToId, replyMentionAuthorId, recipients, files } = {}) {
    const me = this._requireE2EE();
    let recips = recipients;
    if (!recips) {
      recips = [this._me()];
      const peer = recipientUserId ?? (await this.resolvePeer(conversationId));
      if (peer && peer !== me.userId) {
        const dir = await this.rest.getDeviceDirectory({ userId: peer, conversationId });
        const peers = this._dirToRecipients(dir);
        if (!peers.length) throw new Error('Recipient has no active E2EE key — they must set up/unlock encryption first.');
        recips = recips.concat(peers);
      }
    }
    // The crypto message_id IS the clientNonce (they're bound 1:1). The top-level
    // `messageId` body field only exists for the attachment-upload flow, so we omit it
    // for text messages — sending a bogus one makes the server 500.
    const nonce = newNonce();

    // Encrypt + upload any attachments, then bind them with the manifest digest.
    let manifest = [];
    let topMessageId;
    if (files && files.length) {
      if (files.length > 10) throw new Error('A DM can carry at most 10 attachments.');
      const resolved = await Promise.all(files.map((f) => this._normalizeFile(f)));
      for (let i = 0; i < resolved.length; i++) {
        const f = resolved[i];
        const meta = { name: f.name, size: f.bytes.byteLength, type: f.type };
        if (Number.isFinite(f.width)) meta.width = f.width;
        if (Number.isFinite(f.height)) meta.height = f.height;
        const { ctBytes, crypto } = await encryptAttachmentV2(f.bytes, recips,
          { conversationId, messageId: nonce, attachmentId: randomUUID(), attachmentIndex: i }, meta);
        const up = await this.rest.uploadChatAttachment({
          bytes: ctBytes, fileName: `${randomUUID()}.bin`, contentType: 'application/octet-stream',
          channelId: conversationId, messageId: topMessageId,
        });
        if (i === 0) topMessageId = up.messageId;
        manifest.push({ url: up.fileUrl, crypto: finalizeAttachmentCrypto(crypto, { storageKey: up.fileKey, ctBytes }) });
      }
    }
    const attachmentManifestDigest = manifest.length ? computeAttachmentManifestDigest(manifest) : null;

    const enc = await encryptMessageV3(wrapContent(text), recips, {
      messageId: nonce, conversationId, senderId: me.userId, senderKeyId: me.deviceId,
      messageType: replyToId ? 19 : 0, replyTo: replyToId ?? null, attachmentManifestDigest,
    }, me.privateKey);
    return this.rest.sendDM(conversationId, {
      encryptedPayload: enc.encryptedPayload, encryptedHeaders: enc.encryptedHeaders,
      clientNonce: nonce, messageId: topMessageId, replyToId, replyMentionAuthorId,
      attachments: manifest,
    });
  }

  /** Read a file spec ({ path } or { bytes, name, type, width, height }) into { bytes, name, type, width, height }. */
  async _normalizeFile(f) {
    if (f.path) {
      const bytes = new Uint8Array(await readFile(f.path));
      const name = f.name || basename(f.path);
      return { bytes, name, type: f.type || mimeByExt(name), width: f.width, height: f.height };
    }
    const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes);
    const name = f.name || 'file.bin';
    return { bytes, name, type: f.type || mimeByExt(name), width: f.width, height: f.height };
  }

  /**
   * Download + decrypt one E2EE DM attachment. Pass a manifest/message attachment
   * ({ url?, crypto }) — the ciphertext is fetched by its storage key and decrypted.
   * @returns {Promise<{ bytes: Uint8Array, metadata?: object }>}
   */
  async decryptDMAttachment(attachment) {
    const me = this._requireE2EE();
    const crypto = attachment?.crypto || attachment;
    if (!crypto?.storage_key) throw new Error('decryptDMAttachment: attachment has no crypto.storage_key.');
    const ref = attachment?.url || crypto.storage_key; // CDN url preferred; key is resolved to a CDN url
    const ctBytes = await this.rest.getAttachmentContent(ref);
    const { plainBytes, metadata } = await decryptAttachmentV2({ ctBytes, crypto, localKeyId: me.deviceId, localPrivateKey: me.privateKey });
    return { bytes: plainBytes, metadata };
  }

  // ----- Avatars / banners ---------------------------------------------------
  /** Set your avatar. Pass a file path (string) or { bytes, name, type }. crop optional. */
  async setAvatar(file, { crop } = {}) {
    const uid = this.user?.id; if (!uid) throw new Error('setAvatar: log in first (need your account id).');
    const f = await this._normalizeFile(typeof file === 'string' ? { path: file } : file);
    return this.rest.setAvatar(uid, { bytes: f.bytes, fileName: f.name, contentType: f.type, crop });
  }
  async setBanner(file, { crop } = {}) {
    const uid = this.user?.id; if (!uid) throw new Error('setBanner: log in first (need your account id).');
    const f = await this._normalizeFile(typeof file === 'string' ? { path: file } : file);
    return this.rest.setBanner(uid, { bytes: f.bytes, fileName: f.name, contentType: f.type, crop });
  }

  /** Send a self-note (encrypted to yourself). Opens Personal Notes if no id given. */
  async sendSelfNote(text, conversationId) {
    const me = this._requireE2EE();
    let cid = conversationId;
    if (!cid) { const c = await this.rest.openDM(me.userId); cid = c.conversationId; }
    return this.sendDM(cid, text, { recipients: [this._me()] });
  }

  /**
   * Decrypt a DM message row (as returned by fetchDMMessages / a gateway event).
   * Fetches the sender's signing key from the directory, unwraps the content envelope,
   * and returns the message text — or null if the row isn't a V3 encrypted message.
   * Pass { raw: true } to get the inner plaintext (envelope and all) instead.
   */
  async decryptDM(row, { raw = false } = {}) {
    const me = this._requireE2EE();
    const headers = row.encrypted_headers || row.encryptedHeaders;
    const payload = row.encrypted_payload || row.encryptedPayload;
    if (!headers || headers.v !== 3 || !payload) return null;
    // sender signing key from the directory
    const dir = await this.rest.getDeviceDirectory({ userId: headers.sender_id, conversationId: headers.conversation_id });
    const list = Array.isArray(dir) ? dir : (dir?.devices || dir?.keys || []);
    const senderDev = list.find((d) => d.deviceId === headers.sender_key_id);
    if (!senderDev?.signingPublicKey) throw new Error('decryptDM: sender signing key not found in directory.');
    const plaintext = await decryptMessageV3({
      encryptedPayload: payload, encryptedHeaders: headers, signingPublicKey: senderDev.signingPublicKey,
      localKeyId: me.deviceId, localPrivateKey: me.privateKey,
      outer: row.client_nonce ? {
        rowId: row.id, conversationId: row.conversation_id, authorId: row.author_id,
        clientNonce: row.client_nonce, messageType: headers.message_type, replyTo: headers.reply_to,
      } : null,
    });
    if (raw) return plaintext;
    const env = unwrapContent(plaintext);
    return env ? env.content : plaintext; // unwrap the FENRID_CUSTOM_EMOJI_V1 envelope
  }
}
