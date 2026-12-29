// REST client for Fenrid's /api/* surface.
// Auth model: the Next.js API routes authenticate with the browser SESSION COOKIE
// (they are called with credentials:"include" and no Authorization header). The
// realtime gateway authenticates with the Supabase ACCESS TOKEN (a JWT). Both are
// derived from the same Supabase session; see parseSupabaseToken below and the README.

import { API_BASE, CDN_BASE, ChannelType, SUPABASE_URL, SUPABASE_ANON_KEY } from './constants.js';

const q = ( (p) => '?' + new URLSearchParams(Object.fromEntries(
  Object.entries(p).filter(([, v]) => v !== undefined && v !== null)
)).toString() );

function newNonce() {
  // Matches the client's "nonce-<nanoid>" dedup token format.
  const alphabet = 'useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict';
  let id = 'nonce-';
  for (let i = 0; i < 21; i++) id += alphabet[(Math.random() * alphabet.length) | 0];
  return id;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Sanitize an emoji name the way the web client does: drop an extension, non-word → _, collapse, cap 32. */
function sanitizeEmojiName(raw) {
  return (String(raw ?? '')
    .replace(/\.[^.]+$/, '')
    .replace(/[^A-Za-z0-9_]/g, '_')
    .replace(/_+/g, '_')
    .slice(0, 32)) || 'emoji';
}

/** Milliseconds to wait before retrying a 429, from the Retry-After header or a cooldown in the body. */
function retryAfterMs(res, body) {
  const h = res.headers.get('retry-after');
  if (h) {
    const secs = Number(h);
    if (Number.isFinite(secs)) return Math.max(0, secs * 1000);
    const when = Date.parse(h);
    if (!Number.isNaN(when)) return Math.max(0, when - Date.now());
  }
  const cd = body && (body.cooldown_until ?? body.cooldownUntil ?? body.retry_after ?? body.retryAfter);
  if (cd != null) {
    if (typeof cd === 'number') return cd < 1e6 ? cd * 1000 : Math.max(0, cd - Date.now()); // seconds vs epoch-ms
    const when = Date.parse(cd);
    if (!Number.isNaN(when)) return Math.max(0, when - Date.now());
  }
  return null;
}

/** Append a staged-asset handle to a FormData, matching the client's field names. */
function appendStagedAsset(fd, staged) {
  fd.append('staged_upload_key', staged.uploadKey);
  fd.append('staged_file_name', staged.fileName);
  fd.append('staged_file_size', String(staged.fileSize));
  fd.append('staged_content_type', staged.contentType);
}

/** Parse a fetch Response body as JSON (null on empty/non-JSON). */
async function readJson(res) {
  const text = await res.text();
  try { return text ? JSON.parse(text) : null; } catch { return text; }
}

/** Read JSON from an OK Response, else throw a RestError carrying the body. */
async function okJsonOrThrow(res, label) {
  const data = await readJson(res);
  if (!res.ok) {
    const msg = (data && (data.error || data.message || data.code)) || `${label} failed (${res.status})`;
    throw new RestError(msg, res.status, data);
  }
  return data;
}

/**
 * Best-effort extraction of the Supabase access token (JWT) from a Cookie header.
 * Supabase SSR stores the session in an `sb-<ref>-auth-token` cookie, sometimes
 * prefixed with "base64-" and/or split into `.0`, `.1`, ... chunks.
 * Returns the access_token string, or null if it can't be found/parsed.
 */
export function parseSupabaseSession(cookie) {
  if (!cookie) return null;
  const jar = {};
  for (const part of cookie.split(/;\s*/)) {
    const i = part.indexOf('=');
    if (i > 0) jar[part.slice(0, i).trim()] = part.slice(i + 1);
  }
  const base = Object.keys(jar).filter((k) => /sb-.*-auth-token(\.\d+)?$/.test(k));
  if (!base.length) return null;
  // Reassemble chunks in order.
  const roots = new Set(base.map((k) => k.replace(/\.\d+$/, '')));
  for (const root of roots) {
    const chunks = base
      .filter((k) => k === root || k.startsWith(root + '.'))
      .sort((a, b) => {
        const na = a.includes('.') ? Number(a.split('.').pop()) : -1;
        const nb = b.includes('.') ? Number(b.split('.').pop()) : -1;
        return na - nb;
      });
    let raw = chunks.map((k) => jar[k]).join('');
    try {
      raw = decodeURIComponent(raw);
    } catch { /* already decoded */ }
    if (raw.startsWith('base64-')) raw = raw.slice(7);
    let json;
    try {
      json = JSON.parse(raw);
    } catch {
      try {
        json = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
      } catch { continue; }
    }
    const session = Array.isArray(json) ? json[0] : (json?.currentSession || json);
    if (session?.access_token) {
      return {
        access_token: session.access_token,
        refresh_token: session.refresh_token || null,
        expires_at: session.expires_at || null, // unix seconds
      };
    }
  }
  return null;
}

/** Back-compat: just the access_token from the cookie (may be stale — refresh for the gateway). */
export function parseSupabaseToken(cookie) {
  return parseSupabaseSession(cookie)?.access_token || null;
}

/**
 * Exchange a refresh_token for a fresh Supabase session (access_token JWT + new refresh_token).
 * The gateway validates the JWT strictly, so a long-lived bot must refresh before it expires.
 */
export async function refreshSupabaseToken({ refreshToken, url = SUPABASE_URL, apiKey = SUPABASE_ANON_KEY, fetchImpl = fetch } = {}) {
  if (!refreshToken) throw new Error('refreshSupabaseToken needs a refresh_token (none found in the cookie).');
  const res = await fetchImpl(`${url}/auth/v1/token?grant_type=refresh_token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', apikey: apiKey, Authorization: `Bearer ${apiKey}` },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    throw new RestError(data?.error_description || data?.msg || data?.error || 'Supabase token refresh failed', res.status, data);
  }
  return {
    access_token: data.access_token,
    refresh_token: data.refresh_token || refreshToken,
    expires_at: data.expires_at || (data.expires_in ? Math.floor(Date.now() / 1000) + data.expires_in : null),
  };
}

export class RestError extends Error {
  constructor(message, status, body) {
    super(message);
    this.name = 'RestError';
    this.status = status;
    this.body = body;
  }
}

export class RestClient {
  /**
   * @param {object} opts
   * @param {string} opts.cookie  Full Cookie header copied from a logged-in session (required).
   * @param {string} [opts.baseUrl]
   * @param {string} [opts.userAgent]
   */
  constructor({ cookie, baseUrl = API_BASE, userAgent = 'FenridBot/0.1 (+selfbot)', maxRetries = 3, onRateLimit } = {}) {
    if (!cookie) throw new Error('RestClient requires a `cookie` (the session Cookie header).');
    this.cookie = cookie;
    this.baseUrl = baseUrl;
    this.userAgent = userAgent;
    this.maxRetries = maxRetries;     // auto-retries on HTTP 429
    this.onRateLimit = onRateLimit;   // optional ({ path, waitMs, attempt }) => void
  }

  async request(method, path, { body, query, raw, _attempt = 0 } = {}) {
    const url = this.baseUrl + path + (query ? q(query) : '');
    const headers = {
      Cookie: this.cookie,
      Accept: 'application/json',
      'User-Agent': this.userAgent,
    };
    let payload;
    if (body !== undefined) {
      if (body instanceof FormData || (typeof body === 'object' && body?.constructor?.name === 'FormData')) {
        payload = body; // let fetch set multipart boundary
      } else {
        headers['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
      }
    }
    const res = await fetch(url, { method, headers, body: payload });
    if (raw) return res; // caller owns the body + status (used for binary + 202-polling flows)
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }

    // Rate limit: honor Retry-After / cooldown_until and retry, bounded.
    if (res.status === 429 && _attempt < this.maxRetries) {
      const waitMs = Math.min(retryAfterMs(res, data) ?? 1000 * 2 ** _attempt, 60_000);
      try { this.onRateLimit?.({ path, waitMs, attempt: _attempt + 1 }); } catch { /* ignore */ }
      await sleep(waitMs);
      return this.request(method, path, { body, query, raw, _attempt: _attempt + 1 });
    }
    if (!res.ok) {
      const msg = (data && (data.error || data.message || data.code)) || `${method} ${path} failed (${res.status})`;
      throw new RestError(msg, res.status, data);
    }
    return data;
  }

  get(p, o) { return this.request('GET', p, o); }
  post(p, o) { return this.request('POST', p, o); }
  patch(p, o) { return this.request('PATCH', p, o); }
  put(p, o) { return this.request('PUT', p, o); }
  delete(p, o) { return this.request('DELETE', p, o); }

  // ----- Session / bootstrap -------------------------------------------------
  /** Fenrid's "READY" payload: userId, publicId, roleIds[], servers[], channels[], readStates[]. */
  bootstrap() { return this.get('/api/sidebar/bootstrap'); }
  me() { return this.get('/api/users/me'); }

  // ----- Messages (server channels; plaintext) -------------------------------
  /**
   * Send a message to a server (guild) text channel.
   * Confirmed body: { channelId, content, clientNonce, attachments? }.
   * Replies (confirmed by live capture): add `replyToId` (the message id) and, to ping the
   * original author, `replyMentionAuthorId` (that author's id; omit to reply silently).
   */
  sendMessage(channelId, content, { attachments = [], replyToId, replyMentionAuthorId, clientNonce } = {}) {
    const body = { channelId, content, clientNonce: clientNonce || newNonce(), attachments };
    if (replyToId) body.replyToId = replyToId;
    if (replyMentionAuthorId) body.replyMentionAuthorId = replyMentionAuthorId;
    return this.post('/api/chat/server/messages', { body });
  }
  editMessage(messageId, content) {
    return this.patch(`/api/chat/server/messages/${messageId}`, { body: { content } });
  }
  deleteMessage(messageId) {
    return this.delete(`/api/chat/server/messages/${messageId}`);
  }
  /**
   * Fetch channel history. The API paginates FORWARD only (confirmed): `limit` returns the
   * newest messages; `after_id` + `after_updated_at` (optionally with `recovery:1`) fetch newer
   * ones. There is no backward cursor — `before`/`before_id`/`before_updated_at` are rejected or
   * silently ignored by the server (verified). Walk history by paging forward from an anchor.
   */
  fetchMessages(channelId, { limit = 50, afterId, afterUpdatedAt, recovery } = {}) {
    return this.get('/api/chat/server/messages', {
      query: { channelId, limit, after_id: afterId, after_updated_at: afterUpdatedAt, recovery },
    });
  }

  // ----- Reactions -----------------------------------------------------------
  // URL base for a "server" channel is /api/channels/{channelId}; emoji is URL-encoded
  // (unicode char, or a custom emoji id).
  addReaction(channelId, messageId, emoji) {
    return this.put(`/api/channels/${channelId}/messages/${messageId}/reactions/${encodeURIComponent(emoji)}/me`);
  }
  removeOwnReaction(channelId, messageId, emoji) {
    return this.delete(`/api/channels/${channelId}/messages/${messageId}/reactions/${encodeURIComponent(emoji)}/me`);
  }
  removeUserReaction(channelId, messageId, emoji, userId) {
    return this.delete(`/api/channels/${channelId}/messages/${messageId}/reactions/${encodeURIComponent(emoji)}/${userId}`);
  }
  fetchReactions(channelId, messageIds) {
    return this.get(`/api/channels/${channelId}/reactions/batch`, { query: { messageIds: [].concat(messageIds).join(',') } });
  }

  // ----- Pins (confirmed by live capture) ------------------------------------
  fetchPins(channelId) { return this.get(`/api/channels/${channelId}/pins`); }
  pinMessage(channelId, messageId) { return this.post(`/api/channels/${channelId}/pins`, { body: { message_id: messageId } }); }
  unpinMessage(channelId, messageId) { return this.delete(`/api/channels/${channelId}/pins/${messageId}`); }

  // ----- Read state ----------------------------------------------------------
  markChannelRead(channelId) { return this.post(`/api/channels/${channelId}/read`); }
  markServerRead(serverId) { return this.post(`/api/servers/${serverId}/read`); }

  // ----- Channels ------------------------------------------------------------
  /** type: ChannelType.TEXT(0)/VOICE(2)/CATEGORY(4). parent_id = category id (null for a category). */
  createChannel(serverId, { name, type = ChannelType.TEXT, parentId = null } = {}) {
    return this.post('/api/chat/channels', { body: { serverId, name: name.trim(), type, parent_id: parentId } });
  }
  getChannel(channelId) { return this.get(`/api/channels/${channelId}`); }
  editChannel(channelId, patch) { return this.patch(`/api/channels/${channelId}`, { body: patch }); }
  deleteChannel(channelId) { return this.delete(`/api/channels/${channelId}`); }
  listChannels(serverId) { return this.get(`/api/servers/${serverId}/channels`); }
  setChannelPositions(serverId, positions) {
    return this.patch(`/api/servers/${serverId}/channels/positions`, { body: positions });
  }
  getChannelPermissions(channelId) { return this.get(`/api/channels/${channelId}/permissions`); }

  // Permission overwrites (confirmed from source).
  // targetType is 'role' or 'member'; allow/deny are permission bitfields as strings.
  getChannelOverwrites(channelId) { return this.get(`/api/channels/${channelId}/overwrites`); }
  setChannelOverwrite(channelId, targetType, targetId, { allow = '0', deny = '0' } = {}) {
    return this.put(`/api/channels/${channelId}/overwrites/${targetType}/${targetId}`, { body: { allow: String(allow), deny: String(deny) } });
  }
  deleteChannelOverwrite(channelId, targetType, targetId) {
    return this.delete(`/api/channels/${channelId}/overwrites/${targetType}/${targetId}`);
  }
  syncChannelPermissions(channelId) { return this.put(`/api/channels/${channelId}/permissions/sync`); }

  // ----- Servers (guilds) ----------------------------------------------------
  editServer(serverId, patch) { return this.patch(`/api/servers/${serverId}`, { body: patch }); }
  deleteServer(serverId) { return this.delete(`/api/servers/${serverId}`); }
  leaveServer(serverId) { return this.delete(`/api/servers/${serverId}/leave`); }
  getServerPermissions(serverId) { return this.get(`/api/servers/${serverId}/permissions`); }
  getAuditLogs(serverId, query = {}) { return this.get(`/api/servers/${serverId}/audit-logs`, { query }); }

  // ----- Members -------------------------------------------------------------
  getMember(serverId, userId) { return this.get(`/api/servers/${serverId}/members/${userId}`); }
  /** Edit a member. Confirmed fields: { nick } OR { communication_disabled_until, timeout_duration_seconds, reason }. */
  editMember(serverId, userId, patch) { return this.patch(`/api/servers/${serverId}/members/${userId}`, { body: patch }); }
  setNickname(serverId, userId, nick) { return this.editMember(serverId, userId, { nick }); }
  timeoutMember(serverId, userId, { untilISO, seconds, reason } = {}) {
    return this.editMember(serverId, userId, { communication_disabled_until: untilISO, timeout_duration_seconds: seconds, reason });
  }
  /** Clear a timeout. Fenrid rejects timeout_duration_seconds:0, so clearing omits it and nulls the until. */
  untimeoutMember(serverId, userId, { reason } = {}) { return this.editMember(serverId, userId, { communication_disabled_until: null, reason }); }
  kickMember(serverId, userId, reason) { return this.delete(`/api/servers/${serverId}/members/${userId}`, { body: { reason } }); }

  // ----- Bans ----------------------------------------------------------------
  listBans(serverId) { return this.get(`/api/servers/${serverId}/bans`); }
  banMember(serverId, profileId, { reason, deleteMessageSeconds = 0 } = {}) {
    return this.post(`/api/servers/${serverId}/bans`, { body: { profile_id: profileId, reason, delete_message_seconds: Number(deleteMessageSeconds) } });
  }
  unbanMember(serverId, userId) { return this.delete(`/api/servers/${serverId}/bans/${userId}`); }

  // ----- Roles ---------------------------------------------------------------
  listRoles(serverId) { return this.get(`/api/servers/${serverId}/roles`); }
  createRole(serverId, { name = 'New Role', color = 0, permissions = '0', hoist = false, mentionable = false, iconAsset = null } = {}) {
    return this.post(`/api/servers/${serverId}/roles`, { body: { name, color, permissions, hoist, mentionable, icon_asset: iconAsset } });
  }
  editRole(serverId, roleId, patch) { return this.patch(`/api/servers/${serverId}/roles/${roleId}`, { body: patch }); }
  deleteRole(serverId, roleId) { return this.delete(`/api/servers/${serverId}/roles/${roleId}`); }
  reorderRoles(serverId, order) { return this.post(`/api/servers/${serverId}/roles/reorder`, { body: order }); }
  addMemberRole(serverId, userId, roleId) { return this.post(`/api/servers/${serverId}/members/${userId}/roles`, { body: { role_id: roleId } }); }
  removeMemberRole(serverId, userId, roleId) { return this.delete(`/api/servers/${serverId}/members/${userId}/roles/${roleId}`); }

  // ----- Invites -------------------------------------------------------------
  listInvites(serverId) { return this.get(`/api/servers/${serverId}/invites`); }
  createInvite(serverId, { maxAgeSeconds = 0, maxUses = 0, forceNew = false } = {}) {
    return this.post(`/api/servers/${serverId}/invites`, { body: { max_age: maxAgeSeconds, max_uses: maxUses, force_new: forceNew } });
  }
  deleteInvite(serverId, code) { return this.delete(`/api/servers/${serverId}/invites/${code}`); }
  /** Join a community by invite code. Returns { server_id, target_channel_id? }. */
  joinInvite(code) { return this.post(`/api/invites/${encodeURIComponent(code)}/join`); }

  // ----- Emojis --------------------------------------------------------------
  listEmojis(serverId) { return this.get(`/api/servers/${serverId}/emojis`); }
  editEmoji(serverId, emojiId, patch) { return this.patch(`/api/servers/${serverId}/emojis/${emojiId}`, { body: patch }); }
  deleteEmoji(serverId, emojiId) { return this.delete(`/api/servers/${serverId}/emojis/${emojiId}`); }
  /**
   * Create a custom emoji. Unlike avatars/banners, emoji do NOT use the staged-asset flow:
   * the client POSTs a multipart form with the raw image under `file` plus a sanitized `name`
   * directly to the emojis endpoint. Image must be at most 256 KiB; the name is lowercased to
   * [A-Za-z0-9_], collapsed underscores, trimmed to 32 chars (Fenrid applies the same rule).
   *
   * Verified live end-to-end 2026-12-29 (create → appears in listEmojis → delete). A 503 with body
   * code "CONTENT_SAFETY_UNAVAILABLE" means the scan couldn't run on the image — in practice this
   * fires for a degenerate input (e.g. a tiny solid-color PNG), NOT necessarily a server outage;
   * a normal image (varied content, a few KB) passes. Distinct from the CONTENT_NSFW_REJECTED /
   * CONTENT_GORE_REJECTED rejection codes.
   */
  createEmoji(serverId, { name, bytes, fileName = 'emoji.png', contentType = 'image/png' } = {}) {
    if (bytes && bytes.byteLength > 256 * 1024) {
      throw new RestError(`Emoji image is ${bytes.byteLength} bytes; the limit is 256 KiB.`, 0, null);
    }
    const emojiName = sanitizeEmojiName(name || fileName);
    const fd = new FormData();
    fd.set('file', new Blob([bytes], { type: contentType }), fileName);
    fd.set('name', emojiName);
    return this.post(`/api/servers/${serverId}/emojis`, { body: fd });
  }

  // ----- Uploads & assets ----------------------------------------------------
  // Two upload systems on Fenrid:
  //  1. "Assets" (avatars, banners, server icons): POST a session, PUT the raw bytes to a
  //     presigned URL, then submit the returned `uploadKey` (as staged_* fields) to the
  //     resource endpoint. See stageAsset / setAvatar / setBanner. (Emoji do NOT use this;
  //     see createEmoji — a direct multipart POST of the raw file.)
  //  2. "Chat attachments" (message files, and the ciphertext of E2EE DM files): session →
  //     PUT → finalize (with media-processing poll). See uploadChatAttachment.

  /** Raw PUT of bytes to a presigned storage URL (no Fenrid cookie/headers). */
  async _putBytes(url, bytes, contentType) {
    const res = await fetch(url, { method: 'PUT', headers: { 'Content-Type': contentType }, body: bytes });
    if (!res.ok) throw new RestError(`Storage PUT failed (${res.status})`, res.status, null);
    return res.headers.get('etag') || undefined;
  }

  /** Create an asset upload session. kind: profile_avatar|profile_banner|member_avatar|member_banner|server_icon|server_banner|server_invite_background. */
  createAssetUploadSession(kind, { fileName, fileSize, contentType }) {
    return this.post('/api/assets/upload/session', { body: { kind, fileName, fileSize, contentType } });
  }
  cancelAssetUploadSession(uploadKey) {
    return this.delete('/api/assets/upload/session', { body: { uploadKey } }).catch(() => undefined);
  }
  /**
   * Stage an asset: create a session, PUT the bytes, return the staged handle
   * { uploadKey, fileName, fileSize, contentType } to submit to a resource endpoint.
   */
  async stageAsset({ bytes, fileName, contentType }, kind) {
    const ct = contentType || 'application/octet-stream';
    const session = await this.createAssetUploadSession(kind, { fileName, fileSize: bytes.byteLength, contentType: ct });
    if (!session?.uploadUrl || !session?.uploadKey) throw new RestError('Asset upload session returned an invalid response.', 0, session);
    try {
      await this._putBytes(session.uploadUrl, bytes, session.contentType || ct);
    } catch (e) {
      await this.cancelAssetUploadSession(session.uploadKey);
      throw e;
    }
    return { uploadKey: session.uploadKey, fileName, fileSize: bytes.byteLength, contentType: ct };
  }

  /** Set the current user's avatar. crop optional: { x, y, width, height } or a scale object. */
  async setAvatar(userId, { bytes, fileName = 'avatar.png', contentType = 'image/png', crop } = {}) {
    const staged = await this.stageAsset({ bytes, fileName, contentType }, 'profile_avatar');
    const fd = new FormData();
    appendStagedAsset(fd, staged);
    if (crop) fd.append('crop', JSON.stringify(crop));
    return this.post(`/api/users/${userId}/avatar`, { body: fd });
  }
  async setBanner(userId, { bytes, fileName = 'banner.png', contentType = 'image/png', crop } = {}) {
    const staged = await this.stageAsset({ bytes, fileName, contentType }, 'profile_banner');
    const fd = new FormData();
    appendStagedAsset(fd, staged);
    if (crop) fd.append('crop', JSON.stringify(crop));
    return this.post(`/api/users/${userId}/banner`, { body: fd });
  }
  removeAvatar(userId) { return this.delete(`/api/users/${userId}/avatar`); }
  removeBanner(userId) { return this.delete(`/api/users/${userId}/banner`); }

  /**
   * Upload a chat attachment (also used for the ciphertext .bin of an E2EE DM file).
   * Flow: POST /api/chat/upload/session → PUT bytes → POST /api/chat/upload/finalize
   * (polling /api/chat/upload/processing while the server returns 202).
   * @returns the finalized attachment: { fileKey, fileUrl, messageId, sha256, content_hash, size_bytes, content_type, ... }
   */
  async uploadChatAttachment({ bytes, fileName, contentType = 'application/octet-stream', channelId, serverId, messageId } = {}) {
    if (!channelId) throw new Error('uploadChatAttachment requires channelId (for a DM, the conversationId).');
    const session = await this.post('/api/chat/upload/session', {
      body: { fileName, fileSize: bytes.byteLength, contentType, channelId, serverId: serverId || undefined, messageId: messageId || undefined },
    });
    const d = session?.data || session;
    if (!d?.uploadUrl || !d?.uploadKey) {
      if (d?.multipart) throw new RestError('Multipart (very large) chat uploads are not supported by this library.', 0, d);
      throw new RestError('Chat upload session returned an invalid response.', 0, session);
    }
    const ct = d.contentType || contentType;
    let etag;
    try {
      etag = await this._putBytes(d.uploadUrl, bytes, ct);
    } catch (e) {
      await this.request('DELETE', '/api/chat/upload', { body: { fileKeys: [d.fileKey] } }).catch(() => undefined);
      throw e;
    }
    const finalizeBody = {
      uploadKey: d.uploadKey, fileKey: d.fileKey, channelId, serverId: serverId || undefined,
      messageId: d.messageId, fileName, fileSize: bytes.byteLength, contentType, etags: etag,
    };
    const res = await this.request('POST', '/api/chat/upload/finalize', { body: finalizeBody, raw: true });
    if (res.status !== 202) return okJsonOrThrow(res, 'finalize');
    // Media processing: poll until done (bounded).
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline) {
      await sleep(2000);
      const poll = await this.request('POST', '/api/chat/upload/processing', { body: { action: 'status', uploadKey: d.uploadKey, channelId }, raw: true });
      if (poll.status !== 202) return okJsonOrThrow(poll, 'processing');
    }
    throw new RestError('Media processing timed out.', 410, null);
  }

  /** Exchange an attachment CDN url for a short-lived signed download url. */
  async signAttachmentUrl(url) {
    const res = await this.get('/api/attachments/sign', { query: { url } });
    if (typeof res?.signedUrl !== 'string') throw new RestError('Failed to sign attachment url.', 0, res);
    return res.signedUrl;
  }
  /**
   * Download attachment bytes. Pass the attachment's CDN `url` (or its `attachments/...`
   * storage key). The url is signed via /api/attachments/sign, then fetched. @returns {Promise<Uint8Array>}
   */
  async getAttachmentContent(urlOrKey) {
    const url = /^https?:\/\//.test(urlOrKey) ? urlOrKey : `${CDN_BASE}/${String(urlOrKey).replace(/^\/+/, '')}`;
    const signed = await this.signAttachmentUrl(url);
    const res = await fetch(signed, { cache: 'no-store' });
    if (!res.ok) throw new RestError(`Attachment download failed (${res.status})`, res.status, null);
    return new Uint8Array(await res.arrayBuffer());
  }

  // ----- DMs + E2EE (confirmed live) -----------------------------------------
  /** Open/create a conversation. For a self-note, pass your own user id. Returns { conversationId, isNew, kind }. */
  openDM(targetUserId) { return this.post('/api/dm/create', { body: { targetUserId } }); }
  listDMs() { return this.get('/api/dm/list'); }
  markDMRead(conversationId) { return this.post('/api/dm/read', { body: { conversationId } }); }
  hideDM(conversationId) { return this.patch(`/api/dm/${conversationId}/hide`); }
  getConversation(conversationId) { return this.get(`/api/dm/conversations/${conversationId}`); }

  /** Fetch DM messages (forward pagination, same model as server messages). */
  fetchDMMessages(conversationId, { limit = 50, afterId, afterUpdatedAt, recovery } = {}) {
    return this.get('/api/dm/messages', { query: { conversationId, limit, after_id: afterId, after_updated_at: afterUpdatedAt, recovery } });
  }
  /** Send a V3-encrypted DM. Build enc via the dm module's encryptMessageV3. */
  sendDM(conversationId, { encryptedPayload, encryptedHeaders, messageId, clientNonce, replyToId, replyMentionAuthorId, customEmojiIds = [], attachments = [] }) {
    return this.post('/api/dm/messages', { body: {
      conversationId, encryptedPayload, encryptedHeaders, messageVersion: 3,
      messageId, clientNonce, replyToId, replyMentionAuthorId, customEmojiIds, attachments,
    } });
  }
  editDM(messageId, { encryptedPayload, encryptedHeaders, clientNonce, customEmojiIds = [] }) {
    return this.patch(`/api/dm/messages/${messageId}`, { body: { encryptedPayload, encryptedHeaders, messageVersion: 3, clientNonce, customEmojiIds } });
  }

  // E2EE key directory & device registration.
  /** My own key history: { keyHistory: [{ status, keyId, publicKey }] }. */
  getKeyHistory() { return this.get('/api/e2ee/key'); }
  getMyE2eeKey() { return this.get('/api/users/me/e2ee-key'); }
  /** Publish/activate my key. mode: 'setup' | 'unlock' | 'legacy_unlock' | 'start_fresh'. */
  publishE2eeKey({ keyId, publicKey, signingPublicKey, mode = 'unlock', verificationGrant } = {}) {
    const body = { keyId, publicKey, signingPublicKey, mode };
    if (verificationGrant) body.verificationGrant = verificationGrant;
    return this.patch('/api/users/me/e2ee-key', { body });
  }
  /** Register this device so others can encrypt to it. */
  registerDevice({ deviceId, publicKey, signingPublicKey, deviceName = 'fenrid-bot' } = {}) {
    return this.post('/api/e2ee/devices', { body: { deviceId, publicKey, signingPublicKey, device_name: deviceName } });
  }
  /**
   * Key directory. Omit userId for your own devices; pass a peer's profile id (and the
   * conversationId) to fetch theirs. Returns device entries { deviceId, publicKey, signingPublicKey, status, profileId }.
   */
  getDeviceDirectory({ userId, conversationId } = {}) {
    const query = userId ? { userId, conversationId } : undefined;
    return this.get('/api/e2ee/devices', { query });
  }

  // ----- Friends -------------------------------------------------------------
  listFriends() { return this.get('/api/friends'); }
  removeFriend(userId) { return this.delete(`/api/friends/${userId}`); }
  listFriendRequests() { return this.get('/api/friends/requests'); }
  sendFriendRequest({ userId, username } = {}) {
    const body = userId ? { targetUserId: userId } : { targetUsername: username };
    return this.post('/api/friends/requests', { body });
  }
  acceptFriendRequest(requestId) { return this.post(`/api/friends/requests/${requestId}/accept`); }
  cancelFriendRequest(requestId) { return this.delete(`/api/friends/requests/${requestId}`); }

  // ----- Blocks --------------------------------------------------------------
  listBlocks() { return this.get('/api/blocks'); }
  blockUser(userId) { return this.post('/api/blocks', { body: { targetUserId: userId } }); }
  unblockUser(userId) { return this.delete(`/api/blocks/${userId}`); }

  // ----- Presence / self status ----------------------------------------------
  setStatus(status) { return this.patch('/api/users/me/status', { body: { status } }); }
  setCustomStatus({ text = null, emojiId = null, emojiName = null, expiresAt = null } = {}) {
    return this.put('/api/users/me/custom-status', { body: { text, emoji_id: emojiId, emoji_name: emojiName, expires_at: expiresAt } });
  }
  clearCustomStatus() { return this.delete('/api/users/me/custom-status'); }
  editProfile(patch) { return this.patch('/api/users/me', { body: patch }); }

  // ----- Notifications -------------------------------------------------------
  getBadge() { return this.get('/api/notifications/badge'); }
  getMentions({ limit = 25, offset = 0 } = {}) { return this.get('/api/notifications/mentions', { query: { limit, offset } }); }
  getUnreads() { return this.get('/api/notifications/unreads'); }
  markAllNotificationsRead() { return this.post('/api/notifications/read-all'); }

  // ----- Reports / moderation ------------------------------------------------
  report(body) { return this.post('/api/reports', { body }); }
}

export { newNonce };
