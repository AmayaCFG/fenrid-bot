// Fenrid DM end-to-end encryption — V3 ("aes-256-gcm+x25519-hkdf-sha256+ed25519").
//
// Faithful Node port of fenrid.com's public dm-e2ee-worker.mjs (verified 2026-12-28).
// Uses the same primitives the app uses (@noble/curves, @noble/hashes) and WebCrypto
// AES-GCM (Node 20+ global crypto.subtle), so ciphertext/signatures interoperate.
//
//   npm i @noble/curves @noble/hashes
//
// Key facts reproduced exactly:
//  - Account key: PBKDF2-HMAC-SHA256(passphrase, `${userId}fenrid-e2ee-v1`, c=600000, 32B)
//                 -> HKDF-SHA256(info="fenrid-account-key-derivation") -> X25519 private key.
//  - deviceId   : uuidFromBytes(sha256(x25519PublicKey))  (RFC4122 v4-shaped).
//  - Signing    : Ed25519 seed = HKDF-SHA256(x25519Priv, info="fenrid-dm-e2ee-v3-signing-ed25519").
//  - MEK        : random 32B, AES-256-GCM over utf8(plaintext) with the content AAD.
//  - Per recip. : ephemeral X25519 -> ECDH -> HKDF(info="fenrid-wrap-mek-v3") -> AES-GCM wrap MEK.
//  - Signature  : Ed25519 over the JSON signature transcript.
//  - AADs/transcripts are UTF-8 JSON arrays in the exact field order below.

import { x25519, ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';

const subtle = globalThis.crypto?.subtle;
if (!subtle) {
  throw new Error('WebCrypto (globalThis.crypto.subtle) is required — use Node 20+.');
}

const V3_ALGORITHM = 'aes-256-gcm+x25519-hkdf-sha256+ed25519';
const SIGNING_CONTEXT = utf8('fenrid-dm-e2ee-v3-signing-ed25519');
const WRAP_CONTEXT = utf8('fenrid-wrap-mek-v3');
const ACCOUNT_KEY_INFO = utf8('fenrid-account-key-derivation');
const ACCOUNT_KEY_SCHEME = 'pbkdf2-sha256-600000-v1';
const EMPTY = new Uint8Array(0);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SNOWFLAKE_RE = /^\d{1,20}$/;

// ---- small helpers ----------------------------------------------------------
function utf8(s) { return new TextEncoder().encode(s); }
function b64(bytes) { return Buffer.from(bytes).toString('base64'); }
function fromB64(s) { return new Uint8Array(Buffer.from(s, 'base64')); }
function b64url(bytes) { return Buffer.from(bytes).toString('base64url'); }
function jsonBytes(value) { return utf8(JSON.stringify(value)); }
function sha256Base64Url(bytes) { return b64url(sha256(bytes)); }

function uuidFromBytes(bytes) {
  const b = new Uint8Array(bytes.slice(0, 16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((v) => v.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

async function aesGcmEncrypt(keyBytes, iv, aad, plaintext) {
  const key = await subtle.importKey('raw', keyBytes.slice().buffer, 'AES-GCM', false, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv.slice(), additionalData: aad.slice() }, key, plaintext);
  return new Uint8Array(ct);
}
async function aesGcmDecrypt(keyBytes, iv, aad, ciphertext) {
  const key = await subtle.importKey('raw', keyBytes.slice().buffer, 'AES-GCM', false, ['decrypt']);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: iv.slice(), additionalData: aad.slice() }, key, ciphertext.slice());
  return new Uint8Array(pt);
}

// ---- key derivation ---------------------------------------------------------
/**
 * Derive the account identity (X25519 keypair + deviceId + Ed25519 signing key)
 * from the account passphrase and the Supabase user id (the account UUID).
 */
export function deriveAccountKey(passphrase, userId) {
  const rawKey = pbkdf2(sha256, utf8(passphrase), utf8(`${userId}fenrid-e2ee-v1`), { c: 600000, dkLen: 32 });
  const privateKey = hkdf(sha256, rawKey, EMPTY, ACCOUNT_KEY_INFO, 32);
  const publicKey = x25519.getPublicKey(privateKey);
  const signingSeed = hkdf(sha256, privateKey, EMPTY, SIGNING_CONTEXT, 32);
  const signingPublicKey = ed25519.getPublicKey(signingSeed);
  return {
    scheme: ACCOUNT_KEY_SCHEME,
    deviceId: uuidFromBytes(sha256(publicKey)),
    privateKey,                       // Uint8Array(32) — X25519 private key (secret!)
    publicKey: b64(publicKey),        // base64 X25519 public key
    signingPublicKey: b64(signingPublicKey), // base64 Ed25519 public key
  };
}

function signingSeedFromPrivate(x25519PrivateKey) {
  return hkdf(sha256, x25519PrivateKey, EMPTY, SIGNING_CONTEXT, 32);
}

// ---- AAD / transcript builders (exact field order) --------------------------
function sortIdentities(recips) {
  const sorted = recips.map((r) => ({ ...r })).sort((a, b) =>
    a.profileId !== b.profileId ? (a.profileId < b.profileId ? -1 : 1)
      : a.keyId !== b.keyId ? (a.keyId < b.keyId ? -1 : 1) : 0);
  if (sorted.length < 1 || sorted.length > 2) throw new Error('[DM E2EE V3] Invalid recipient wraps count (must be 1 or 2).');
  for (let i = 0; i < sorted.length; i++) {
    if (!UUID_RE.test(sorted[i].profileId) || !UUID_RE.test(sorted[i].keyId)) throw new Error('[DM E2EE V3] Invalid recipient identity.');
    if (i > 0 && sorted[i - 1].profileId === sorted[i].profileId && sorted[i - 1].keyId === sorted[i].keyId) throw new Error('[DM E2EE V3] Duplicate recipient.');
  }
  return sorted;
}
function sortWraps(wraps) {
  return wraps.map((w) => ({ ...w })).sort((a, b) =>
    a.profile_id !== b.profile_id ? (a.profile_id < b.profile_id ? -1 : 1)
      : a.key_id !== b.key_id ? (a.key_id < b.key_id ? -1 : 1) : 0);
}
function contentAad(ctx) {
  const recipients = sortIdentities(ctx.recipients);
  return jsonBytes([
    'fenrid-dm-e2ee-v3/content', 3, ctx.messageId, ctx.conversationId, ctx.senderId, ctx.senderKeyId,
    ctx.messageType, ctx.replyTo, recipients.map((r) => [r.profileId, r.keyId]), ctx.attachmentManifestDigest,
  ]);
}
function wrapAad(ctx, recipient) {
  return jsonBytes([
    'fenrid-dm-e2ee-v3/mek-wrap', 3, ctx.messageId, ctx.conversationId, ctx.senderId, ctx.senderKeyId,
    recipient.profileId, recipient.keyId,
  ]);
}
function signatureTranscript(input) {
  const wraps = sortWraps(input.recipientWraps);
  return jsonBytes([
    'fenrid-dm-e2ee-v3/signature', 3, input.messageId, input.conversationId, input.senderId, input.senderKeyId,
    input.messageType, input.replyTo, input.contentIv, input.contentCiphertextDigest,
    wraps.map((w) => [w.profile_id, w.key_id, w.ek, w.iv, w.ct]), input.attachmentManifestDigest,
  ]);
}

// ---- encrypt ----------------------------------------------------------------
/**
 * Encrypt a V3 message to 1–2 recipients.
 * @param {string} plaintext
 * @param {Array<{profileId,keyId,publicKey}>} recipients  publicKey = base64 X25519 key
 * @param {object} context  { messageId, conversationId, senderId, senderKeyId, messageType=0, replyTo=null, attachmentManifestDigest=null }
 * @param {Uint8Array} senderX25519PrivateKey
 * @returns {{encryptedPayload:string, encryptedHeaders:object}}
 */
export async function encryptMessageV3(plaintext, recipients, context, senderX25519PrivateKey) {
  const ctx = normalizeContext(context, recipients);
  const sorted = sortIdentities(recipients.map((r) => ({ profileId: r.profileId, keyId: r.keyId })));
  // keep publicKey alongside the sorted identities
  const byKey = new Map(recipients.map((r) => [`${r.profileId}/${r.keyId}`, r]));

  const mek = crypto.getRandomValues(new Uint8Array(32));
  const contentIv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await aesGcmEncrypt(mek, contentIv, contentAad(ctx), utf8(plaintext));

  const wraps = [];
  for (const id of sorted) {
    const r = byKey.get(`${id.profileId}/${id.keyId}`);
    const eph = x25519.utils.randomSecretKey();
    const ephPub = x25519.getPublicKey(eph);
    const shared = x25519.getSharedSecret(eph, fromB64(r.publicKey));
    const wrapKey = hkdf(sha256, shared, EMPTY, WRAP_CONTEXT, 32);
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await aesGcmEncrypt(wrapKey, wrapIv, wrapAad(ctx, id), mek);
    wraps.push({ profile_id: id.profileId, key_id: id.keyId, ek: b64(ephPub), iv: b64(wrapIv), ct: b64(wrapped) });
  }

  const recipientWraps = sortWraps(wraps);
  const contentIvB64 = b64(contentIv);
  const contentCiphertextDigest = sha256Base64Url(ciphertext);
  const transcript = signatureTranscript({ ...ctx, contentIv: contentIvB64, contentCiphertextDigest, recipientWraps });
  const signature = ed25519.sign(transcript, signingSeedFromPrivate(senderX25519PrivateKey));

  return {
    encryptedPayload: b64(ciphertext),
    encryptedHeaders: {
      v: 3, alg: V3_ALGORITHM,
      message_id: ctx.messageId, conversation_id: ctx.conversationId,
      sender_id: ctx.senderId, sender_key_id: ctx.senderKeyId,
      message_type: ctx.messageType, reply_to: ctx.replyTo,
      content_iv: contentIvB64, recipient_wraps: recipientWraps,
      attachment_manifest_digest: ctx.attachmentManifestDigest,
      content_ciphertext_digest: contentCiphertextDigest,
      signature: b64(signature),
    },
  };
}

// ---- decrypt ----------------------------------------------------------------
/**
 * Decrypt + verify a V3 message.
 * @param {object} params
 *   encryptedPayload   base64 ciphertext
 *   encryptedHeaders   the headers object
 *   signingPublicKey   base64 Ed25519 key of the sender (from the key directory)
 *   localKeyId         our own deviceId
 *   localPrivateKey    our X25519 private key (Uint8Array)
 *   outer              { rowId?, conversationId, authorId, clientNonce, messageType, replyTo } — row binding
 * @returns {string} plaintext
 */
export async function decryptMessageV3({ encryptedPayload, encryptedHeaders, signingPublicKey, localKeyId, localPrivateKey, outer }) {
  const h = encryptedHeaders;
  if (!h || h.v !== 3 || h.alg !== V3_ALGORITHM) throw new Error('[DM E2EE V3] Unsupported encrypted message format.');
  if (outer) {
    if (h.conversation_id !== outer.conversationId || h.sender_id !== outer.authorId ||
        h.message_id !== outer.clientNonce || h.message_type !== outer.messageType || h.reply_to !== outer.replyTo) {
      throw new Error('[DM E2EE V3] Outer row binding failed.');
    }
  }
  const ciphertext = fromB64(encryptedPayload);
  if (ciphertext.byteLength < 16) throw new Error('[DM E2EE V3] Invalid message ciphertext.');
  if (sha256Base64Url(ciphertext) !== h.content_ciphertext_digest) throw new Error('[DM E2EE V3] Ciphertext digest mismatch.');

  const ctx = {
    messageId: h.message_id, conversationId: h.conversation_id, senderId: h.sender_id, senderKeyId: h.sender_key_id,
    messageType: h.message_type, replyTo: h.reply_to,
    recipients: h.recipient_wraps.map((w) => ({ profileId: w.profile_id, keyId: w.key_id })),
    attachmentManifestDigest: h.attachment_manifest_digest,
  };

  // verify sender signature
  const transcript = signatureTranscript({
    ...ctx, contentIv: h.content_iv, contentCiphertextDigest: h.content_ciphertext_digest, recipientWraps: h.recipient_wraps,
  });
  const ok = ed25519.verify(fromB64(h.signature), transcript, fromB64(signingPublicKey));
  if (!ok) throw new Error('[DM E2EE V3] Sender signature verification failed.');

  // unwrap the MEK for our device
  const wrap = h.recipient_wraps.find((w) => w.key_id === localKeyId);
  if (!wrap) throw new Error('[DM E2EE V3] No wrapped message key for this local key.');
  const shared = x25519.getSharedSecret(localPrivateKey, fromB64(wrap.ek));
  const wrapKey = hkdf(sha256, shared, EMPTY, WRAP_CONTEXT, 32);
  const mek = await aesGcmDecrypt(wrapKey, fromB64(wrap.iv), wrapAad(ctx, { profileId: wrap.profile_id, keyId: wrap.key_id }), fromB64(wrap.ct));
  if (mek.byteLength !== 32) throw new Error('[DM E2EE V3] Invalid unwrapped message key.');

  const plaintext = await aesGcmDecrypt(mek, fromB64(h.content_iv), contentAad(ctx), ciphertext);
  return new TextDecoder().decode(plaintext);
}

function normalizeContext(context, recipients) {
  const ctx = {
    messageId: context.messageId,
    conversationId: context.conversationId,
    senderId: context.senderId,
    senderKeyId: context.senderKeyId,
    messageType: context.messageType ?? 0,
    replyTo: context.replyTo ?? null,
    recipients: recipients.map((r) => ({ profileId: r.profileId, keyId: r.keyId })),
    attachmentManifestDigest: context.attachmentManifestDigest ?? null,
  };
  if (!ctx.messageId || ctx.messageId.length > 128) throw new Error('[DM E2EE V3] Invalid message ID.');
  if (!SNOWFLAKE_RE.test(ctx.conversationId)) throw new Error('[DM E2EE V3] Invalid conversation ID.');
  if (!UUID_RE.test(ctx.senderId) || !UUID_RE.test(ctx.senderKeyId)) throw new Error('[DM E2EE V3] Invalid sender identity.');
  if (!Number.isInteger(ctx.messageType) || ctx.messageType < 0 || ctx.messageType > 32767) throw new Error('[DM E2EE V3] Invalid message type.');
  if (ctx.replyTo !== null && !SNOWFLAKE_RE.test(ctx.replyTo)) throw new Error('[DM E2EE V3] Invalid reply target.');
  return ctx;
}

// ---- message content envelope ----------------------------------------------
// Fenrid does NOT encrypt raw text; it encrypts a wrapper so custom emoji + link
// embeds survive E2EE. The plaintext inside the ciphertext is:
//   "FENRID_CUSTOM_EMOJI_V1:" + JSON.stringify({v:1, custom_emoji_ids, content, embeds})
const CONTENT_PREFIX = 'FENRID_CUSTOM_EMOJI_V1:';

/** Wrap a plain string into the envelope the app encrypts. */
export function wrapContent(text, { customEmojiIds = [], embeds = [] } = {}) {
  return CONTENT_PREFIX + JSON.stringify({ v: 1, custom_emoji_ids: customEmojiIds, content: String(text ?? ''), embeds });
}

/** Parse the envelope. Returns { content, custom_emoji_ids, embeds } or null if not wrapped. */
export function unwrapContent(plaintext) {
  if (typeof plaintext === 'string' && plaintext.startsWith(CONTENT_PREFIX)) {
    try { return JSON.parse(plaintext.slice(CONTENT_PREFIX.length)); } catch { /* not JSON */ }
  }
  return null;
}

// ============================================================================
// DM attachment encryption — V2 ("aes-256-gcm+x25519-hkdf-sha256")
// Faithful port of the worker's EncryptAttachmentV2.ts + the bundle's manifest
// digest `eL` (verified against fenrid.com 2026-12-29). Each file gets its own
// random 32B key (AES-256-GCM), wrapped per-recipient via ephemeral X25519.
// The signed message's `attachment_manifest_digest` binds the file list.
// ============================================================================
const ATTACH_ALG = 'aes-256-gcm+x25519-hkdf-sha256';
const WRAP_ATTACHMENT_CONTEXT = utf8('fenrid-wrap-attachment-key-v2');
const MANIFEST_LABEL = 'fenrid-dm-e2ee-v3/attachment-manifest';
const DIGEST_RE = /^[A-Za-z0-9_-]{43}$/;

function validateAttachmentContext(ctx) {
  if (!SNOWFLAKE_RE.test(ctx.conversationId) || !ctx.messageId || ctx.messageId.length > 128 ||
      !UUID_RE.test(ctx.attachmentId) || !Number.isInteger(ctx.attachmentIndex) ||
      ctx.attachmentIndex < 0 || ctx.attachmentIndex > 9) {
    throw new Error('[DM attachment V2] Invalid attachment context.');
  }
}
function attachmentContentAad(ctx) {
  validateAttachmentContext(ctx);
  return jsonBytes(['fenrid-dm-e2ee-v3/attachment-content', 2, ctx.conversationId, ctx.messageId, ctx.attachmentId, ctx.attachmentIndex]);
}
function attachmentWrapAad(ctx, recipient) {
  validateAttachmentContext(ctx);
  if (!UUID_RE.test(recipient.profileId) || !UUID_RE.test(recipient.keyId)) throw new Error('[DM attachment V2] Invalid recipient identity.');
  return jsonBytes(['fenrid-dm-e2ee-v3/attachment-key-wrap', 2, ctx.conversationId, ctx.messageId, ctx.attachmentId, ctx.attachmentIndex, recipient.profileId, recipient.keyId]);
}

/**
 * Encrypt one file for 1–2 recipients. Returns the ciphertext bytes and the
 * crypto descriptor WITHOUT storage fields — call finalizeAttachmentCrypto()
 * after you've uploaded ctBytes and know the storage key.
 * @param {Uint8Array} fileBytes
 * @param {Array<{profileId,keyId,publicKey}>} recipients  publicKey = base64 X25519
 * @param {{conversationId,messageId,attachmentId,attachmentIndex}} context
 * @param {{name?,size?,type?,width?,height?}} [metadata]  encrypted into `meta`
 * @returns {Promise<{ctBytes:Uint8Array, crypto:object}>}
 */
export async function encryptAttachmentV2(fileBytes, recipients, context, metadata) {
  if (recipients.length < 1 || recipients.length > 2) throw new Error('[DM attachment V2] Invalid recipient count.');
  const sorted = recipients.map((r) => ({ ...r })).sort((a, b) =>
    a.profileId !== b.profileId ? (a.profileId < b.profileId ? -1 : 1) : a.keyId !== b.keyId ? (a.keyId < b.keyId ? -1 : 1) : 0);
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i].profileId === sorted[i - 1].profileId && sorted[i].keyId === sorted[i - 1].keyId) throw new Error('[DM attachment V2] Duplicate recipient.');
  }
  const fileKey = crypto.getRandomValues(new Uint8Array(32));
  const contentIv = crypto.getRandomValues(new Uint8Array(12));
  const aad = attachmentContentAad(context);
  const ctBytes = await aesGcmEncrypt(fileKey, contentIv, aad, fileBytes.slice());

  const wraps = [];
  for (const r of sorted) {
    const eph = x25519.utils.randomSecretKey();
    const ephPub = x25519.getPublicKey(eph);
    const shared = x25519.getSharedSecret(eph, fromB64(r.publicKey));
    const wrapKey = hkdf(sha256, shared, EMPTY, WRAP_ATTACHMENT_CONTEXT, 32);
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await aesGcmEncrypt(wrapKey, wrapIv, attachmentWrapAad(context, r), fileKey);
    wraps.push({ profile_id: r.profileId, key_id: r.keyId, ek: b64(ephPub), iv: b64(wrapIv), ct: b64(wrapped) });
  }

  let meta;
  if (metadata) {
    const metaIv = crypto.getRandomValues(new Uint8Array(12));
    const metaCt = await aesGcmEncrypt(fileKey, metaIv, aad, jsonBytes(metadata));
    meta = { iv: b64(metaIv), ct: b64(metaCt) };
  }

  return {
    ctBytes,
    crypto: {
      v: 2, alg: ATTACH_ALG,
      conversation_id: context.conversationId, message_id: context.messageId,
      attachment_id: context.attachmentId, attachment_index: context.attachmentIndex,
      iv: b64(contentIv), recipient_wraps: sortWraps(wraps),
      ...(meta ? { meta } : {}),
    },
  };
}

/** Add the storage fields to an attachment crypto descriptor once ctBytes is uploaded. */
export function finalizeAttachmentCrypto(cryptoDescriptor, { storageKey, ctBytes }) {
  if (typeof storageKey !== 'string' || !storageKey.startsWith('attachments/')) throw new Error('[DM attachment V2] Invalid storage key.');
  return {
    ...cryptoDescriptor,
    storage_key: storageKey,
    ciphertext_bytes: ctBytes.byteLength,
    ciphertext_digest: sha256Base64Url(ctBytes),
  };
}

/** Decrypt one attachment. @returns {Promise<{plainBytes:Uint8Array, metadata?:object}>} */
export async function decryptAttachmentV2({ ctBytes, crypto: c, localKeyId, localPrivateKey }) {
  if (!c || c.v !== 2 || c.alg !== ATTACH_ALG) throw new Error('[DM attachment V2] Unsupported attachment format.');
  if (ctBytes.byteLength !== c.ciphertext_bytes || sha256Base64Url(ctBytes) !== c.ciphertext_digest) throw new Error('[DM attachment V2] Ciphertext digest mismatch.');
  const wrap = c.recipient_wraps.find((w) => w.key_id === localKeyId);
  if (!wrap) throw new Error('[DM attachment V2] No wrapped file key for this local key.');
  const ctx = { conversationId: c.conversation_id, messageId: c.message_id, attachmentId: c.attachment_id, attachmentIndex: c.attachment_index };
  const aad = attachmentContentAad(ctx);
  const shared = x25519.getSharedSecret(localPrivateKey, fromB64(wrap.ek));
  const wrapKey = hkdf(sha256, shared, EMPTY, WRAP_ATTACHMENT_CONTEXT, 32);
  const fileKey = await aesGcmDecrypt(wrapKey, fromB64(wrap.iv), attachmentWrapAad(ctx, { profileId: wrap.profile_id, keyId: wrap.key_id }), fromB64(wrap.ct));
  if (fileKey.byteLength !== 32) throw new Error('[DM attachment V2] Invalid file key.');
  const plainBytes = await aesGcmDecrypt(fileKey, fromB64(c.iv), aad, ctBytes);
  let metadata;
  if (c.meta?.iv && c.meta?.ct) {
    const metaPlain = await aesGcmDecrypt(fileKey, fromB64(c.meta.iv), aad, fromB64(c.meta.ct));
    metadata = JSON.parse(new TextDecoder().decode(metaPlain));
  }
  return { plainBytes, metadata };
}

function canonicalAttachmentUrl(url) {
  try {
    const u = new URL(url);
    const p = u.pathname.replace(/^\/+/, '');
    if (!p.startsWith('attachments/') || u.search || u.hash) throw new Error();
    return p;
  } catch { throw new Error('[DM attachment V2] Invalid canonical attachment URL.'); }
}

/**
 * Compute the `attachment_manifest_digest` that binds a file list to the message.
 * @param {Array<{url:string, crypto:object}>} manifest  url=fileUrl, crypto=finalized V2 descriptor
 * @returns {string|null}  base64url sha256, or null for no attachments
 */
export function computeAttachmentManifestDigest(manifest) {
  if (!manifest || manifest.length === 0) return null;
  const entries = manifest.map((item, index) => {
    if (!item || typeof item.url !== 'string') throw new Error('[DM attachment V2] Invalid attachment descriptor.');
    const storageKey = canonicalAttachmentUrl(item.url);
    const c = item.crypto;
    if (!c) throw new Error('[DM attachment V2] Missing attachment crypto metadata.');
    if (c.v !== 2) throw new Error('[DM attachment V2] Unsupported attachment crypto metadata.');
    if (!DIGEST_RE.test(c.ciphertext_digest)) throw new Error('[DM attachment V2] Invalid ciphertext digest.');
    if (c.attachment_index !== index || c.storage_key !== storageKey) throw new Error('[DM attachment V2] Attachment manifest context mismatch.');
    return ['v2', c.attachment_id, c.attachment_index, c.storage_key, c.ciphertext_bytes, c.ciphertext_digest, c.iv,
      c.recipient_wraps.map((w) => [w.profile_id, w.key_id, w.ek, w.iv, w.ct]), c.meta ? [c.meta.iv, c.meta.ct] : null];
  });
  return sha256Base64Url(jsonBytes([MANIFEST_LABEL, 2, entries]));
}

export const _internals = { uuidFromBytes, contentAad, wrapAad, signatureTranscript, signingSeedFromPrivate, V3_ALGORITHM, CONTENT_PREFIX, attachmentContentAad, attachmentWrapAad };
