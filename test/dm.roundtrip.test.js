// Round-trip test for the V3 E2EE DM crypto. No network — pure crypto.
//   node test/dm.roundtrip.test.js
import assert from 'node:assert/strict';
import { deriveAccountKey, encryptMessageV3, decryptMessageV3, wrapContent, unwrapContent,
  encryptAttachmentV2, finalizeAttachmentCrypto, decryptAttachmentV2, computeAttachmentManifestDigest } from '../src/dm.js';
import { randomUUID } from 'node:crypto';

const CONV = '131155251423091412'; // snowflake-shaped conversation id
let pass = 0;
const ok = (name) => { console.log('  \u2713', name); pass++; };

console.log('Deriving account keys (PBKDF2 x2, ~1s)...');
const alice = deriveAccountKey('alice-correct-horse-battery', 'a1c542b5-7b39-4dd7-abde-f6b07ee03706');
const bob   = deriveAccountKey('bob-trombone-sunset-42',       'b2c542b5-7b39-4dd7-abde-f6b07ee03707');

// deviceId is UUID-shaped and derivation is deterministic
assert.match(alice.deviceId, /^[0-9a-f-]{36}$/);
assert.deepEqual(deriveAccountKey('alice-correct-horse-battery', 'a1c542b5-7b39-4dd7-abde-f6b07ee03706').deviceId, alice.deviceId);
ok('deriveAccountKey is deterministic & yields a UUID deviceId');

const aliceId = 'a1c542b5-7b39-4dd7-abde-f6b07ee03706';
const bobId   = 'b2c542b5-7b39-4dd7-abde-f6b07ee03707';

const recipients = [
  { profileId: aliceId, keyId: alice.deviceId, publicKey: alice.publicKey },
  { profileId: bobId,   keyId: bob.deviceId,   publicKey: bob.publicKey },
];

// --- Alice -> [Alice, Bob] ---------------------------------------------------
const plaintext = 'hello bob \u2014 this is end-to-end encrypted \uD83D\uDD12';
const { encryptedPayload, encryptedHeaders } = await encryptMessageV3(
  plaintext, recipients,
  { messageId: 'nonce-abc123', conversationId: CONV, senderId: aliceId, senderKeyId: alice.deviceId },
  alice.privateKey,
);

assert.equal(encryptedHeaders.v, 3);
assert.equal(encryptedHeaders.alg, 'aes-256-gcm+x25519-hkdf-sha256+ed25519');
assert.equal(encryptedHeaders.recipient_wraps.length, 2);
ok('encrypt produces a v3 header with 2 recipient wraps');

// Bob decrypts with his private key + Alice's signing key
const bobPlain = await decryptMessageV3({
  encryptedPayload, encryptedHeaders, signingPublicKey: alice.signingPublicKey,
  localKeyId: bob.deviceId, localPrivateKey: bob.privateKey, outer: null,
});
assert.equal(bobPlain, plaintext);
ok('Bob decrypts Alice\u2019s message');

// Alice decrypts her own copy
const alicePlain = await decryptMessageV3({
  encryptedPayload, encryptedHeaders, signingPublicKey: alice.signingPublicKey,
  localKeyId: alice.deviceId, localPrivateKey: alice.privateKey, outer: null,
});
assert.equal(alicePlain, plaintext);
ok('Alice decrypts her own sent copy');

// --- self-note (1 recipient) -------------------------------------------------
const note = await encryptMessageV3('a private note to myself',
  [{ profileId: aliceId, keyId: alice.deviceId, publicKey: alice.publicKey }],
  { messageId: 'nonce-note1', conversationId: CONV, senderId: aliceId, senderKeyId: alice.deviceId },
  alice.privateKey);
assert.equal(note.encryptedHeaders.recipient_wraps.length, 1);
const noteBack = await decryptMessageV3({ ...note, signingPublicKey: alice.signingPublicKey, localKeyId: alice.deviceId, localPrivateKey: alice.privateKey, outer: null });
assert.equal(noteBack, 'a private note to myself');
ok('self-note (single recipient) round-trips');

// --- tamper detection --------------------------------------------------------
await assert.rejects(async () => {
  const bad = Buffer.from(encryptedPayload, 'base64'); bad[0] ^= 0xff;
  await decryptMessageV3({ encryptedPayload: bad.toString('base64'), encryptedHeaders, signingPublicKey: alice.signingPublicKey, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey, outer: null });
}, /digest mismatch|signature|Invalid/);
ok('tampered ciphertext is rejected');

// wrong signing key => signature verification fails
await assert.rejects(async () => {
  await decryptMessageV3({ encryptedPayload, encryptedHeaders, signingPublicKey: bob.signingPublicKey, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey, outer: null });
}, /signature/);
ok('wrong sender signing key is rejected');

// outer row binding: mismatched clientNonce fails
await assert.rejects(async () => {
  await decryptMessageV3({ encryptedPayload, encryptedHeaders, signingPublicKey: alice.signingPublicKey, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey,
    outer: { conversationId: CONV, authorId: aliceId, clientNonce: 'nonce-WRONG', messageType: 0, replyTo: null } });
}, /row binding/);
ok('outer row binding rejects a mismatched nonce');

// --- content envelope (FENRID_CUSTOM_EMOJI_V1) -------------------------------
const wrapped = wrapContent('hello world');
assert.equal(wrapped, 'FENRID_CUSTOM_EMOJI_V1:{"v":1,"custom_emoji_ids":[],"content":"hello world","embeds":[]}');
assert.equal(unwrapContent(wrapped).content, 'hello world');
assert.equal(unwrapContent('plain text, no envelope'), null);
ok('content envelope wrap/unwrap matches the app format');

// --- attachment V2 (encrypt file -> upload -> manifest -> decrypt) ----------
const fileBytes = new Uint8Array(1024);
for (let i = 0; i < fileBytes.length; i++) fileBytes[i] = (i * 7 + 13) & 0xff; // deterministic pseudo-content
const attCtx = { conversationId: CONV, messageId: 'nonce-file1', attachmentId: randomUUID(), attachmentIndex: 0 };
const att = await encryptAttachmentV2(fileBytes, recipients, attCtx, { name: 'cat.png', size: fileBytes.length, type: 'image/png', width: 32, height: 32 });
assert.equal(att.crypto.v, 2);
assert.equal(att.crypto.recipient_wraps.length, 2);
assert.ok(att.ctBytes.byteLength >= fileBytes.length + 16); // GCM tag
ok('encryptAttachmentV2 wraps a file key for 2 recipients');

// Simulate the upload assigning a storage key, then finalize + build the manifest.
const storageKey = `attachments/dm/${CONV}/${randomUUID()}.bin`;
const fileUrl = `https://cdn.fenrid.com/${storageKey}`;
const finalized = finalizeAttachmentCrypto(att.crypto, { storageKey, ctBytes: att.ctBytes });
assert.match(finalized.ciphertext_digest, /^[A-Za-z0-9_-]{43}$/);
assert.equal(finalized.ciphertext_bytes, att.ctBytes.byteLength);

// Bob downloads the ciphertext and decrypts, recovering bytes + metadata.
const bobFile = await decryptAttachmentV2({ ctBytes: att.ctBytes, crypto: finalized, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey });
assert.deepEqual(bobFile.plainBytes, fileBytes);
assert.equal(bobFile.metadata.name, 'cat.png');
assert.equal(bobFile.metadata.width, 32);
ok('Bob decrypts the attachment bytes + metadata');

// Manifest digest is deterministic and a base64url sha256.
const manifest = [{ url: fileUrl, crypto: finalized }];
const digest = computeAttachmentManifestDigest(manifest);
assert.match(digest, /^[A-Za-z0-9_-]{43}$/);
assert.equal(digest, computeAttachmentManifestDigest(manifest));
assert.equal(computeAttachmentManifestDigest([]), null);
ok('attachment manifest digest is deterministic');

// Manifest binding: wrong index / wrong url is rejected.
assert.throws(() => computeAttachmentManifestDigest([{ url: fileUrl, crypto: { ...finalized, attachment_index: 5 } }]), /context mismatch/);
assert.throws(() => computeAttachmentManifestDigest([{ url: 'https://cdn.fenrid.com/attachments/other.bin', crypto: finalized }]), /context mismatch/);
ok('manifest digest rejects index/url mismatch');

// A message bound to the attachment manifest round-trips (digest in the signed transcript).
const msgWithFiles = await encryptMessageV3(wrapContent('photo attached'), recipients,
  { messageId: 'nonce-file1', conversationId: CONV, senderId: aliceId, senderKeyId: alice.deviceId, attachmentManifestDigest: digest },
  alice.privateKey);
assert.equal(msgWithFiles.encryptedHeaders.attachment_manifest_digest, digest);
const back = await decryptMessageV3({ ...msgWithFiles, signingPublicKey: alice.signingPublicKey, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey, outer: null });
assert.equal(unwrapContent(back).content, 'photo attached');
ok('message carrying the manifest digest round-trips');

// Tampered attachment ciphertext is rejected.
await assert.rejects(async () => {
  const bad = att.ctBytes.slice(); bad[0] ^= 0xff;
  await decryptAttachmentV2({ ctBytes: bad, crypto: finalized, localKeyId: bob.deviceId, localPrivateKey: bob.privateKey });
}, /digest mismatch|Invalid|operation/);
ok('tampered attachment ciphertext is rejected');

console.log(`\nAll ${pass} DM crypto checks passed.`);
