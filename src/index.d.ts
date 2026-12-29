// Type declarations for fenrid-bot. Hand-authored; the runtime is plain ESM JS.

export type Snowflake = string;
export type UUID = string;
export type Json = any;

// ---- E2EE shapes ------------------------------------------------------------
export interface Recipient { profileId: UUID; keyId: UUID; publicKey: string; }
export interface AccountKey {
  scheme: string;
  deviceId: UUID;
  privateKey: Uint8Array;
  publicKey: string;
  signingPublicKey: string;
  userId?: UUID;
  verified?: boolean;
}
export interface RecipientWrap { profile_id: UUID; key_id: UUID; ek: string; iv: string; ct: string; }
export interface EncryptedHeaders {
  v: 3; alg: string;
  message_id: string; conversation_id: string;
  sender_id: string; sender_key_id: string;
  message_type: number; reply_to: string | null;
  content_iv: string; recipient_wraps: RecipientWrap[];
  attachment_manifest_digest: string | null;
  content_ciphertext_digest: string; signature: string;
}
export interface AttachmentCrypto {
  v: 2; alg: string;
  conversation_id: string; message_id: string;
  attachment_id: UUID; attachment_index: number;
  iv: string; recipient_wraps: RecipientWrap[];
  meta?: { iv: string; ct: string };
  storage_key?: string; ciphertext_bytes?: number; ciphertext_digest?: string;
}
export interface MessageContext {
  messageId: string; conversationId: string; senderId: UUID; senderKeyId: UUID;
  messageType?: number; replyTo?: string | null; attachmentManifestDigest?: string | null;
}
export interface AttachmentContext {
  conversationId: string; messageId: string; attachmentId: UUID; attachmentIndex: number;
}
export interface AttachmentMetadata { name?: string; size?: number; type?: string; width?: number; height?: number; }

// ---- constants --------------------------------------------------------------
export const GATEWAY_URL: string;
export const API_BASE: string;
export const CDN_BASE: string;
export const SUPABASE_URL: string;
export const SUPABASE_ANON_KEY: string;
export const GATEWAY_PROTOCOL_REVISION: number;
export const Opcode: Readonly<Record<string, number>>;
export const ErrorCode: Readonly<Record<string, number>>;
export const DispatchEvent: Readonly<Record<string, string>>;
export const EVENT_NAME_MAP: Readonly<Record<string, string>>;
export const ChannelType: { readonly TEXT: 0; readonly VOICE: 2; readonly CATEGORY: 4 };
export const MessageType: Readonly<Record<string, number>>;
export const Status: Readonly<Record<string, string>>;
export const RECONNECT_BACKOFF_MS: number[];
export const RESUME_BACKOFF_MS: number[];
export const MAX_RESUME_ATTEMPTS: number;
export const Topic: {
  guild(serverId: Snowflake): string;
  channel(channelId: Snowflake): string;
  dm(conversationId: Snowflake): string;
};

// ---- dm.js crypto -----------------------------------------------------------
export function deriveAccountKey(passphrase: string, userId: UUID): AccountKey;
export function encryptMessageV3(
  plaintext: string, recipients: Recipient[], context: MessageContext, senderX25519PrivateKey: Uint8Array,
): Promise<{ encryptedPayload: string; encryptedHeaders: EncryptedHeaders }>;
export function decryptMessageV3(params: {
  encryptedPayload: string; encryptedHeaders: EncryptedHeaders; signingPublicKey: string;
  localKeyId: UUID; localPrivateKey: Uint8Array;
  outer?: { rowId?: Snowflake; conversationId: string; authorId: UUID; clientNonce: string; messageType: number; replyTo: string | null } | null;
}): Promise<string>;
export function wrapContent(text: string, opts?: { customEmojiIds?: string[]; embeds?: Json[] }): string;
export function unwrapContent(plaintext: string): { v: number; content: string; custom_emoji_ids: string[]; embeds: Json[] } | null;
export function encryptAttachmentV2(
  fileBytes: Uint8Array, recipients: Recipient[], context: AttachmentContext, metadata?: AttachmentMetadata,
): Promise<{ ctBytes: Uint8Array; crypto: AttachmentCrypto }>;
export function finalizeAttachmentCrypto(crypto: AttachmentCrypto, opts: { storageKey: string; ctBytes: Uint8Array }): AttachmentCrypto;
export function decryptAttachmentV2(params: {
  ctBytes: Uint8Array; crypto: AttachmentCrypto; localKeyId: UUID; localPrivateKey: Uint8Array;
}): Promise<{ plainBytes: Uint8Array; metadata?: AttachmentMetadata }>;
export function computeAttachmentManifestDigest(manifest: { url: string; crypto: AttachmentCrypto }[]): string | null;

// ---- rest.js auth helpers ---------------------------------------------------
export interface SupabaseSession { access_token: string; refresh_token: string | null; expires_at: number | null; }
export function parseSupabaseSession(cookie: string): SupabaseSession | null;
export function parseSupabaseToken(cookie: string): string | null;
export function refreshSupabaseToken(opts: {
  refreshToken: string; url?: string; apiKey?: string; fetchImpl?: typeof fetch;
}): Promise<{ access_token: string; refresh_token: string; expires_at: number }>;
export function newNonce(): string;

export class RestError extends Error {
  status: number;
  body: Json;
  constructor(message: string, status: number, body: Json);
}

// ---- RestClient -------------------------------------------------------------
export interface RestClientOptions {
  cookie: string; baseUrl?: string; userAgent?: string; maxRetries?: number;
  onRateLimit?: (info: { path: string; waitMs: number; attempt: number }) => void;
}
export interface StagedAsset { uploadKey: string; fileName: string; fileSize: number; contentType: string; }
export type AssetKind = 'profile_avatar' | 'profile_banner' | 'member_avatar' | 'member_banner' | 'server_icon' | 'server_banner' | 'server_invite_background';

export class RestClient {
  cookie: string; baseUrl: string; userAgent: string; maxRetries: number;
  constructor(opts: RestClientOptions);
  request(method: string, path: string, opts?: { body?: Json; query?: Record<string, Json>; raw?: boolean }): Promise<Json>;
  get(path: string, opts?: Json): Promise<Json>;
  post(path: string, opts?: Json): Promise<Json>;
  patch(path: string, opts?: Json): Promise<Json>;
  put(path: string, opts?: Json): Promise<Json>;
  delete(path: string, opts?: Json): Promise<Json>;

  bootstrap(): Promise<Json>;
  me(): Promise<Json>;

  sendMessage(channelId: Snowflake, content: string, opts?: { attachments?: Json[]; replyToId?: Snowflake; replyMentionAuthorId?: UUID; clientNonce?: string }): Promise<Json>;
  editMessage(messageId: Snowflake, content: string): Promise<Json>;
  deleteMessage(messageId: Snowflake): Promise<Json>;
  fetchMessages(channelId: Snowflake, opts?: { limit?: number; afterId?: Snowflake; afterUpdatedAt?: string; recovery?: number }): Promise<Json>;

  addReaction(channelId: Snowflake, messageId: Snowflake, emoji: string): Promise<Json>;
  removeOwnReaction(channelId: Snowflake, messageId: Snowflake, emoji: string): Promise<Json>;
  removeUserReaction(channelId: Snowflake, messageId: Snowflake, emoji: string, userId: UUID): Promise<Json>;
  fetchReactions(channelId: Snowflake, messageIds: Snowflake | Snowflake[]): Promise<Json>;

  fetchPins(channelId: Snowflake): Promise<Json>;
  pinMessage(channelId: Snowflake, messageId: Snowflake): Promise<Json>;
  unpinMessage(channelId: Snowflake, messageId: Snowflake): Promise<Json>;
  markChannelRead(channelId: Snowflake): Promise<Json>;
  markServerRead(serverId: Snowflake): Promise<Json>;

  createChannel(serverId: Snowflake, opts: { name: string; type?: number; parentId?: Snowflake | null }): Promise<Json>;
  getChannel(channelId: Snowflake): Promise<Json>;
  editChannel(channelId: Snowflake, patch: Json): Promise<Json>;
  deleteChannel(channelId: Snowflake): Promise<Json>;
  listChannels(serverId: Snowflake): Promise<Json>;
  getChannelOverwrites(channelId: Snowflake): Promise<Json>;
  setChannelOverwrite(channelId: Snowflake, targetType: 'role' | 'member', targetId: Snowflake, opts?: { allow?: string; deny?: string }): Promise<Json>;
  deleteChannelOverwrite(channelId: Snowflake, targetType: 'role' | 'member', targetId: Snowflake): Promise<Json>;

  editServer(serverId: Snowflake, patch: Json): Promise<Json>;
  deleteServer(serverId: Snowflake): Promise<Json>;
  leaveServer(serverId: Snowflake): Promise<Json>;
  getAuditLogs(serverId: Snowflake, query?: Json): Promise<Json>;

  getMember(serverId: Snowflake, userId: UUID): Promise<Json>;
  editMember(serverId: Snowflake, userId: UUID, patch: Json): Promise<Json>;
  setNickname(serverId: Snowflake, userId: UUID, nick: string): Promise<Json>;
  timeoutMember(serverId: Snowflake, userId: UUID, opts?: { untilISO?: string; seconds?: number; reason?: string }): Promise<Json>;
  kickMember(serverId: Snowflake, userId: UUID, reason?: string): Promise<Json>;
  listBans(serverId: Snowflake): Promise<Json>;
  banMember(serverId: Snowflake, profileId: UUID, opts?: { reason?: string; deleteMessageSeconds?: number }): Promise<Json>;
  unbanMember(serverId: Snowflake, userId: UUID): Promise<Json>;

  listRoles(serverId: Snowflake): Promise<Json>;
  createRole(serverId: Snowflake, opts?: Json): Promise<Json>;
  editRole(serverId: Snowflake, roleId: Snowflake, patch: Json): Promise<Json>;
  deleteRole(serverId: Snowflake, roleId: Snowflake): Promise<Json>;
  addMemberRole(serverId: Snowflake, userId: UUID, roleId: Snowflake): Promise<Json>;
  removeMemberRole(serverId: Snowflake, userId: UUID, roleId: Snowflake): Promise<Json>;

  listInvites(serverId: Snowflake): Promise<Json>;
  createInvite(serverId: Snowflake, opts?: { maxAgeSeconds?: number; maxUses?: number; forceNew?: boolean }): Promise<Json>;
  deleteInvite(serverId: Snowflake, code: string): Promise<Json>;
  joinInvite(code: string): Promise<Json>;

  listEmojis(serverId: Snowflake): Promise<Json>;
  editEmoji(serverId: Snowflake, emojiId: Snowflake, patch: Json): Promise<Json>;
  deleteEmoji(serverId: Snowflake, emojiId: Snowflake): Promise<Json>;
  createEmoji(serverId: Snowflake, opts: { name: string; bytes: Uint8Array; fileName?: string; contentType?: string }): Promise<Json>;

  // uploads & assets
  createAssetUploadSession(kind: AssetKind, opts: { fileName: string; fileSize: number; contentType: string }): Promise<Json>;
  cancelAssetUploadSession(uploadKey: string): Promise<Json | undefined>;
  stageAsset(file: { bytes: Uint8Array; fileName: string; contentType?: string }, kind: AssetKind): Promise<StagedAsset>;
  setAvatar(userId: UUID, opts: { bytes: Uint8Array; fileName?: string; contentType?: string; crop?: Json }): Promise<Json>;
  setBanner(userId: UUID, opts: { bytes: Uint8Array; fileName?: string; contentType?: string; crop?: Json }): Promise<Json>;
  removeAvatar(userId: UUID): Promise<Json>;
  removeBanner(userId: UUID): Promise<Json>;
  uploadChatAttachment(opts: { bytes: Uint8Array; fileName: string; contentType?: string; channelId: Snowflake; serverId?: Snowflake; messageId?: Snowflake }): Promise<Json>;
  signAttachmentUrl(url: string): Promise<string>;
  getAttachmentContent(urlOrKey: string): Promise<Uint8Array>;

  // DMs + E2EE
  openDM(targetUserId: UUID): Promise<{ conversationId: Snowflake; isNew: boolean; kind: string }>;
  listDMs(): Promise<Json>;
  fetchDMMessages(conversationId: Snowflake, opts?: { limit?: number; afterId?: Snowflake; afterUpdatedAt?: string; recovery?: number }): Promise<Json>;
  sendDM(conversationId: Snowflake, body: Json): Promise<Json>;
  getDeviceDirectory(opts?: { userId?: UUID; conversationId?: Snowflake }): Promise<Json>;
  registerDevice(key: AccountKey): Promise<Json>;
  publishE2eeKey(opts: { keyId: UUID; publicKey: string; signingPublicKey: string; mode?: string }): Promise<Json>;
  getKeyHistory(): Promise<Json>;
}

// ---- GatewayClient ----------------------------------------------------------
export interface GatewayClientOptions {
  token: string;
  refreshToken?: () => Promise<string> | string;
  url?: string;
  clientBuild?: string;
  WebSocketImpl?: unknown;
}
export class GatewayClient {
  constructor(opts: GatewayClientOptions);
  connect(): void;
  disconnect(): void;
  subscribe(topic: string): void;
  unsubscribe(topic: string): void;
  send(obj: Json): void;
  on(event: string, listener: (...args: Json[]) => void): this;
  once(event: string, listener: (...args: Json[]) => void): this;
  off(event: string, listener: (...args: Json[]) => void): this;
}

// ---- Client -----------------------------------------------------------------
export interface ClientOptions {
  cookie: string;
  token?: string;
  autoSubscribe?: boolean;
  proactiveRefresh?: boolean;
  maxRetries?: number;
  WebSocketImpl?: unknown;
}
export interface ClientUser { id: UUID; publicId: string; roleIds: string[]; }
export interface FileInput { path?: string; bytes?: Uint8Array; name?: string; type?: string; width?: number; height?: number; }

export interface ClientEvents {
  ready: [];
  resumed: [];
  debug: [string];
  error: [Error];
  disconnect: [number];
  raw: [Json];
  dispatch: [string, Json, string?];
  messageCreate: [Json, string?];
  messageUpdate: [Json, string?];
  messageDelete: [Json, string?];
  reactionAdd: [Json, string?];
  reactionRemove: [Json, string?];
  typingStart: [Json, string?];
  presenceUpdate: [Json, string?];
  [event: string]: Json[];
}

export class Client {
  constructor(opts: ClientOptions);
  readonly rest: RestClient;
  gateway: GatewayClient | null;
  token: string;
  user: ClientUser | null;
  servers: Map<Snowflake, Json>;
  channels: Map<Snowflake, Json>;
  ready: boolean;
  e2ee: (AccountKey & { userId: UUID; verified?: boolean }) | null;
  autoSubscribe: boolean;
  proactiveRefresh: boolean;

  login(): Promise<this>;
  destroy(): void;
  subscribe(topic: string): this;
  /** Fetch a channel's member list (op 105; access members + presence_status, not voice occupants). Needs both ids. */
  requestChannelMembers(guildId: Snowflake, channelId: Snowflake, opts?: { timeoutMs?: number; maxChunks?: number }): Promise<Json[]>;
  /** The server's owner user id, read from the member-profile endpoint and cached (bootstrap stubs omit it). */
  getServerOwnerId(guildId: Snowflake): Promise<string | null>;
  /** A member's effective permissions in a server, from the member-profile endpoint. */
  getMemberPermissions(guildId: Snowflake, userId: Snowflake): Promise<{ ownerId: string | null; isOwner: boolean; canManageRoles: boolean; canKick: boolean; canBan: boolean; canTimeout: boolean } | null>;
  /** Open (or reuse) a DM with a user and send them an E2EE message. Requires unlockE2EE() first. */
  dmUser(userId: Snowflake, text: string, opts?: Json): Promise<Json>;

  sendMessage(channelId: Snowflake, content: string, opts?: Json): Promise<Json>;
  reply(message: Json, content: string, opts?: { mention?: boolean } & Json): Promise<Json>;
  editMessage(messageId: Snowflake, content: string): Promise<Json>;
  deleteMessage(messageId: Snowflake): Promise<Json>;
  fetchMessages(channelId: Snowflake, opts?: Json): Promise<Json>;
  react(message: Json, emoji: string): Promise<Json>;
  unreact(message: Json, emoji: string): Promise<Json>;
  setStatus(status: string): Promise<Json>;
  setCustomStatus(opts: Json): Promise<Json>;

  setAvatar(file: string | FileInput, opts?: { crop?: Json }): Promise<Json>;
  setBanner(file: string | FileInput, opts?: { crop?: Json }): Promise<Json>;

  unlockE2EE(passphrase: string, opts?: { userId?: UUID; register?: boolean; mode?: string }): Promise<Omit<AccountKey, 'privateKey'>>;
  resolvePeer(conversationId: Snowflake): Promise<UUID | null>;
  sendDM(conversationId: Snowflake, text: string, opts?: {
    recipientUserId?: UUID; replyToId?: Snowflake; replyMentionAuthorId?: UUID; recipients?: Recipient[]; files?: FileInput[];
  }): Promise<Json>;
  sendSelfNote(text: string, conversationId?: Snowflake): Promise<Json>;
  decryptDM(row: Json, opts?: { raw?: boolean }): Promise<string | null>;
  decryptDMAttachment(attachment: Json): Promise<{ bytes: Uint8Array; metadata?: AttachmentMetadata }>;

  on<E extends keyof ClientEvents>(event: E, listener: (...args: ClientEvents[E]) => void): this;
  once<E extends keyof ClientEvents>(event: E, listener: (...args: ClientEvents[E]) => void): this;
  off<E extends keyof ClientEvents>(event: E, listener: (...args: ClientEvents[E]) => void): this;
  emit<E extends keyof ClientEvents>(event: E, ...args: ClientEvents[E]): boolean;
}
