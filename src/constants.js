// Fenrid gateway + REST constants, reverse-engineered from the live client bundle.
// Everything here was confirmed against fenrid.com's shipped JavaScript on 2026-12-28.

export const GATEWAY_URL = 'wss://gateway.fenrid.com/ws';
export const API_BASE = 'https://fenrid.com';
export const CDN_BASE = 'https://cdn.fenrid.com';
export const GATEWAY_PROTOCOL_REVISION = 2;

// Self-hosted Supabase (GoTrue) — used to refresh the access-token JWT the gateway requires.
// The publishable key is public (shipped in the web client).
export const SUPABASE_URL = 'https://db.fenrid.com';
export const SUPABASE_ANON_KEY = 'sb_publishable_HpmMTmQoZhVn4uRgA57cPC_l1hYmfqO';

// Gateway opcodes (Discord-compatible numbering + Fenrid custom ops >= 100).
export const Opcode = {
  DISPATCH: 0,
  HEARTBEAT: 1,
  IDENTIFY: 2,
  PRESENCE_UPDATE: 3,
  VOICE_STATE_UPDATE: 4,
  RESUME: 6,
  RECONNECT: 7,
  REQUEST_GUILD_MEMBERS: 8,
  INVALID_SESSION: 9,
  HELLO: 10,
  HEARTBEAT_ACK: 11,
  // Fenrid-specific
  SUBSCRIBE: 100,
  UNSUBSCRIBE: 101,
  OBSERVE_PRESENCE: 102,
  CLIENT_EVENT: 103,
  DM_VOICE_STATE_UPDATE: 104,
  REQUEST_CHANNEL_MEMBERS: 105,
  REQUEST_SERVER_STATS: 106,
};

// Close / error codes seen in the client.
export const ErrorCode = {
  AUTHENTICATION_FAILED: 4004,
  INVALID_VERSION: 4012,
  PERMISSION_DENIED: 4050,
  PERMISSION_SERVICE_UNAVAILABLE: 4053,
};

// Raw dispatch event names (the `t` field on op 0 frames).
export const DispatchEvent = {
  READY: 'READY',
  RESUME: 'RESUME',
  MESSAGE_CREATE: 'MESSAGE_CREATE',
  MESSAGE_UPDATE: 'MESSAGE_UPDATE',
  MESSAGE_DELETE: 'MESSAGE_DELETE',
  MESSAGE_DELETE_BULK: 'MESSAGE_DELETE_BULK',
  MESSAGE_REACTION_ADD: 'MESSAGE_REACTION_ADD',
  MESSAGE_REACTION_REMOVE: 'MESSAGE_REACTION_REMOVE',
  MENTION_CREATE: 'MENTION_CREATE',
  TYPING_START: 'TYPING_START',
  PRESENCE_UPDATE: 'PRESENCE_UPDATE',
  CHANNEL_PINS_UPDATE: 'CHANNEL_PINS_UPDATE',
  CHANNEL_LIST_INVALIDATE: 'CHANNEL_LIST_INVALIDATE',
  CHANNEL_UPDATE: 'CHANNEL_UPDATE',
  CHANNEL_DELETE: 'CHANNEL_DELETE',
  CHANNEL_MEMBERS_CHUNK: 'CHANNEL_MEMBERS_CHUNK',
  GUILD_MEMBERS_REFRESH: 'GUILD_MEMBERS_REFRESH',
  GUILD_EMOJIS_UPDATE: 'GUILD_EMOJIS_UPDATE',
  MEMBER_UPDATE: 'MEMBER_UPDATE',
  MEMBER_PROFILE_UPDATE: 'MEMBER_PROFILE_UPDATE',
  MEMBER_ADD: 'MEMBER_ADD',
  MEMBER_REMOVE: 'MEMBER_REMOVE',
  CUSTOM_STATUS_CHANGED: 'CUSTOM_STATUS_CHANGED',
  ROLE_DEFINITIONS_CHANGED: 'ROLE_DEFINITIONS_CHANGED',
  MEMBER_ROLE_STATE_CHANGED: 'MEMBER_ROLE_STATE_CHANGED',
  VOICE_STATE_UPDATE: 'VOICE_STATE_UPDATE',
  // Connection/hydration + topic lifecycle (observed live on 2026-12-29).
  GUILD_CREATE: 'GUILD_CREATE',
  GUILD_DELETE: 'GUILD_DELETE',
  SUBSCRIBED: 'SUBSCRIBED',
  UNSUBSCRIBED: 'UNSUBSCRIBED',
  PRESENCE_DELETE: 'PRESENCE_DELETE',
  READ_STATE_UPDATE: 'READ_STATE_UPDATE',
  SERVER_LIST_UPDATE: 'SERVER_LIST_UPDATE',
};

// Raw dispatch name -> friendly camelCase event (discord.js style) emitted by Client.
export const EVENT_NAME_MAP = {
  READY: 'ready',
  RESUME: 'resumed',
  MESSAGE_CREATE: 'messageCreate',
  MESSAGE_UPDATE: 'messageUpdate',
  MESSAGE_DELETE: 'messageDelete',
  MESSAGE_DELETE_BULK: 'messageDeleteBulk',
  MESSAGE_REACTION_ADD: 'reactionAdd',
  MESSAGE_REACTION_REMOVE: 'reactionRemove',
  MENTION_CREATE: 'mentionCreate',
  TYPING_START: 'typingStart',
  PRESENCE_UPDATE: 'presenceUpdate',
  CHANNEL_PINS_UPDATE: 'channelPinsUpdate',
  CHANNEL_LIST_INVALIDATE: 'channelListInvalidate',
  CHANNEL_UPDATE: 'channelUpdate',
  CHANNEL_DELETE: 'channelDelete',
  CHANNEL_MEMBERS_CHUNK: 'channelMembersChunk',
  GUILD_MEMBERS_REFRESH: 'guildMembersRefresh',
  GUILD_EMOJIS_UPDATE: 'guildEmojisUpdate',
  MEMBER_UPDATE: 'memberUpdate',
  MEMBER_PROFILE_UPDATE: 'memberProfileUpdate',
  MEMBER_ADD: 'memberAdd',
  MEMBER_REMOVE: 'memberRemove',
  CUSTOM_STATUS_CHANGED: 'customStatusChanged',
  ROLE_DEFINITIONS_CHANGED: 'roleDefinitionsChanged',
  MEMBER_ROLE_STATE_CHANGED: 'memberRoleStateChanged',
  VOICE_STATE_UPDATE: 'voiceStateUpdate',
  GUILD_CREATE: 'guildCreate',
  GUILD_DELETE: 'guildDelete',
  SUBSCRIBED: 'subscribed',
  UNSUBSCRIBED: 'unsubscribed',
  PRESENCE_DELETE: 'presenceDelete',
  READ_STATE_UPDATE: 'readStateUpdate',
  SERVER_LIST_UPDATE: 'serverListUpdate',
};

// Channel types (confirmed enum: {TEXT:0, VOICE:2, CATEGORY:4}).
export const ChannelType = {
  TEXT: 0,
  VOICE: 2,
  CATEGORY: 4,
};

// Message types (observed on the message object's `type` field; Discord-compatible numbering).
// 0 = normal, 6 = "pinned a message" system notice, 19 = reply. Others likely mirror Discord.
export const MessageType = {
  DEFAULT: 0,
  PIN_NOTIFICATION: 6,
  REPLY: 19,
};

// Presence statuses accepted by PATCH /api/users/me/status.
export const Status = {
  ONLINE: 'online',
  IDLE: 'idle',
  DND: 'dnd',
  INVISIBLE: 'invisible',
  OFFLINE: 'offline',
};

// Reconnect/resume backoff schedules observed in the client (milliseconds).
export const RECONNECT_BACKOFF_MS = [2000, 4000, 8000, 16000, 30000];
export const RESUME_BACKOFF_MS = [2000, 5000];
export const MAX_RESUME_ATTEMPTS = 3;

// Topic builders for SUBSCRIBE (op 100).
export const Topic = {
  guild: (serverId) => `guild:${serverId}`,
  channel: (channelId) => `channel:${channelId}`,
  dm: (conversationId) => `dm:${conversationId}`,
};
