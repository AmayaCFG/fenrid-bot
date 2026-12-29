// Fenrid realtime gateway client (wss://gateway.fenrid.com/ws).
// Implements the reverse-engineered protocol revision 2: JSON {op,d,s,t} frames,
// HELLO -> IDENTIFY/RESUME handshake, heartbeat + zombie detection, sequence tracking,
// resume with backoff, and topic SUBSCRIBE. Authenticates with the Supabase JWT.

import { EventEmitter } from 'node:events';
import {
  GATEWAY_URL, GATEWAY_PROTOCOL_REVISION, Opcode, ErrorCode, DispatchEvent,
  RECONNECT_BACKOFF_MS, RESUME_BACKOFF_MS, MAX_RESUME_ATTEMPTS,
} from './constants.js';

function resolveWebSocket(injected) {
  if (injected) return injected;
  if (typeof globalThis.WebSocket === 'function') return globalThis.WebSocket;
  throw new Error(
    'No WebSocket implementation. Use Node 22+ (global WebSocket), or `npm i ws` and pass ' +
    '`WebSocketImpl: (await import("ws")).default` in the gateway options.'
  );
}

export class GatewayClient extends EventEmitter {
  /**
   * @param {object} opts
   * @param {string} opts.token            Supabase access token (JWT) for IDENTIFY.
   * @param {() => Promise<string>|string} [opts.refreshToken] Called on auth failure to obtain a fresh token.
   * @param {string} [opts.url]
   * @param {string} [opts.clientBuild]    Sent as client_build; read the live value from the bundle if the server validates it.
   * @param {Function} [opts.WebSocketImpl]
   */
  constructor({ token, refreshToken, url = GATEWAY_URL, clientBuild = 'fenrid-bot', WebSocketImpl } = {}) {
    super();
    if (!token) throw new Error('GatewayClient requires a `token` (Supabase access token).');
    this.token = token;
    this.refreshToken = refreshToken;
    this.url = url;
    this.clientBuild = clientBuild;
    this.WebSocket = resolveWebSocket(WebSocketImpl);

    this.ws = null;
    this.sessionId = null;
    this.lastSequence = null;
    this.heartbeatIntervalMs = null;
    this.heartbeatTimer = null;
    this.zombieTimer = null;
    this.lastAckAt = 0;
    this.reconnectAttempt = 0;
    this.resumeAttempt = 0;
    this.authRefreshed = false;
    this.manualClose = false;
    this.desiredTopics = new Set();
    this.confirmedTopics = new Set();
    this._nonce = 0;
  }

  // ---- lifecycle ------------------------------------------------------------
  connect() {
    this.manualClose = false;
    this._open();
    return this;
  }

  _open() {
    this._clearTimers();
    const ws = new this.WebSocket(this.url);
    this.ws = ws;
    ws.addEventListener('open', () => this.emit('debug', 'socket open'));
    ws.addEventListener('message', (e) => this._onMessage(typeof e.data === 'string' ? e.data : e.data?.toString?.() ?? ''));
    ws.addEventListener('error', (e) => this.emit('error', e?.error || new Error('gateway socket error')));
    ws.addEventListener('close', (e) => this._onClose(e?.code, e?.reason));
  }

  disconnect() {
    this.manualClose = true;
    this._clearTimers();
    this.sessionId = null;
    this.lastSequence = null;
    this.confirmedTopics.clear();
    try { this.ws?.close(); } catch { /* ignore */ }
    this.ws = null;
  }

  send(obj) {
    if (this.ws && this.ws.readyState === 1) this.ws.send(JSON.stringify(obj));
  }

  // ---- incoming -------------------------------------------------------------
  _onMessage(raw) {
    let f;
    try { f = JSON.parse(raw); } catch { return; }
    this.emit('raw', f);

    switch (f.op) {
      case Opcode.HELLO: {
        const d = f.d || {};
        if (typeof d.heartbeat_interval !== 'number' || d.protocol_revision !== GATEWAY_PROTOCOL_REVISION) {
          this.emit('debug', 'version mismatch in HELLO');
          this._reconnect();
          return;
        }
        this.heartbeatIntervalMs = d.heartbeat_interval;
        this.lastAckAt = Date.now();
        this._identifyOrResume();
        this._startHeartbeat();
        return;
      }
      case Opcode.HEARTBEAT_ACK:
        this.lastAckAt = Date.now();
        return;
      case Opcode.RECONNECT:
        this.emit('debug', 'server requested RECONNECT');
        this._reconnect();
        return;
      case Opcode.INVALID_SESSION:
        this._handleInvalidSession(f.d === true);
        return;
      case Opcode.DISPATCH:
        this._onDispatch(f);
        return;
      default:
        this.emit('debug', `unhandled op ${f.op}`);
    }
  }

  _identifyOrResume() {
    if (this.sessionId && this.lastSequence !== null) {
      this.send({ op: Opcode.RESUME, d: {
        token: this.token, session_id: this.sessionId, seq: this.lastSequence,
        protocol_revision: GATEWAY_PROTOCOL_REVISION, client_build: this.clientBuild,
      }});
    } else {
      this.send({ op: Opcode.IDENTIFY, d: {
        token: this.token,
        protocol_revision: GATEWAY_PROTOCOL_REVISION, client_build: this.clientBuild,
      }});
    }
  }

  _onDispatch(f) {
    const s = (typeof f.s === 'number' && Number.isSafeInteger(f.s)) ? f.s : null;
    const prev = this.lastSequence;

    if (f.t === DispatchEvent.READY) {
      const sid = f.d?.session_id;
      if (typeof sid !== 'string' || !sid || sid.length > 128 || f.d?.protocol_revision !== GATEWAY_PROTOCOL_REVISION) {
        this._reconnect();
        return;
      }
      this.sessionId = sid;
      this.reconnectAttempt = 0;
      this.resumeAttempt = 0;
      this.authRefreshed = false;
      this.confirmedTopics.clear();
      if (s !== null) this.lastSequence = s;
      this._resubscribeAll();
      this.emit('dispatch', f.t, f.d);
      this.emit('session', { sessionId: sid });
      return;
    }

    // Sequence gap detection (non-READY).
    if (s !== null && prev !== null) {
      if (s <= prev) return;            // duplicate / old
      if (s !== prev + 1) {             // gap -> resume to backfill
        this.emit('debug', `sequence gap ${prev} -> ${s}`);
        this._reconnect();
        return;
      }
    }
    if (s !== null) this.lastSequence = s;
    this.emit('dispatch', f.t, f.d);
  }

  _handleInvalidSession(resumable) {
    if (resumable && this.resumeAttempt < MAX_RESUME_ATTEMPTS) {
      this.resumeAttempt += 1;
      const delay = RESUME_BACKOFF_MS[Math.min(this.resumeAttempt - 1, RESUME_BACKOFF_MS.length - 1)];
      this.emit('debug', `INVALID_SESSION (resumable), retrying in ${delay}ms`);
      this._scheduleReopen(delay);
      return;
    }
    this.emit('debug', 'INVALID_SESSION (fresh identify)');
    this.resumeAttempt = 0;
    this.sessionId = null;
    this.lastSequence = null;
    this._scheduleReopen(RESUME_BACKOFF_MS[0]);
  }

  _onClose(code, reason) {
    this._clearTimers();
    this.emit('close', { code, reason: String(reason || '') });
    if (this.manualClose) return;

    if (code === ErrorCode.AUTHENTICATION_FAILED && this.refreshToken && !this.authRefreshed) {
      this.authRefreshed = true;
      Promise.resolve(this.refreshToken()).then((t) => {
        if (t) this.token = t;
        this._reconnect();
      }).catch((e) => this.emit('error', e));
      return;
    }
    if (code === ErrorCode.INVALID_VERSION) {
      this.emit('error', new Error('Gateway protocol version mismatch (4012); update GATEWAY_PROTOCOL_REVISION.'));
      return;
    }
    this._reconnect();
  }

  // ---- heartbeat ------------------------------------------------------------
  _startHeartbeat() {
    this._clearHeartbeat();
    if (!this.heartbeatIntervalMs) return;
    this._scheduleZombie();
    this.heartbeatTimer = setInterval(() => {
      // Zombie: no ACK within one interval window -> reconnect.
      if (Date.now() - this.lastAckAt > this.heartbeatIntervalMs * 1.5) {
        this.emit('debug', 'heartbeat stale (zombie), reconnecting');
        this._reconnect();
        return;
      }
      this.send({ op: Opcode.HEARTBEAT, d: this.lastSequence });
    }, this.heartbeatIntervalMs);
    if (this.heartbeatTimer.unref) this.heartbeatTimer.unref();
  }

  _scheduleZombie() {
    if (this.zombieTimer) clearTimeout(this.zombieTimer);
    if (!this.heartbeatIntervalMs) return;
    this.zombieTimer = setTimeout(() => {
      if (Date.now() - this.lastAckAt > this.heartbeatIntervalMs * 2) this._reconnect();
    }, this.heartbeatIntervalMs * 2);
    if (this.zombieTimer.unref) this.zombieTimer.unref();
  }

  _clearHeartbeat() {
    if (this.heartbeatTimer) clearInterval(this.heartbeatTimer);
    if (this.zombieTimer) clearTimeout(this.zombieTimer);
    this.heartbeatTimer = this.zombieTimer = null;
  }

  _clearTimers() {
    this._clearHeartbeat();
    if (this._reopenTimer) { clearTimeout(this._reopenTimer); this._reopenTimer = null; }
  }

  // ---- reconnect ------------------------------------------------------------
  _reconnect() {
    try { this.ws?.close(); } catch { /* ignore */ }
    this.ws = null;
    const delay = RECONNECT_BACKOFF_MS[Math.min(this.reconnectAttempt, RECONNECT_BACKOFF_MS.length - 1)];
    this.reconnectAttempt += 1;
    this.emit('debug', `reconnecting in ${delay}ms (attempt ${this.reconnectAttempt})`);
    this._scheduleReopen(delay);
  }

  _scheduleReopen(delay) {
    if (this.manualClose) return;
    if (this._reopenTimer) clearTimeout(this._reopenTimer);
    this._reopenTimer = setTimeout(() => { if (!this.manualClose) this._open(); }, delay);
    if (this._reopenTimer.unref) this._reopenTimer.unref();
  }

  // ---- subscriptions --------------------------------------------------------
  subscribe(topic) {
    this.desiredTopics.add(topic);
    this.send({ op: Opcode.SUBSCRIBE, d: { topic, nonce: `s${++this._nonce}` } });
    return this;
  }
  unsubscribe(topic) {
    this.desiredTopics.delete(topic);
    this.confirmedTopics.delete(topic);
    this.send({ op: Opcode.UNSUBSCRIBE, d: { topic } });
    return this;
  }
  observePresence(userIds) {
    this.send({ op: Opcode.OBSERVE_PRESENCE, d: { user_ids: [...userIds].sort() } });
    return this;
  }
  _resubscribeAll() {
    for (const topic of this.desiredTopics) {
      this.send({ op: Opcode.SUBSCRIBE, d: { topic, nonce: `s${++this._nonce}` } });
    }
  }
}
