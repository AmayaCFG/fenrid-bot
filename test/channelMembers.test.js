// Unit tests for Client.requestChannelMembers (op 105 request/response + cursor pagination).
// The method only touches this.gateway.send, this.on/removeListener and this._cmNonce, so we can
// exercise it against a minimal EventEmitter "this" without constructing a real Client.
import assert from 'node:assert';
import { EventEmitter } from 'node:events';
import { Client } from '../src/index.js';

const req = Client.prototype.requestChannelMembers;
function fakeClient() {
  const self = new EventEmitter();
  self._sent = [];
  self.gateway = { send: (f) => self._sent.push(f) };
  self.requestChannelMembers = req;
  return self;
}
const tick = () => new Promise((r) => setImmediate(r));

let pass = 0;
const ok = (c, m) => { assert.ok(c, m); console.log('  \u2713', m); pass++; };
const eq = (a, b, m) => { assert.deepStrictEqual(a, b, m); console.log('  \u2713', m); pass++; };

console.log('single chunk (cursor null) resolves with members:');
{
  const c = fakeClient();
  const p = c.requestChannelMembers('G', 'CH', { timeoutMs: 500 });
  await tick();
  eq(c._sent.length, 1, 'one op-105 sent');
  eq(c._sent[0].op, 105, 'op is 105');
  eq({ g: c._sent[0].d.guild_id, ch: c._sent[0].d.channel_id }, { g: 'G', ch: 'CH' }, 'sends guild_id + channel_id');
  c.emit('channelMembersChunk', { guild_id: 'G', channel_id: 'CH', cursor: null, members: [{ id: 'a' }, { id: 'b' }] });
  eq(await p, [{ id: 'a' }, { id: 'b' }], 'resolves with the chunk members');
}

console.log('cursor pagination concatenates across chunks:');
{
  const c = fakeClient();
  const p = c.requestChannelMembers('G', 'CH', { timeoutMs: 500 });
  await tick();
  c.emit('channelMembersChunk', { guild_id: 'G', channel_id: 'CH', cursor: 'c1', members: [{ id: 'a' }] });
  await tick();
  eq(c._sent.length, 2, 'follows the cursor with a second request');
  eq(c._sent[1].d.cursor, 'c1', 'second request carries the cursor');
  c.emit('channelMembersChunk', { guild_id: 'G', channel_id: 'CH', cursor: null, members: [{ id: 'b' }] });
  eq(await p, [{ id: 'a' }, { id: 'b' }], 'concatenates all pages');
}

console.log('ignores chunks for a different guild/channel:');
{
  const c = fakeClient();
  const p = c.requestChannelMembers('G', 'CH', { timeoutMs: 500 });
  await tick();
  c.emit('channelMembersChunk', { guild_id: 'OTHER', channel_id: 'CH', cursor: null, members: [{ id: 'x' }] });
  c.emit('channelMembersChunk', { guild_id: 'G', channel_id: 'NOPE', cursor: null, members: [{ id: 'y' }] });
  c.emit('channelMembersChunk', { guild_id: 'G', channel_id: 'CH', cursor: null, members: [{ id: 'ok' }] });
  eq(await p, [{ id: 'ok' }], 'only the matching guild+channel chunk counts');
  eq(c.listenerCount('channelMembersChunk'), 0, 'listener removed after resolving');
}

console.log('times out when no chunk arrives:');
{
  const c = fakeClient();
  let err = null;
  await c.requestChannelMembers('G', 'CH', { timeoutMs: 20 }).catch((e) => { err = e; });
  ok(err && /timed out/.test(err.message), 'rejects with a timeout');
  eq(c.listenerCount('channelMembersChunk'), 0, 'listener cleaned up after timeout');
}

console.log(`\nAll ${pass} channel-member checks passed.`);
