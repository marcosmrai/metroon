import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { BridgeReleases, releaseStatus, slotOfIp } from '../src/releases.js';

const tmp = () => mkdtempSync(path.join(os.tmpdir(), 'rel-'));
const allowlistOf = (names) => ({ usernameOf: (email) => names[email] || null });

test('slotOfIp uses the last octet, zero-padded', () => {
  assert.equal(slotOfIp('10.10.0.3'), '003');
  assert.equal(slotOfIp('10.10.0.101'), '101');
});

test('pending, blocked and released are told apart', () => {
  const releases = new BridgeReleases(tmp());
  releases.release({ email: 'Ana@x.org', owner: 'ana', slot: '002' });
  const peers = { byEmail: {
    'ana@x.org': { ip: '10.10.0.2' },
    'bia@x.org': { ip: '10.10.0.3' },
    'caio@x.org': { ip: '10.10.0.4' },
  } };
  const status = releaseStatus({ peers, allowlist: allowlistOf({ 'ana@x.org': 'ana', 'bia@x.org': 'bia' }), releases });
  assert.deepEqual(status.released.map((r) => r.email), ['ana@x.org']);
  assert.deepEqual(status.pending.map((r) => [r.email, r.owner, r.slot]), [['bia@x.org', 'bia', '003']]);
  assert.deepEqual(status.blocked.map((r) => r.email), ['caio@x.org']);
});

test('a changed username or IP makes someone pending again', () => {
  const releases = new BridgeReleases(tmp());
  releases.release({ email: 'ana@x.org', owner: 'ana', slot: '002' });
  assert.equal(releases.isReleased('ana@x.org', 'ana', '002'), true);
  assert.equal(releases.isReleased('ana@x.org', 'ana.souza', '002'), false);
  assert.equal(releases.isReleased('ana@x.org', 'ana', '005'), false);
  assert.equal(releases.isReleased('outra@x.org', 'ana', '002'), false);
});

test('releases written by another process are picked up and not overwritten', () => {
  const dir = tmp();
  const server = new BridgeReleases(dir);
  const cli = new BridgeReleases(dir);
  cli.release({ email: 'ana@x.org', owner: 'ana', slot: '002' });
  assert.equal(server.isReleased('ana@x.org', 'ana', '002'), true);
  server.release({ email: 'bia@x.org', owner: 'bia', slot: '003' });
  assert.equal(new BridgeReleases(dir).isReleased('ana@x.org', 'ana', '002'), true);
});
