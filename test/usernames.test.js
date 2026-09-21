import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { createCipheriv, randomBytes } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Allowlist } from '../src/allowlist.js';
import { checkUsername, reservedReason, suggestFromEmail } from '../src/usernames.js';

const KEY = randomBytes(32).toString('hex');
const tmp = () => path.join(mkdtempSync(path.join(os.tmpdir(), 'metroon-')), 'allowlist.enc');

function fakeSignups(requests = []) {
  return { listRequests: (status) => requests.filter((r) => r.status === status) };
}

const types = ['discord', 'slack', 'whatsapp', 'signal'];
const freeMatrix = { isTaken: async () => false, ownedBy: async () => false };

test('allowlist keeps usernames across reloads and reads the old bare-array format', () => {
  const file = tmp();
  const a = new Allowlist(file, KEY);
  a.add('Ana@x.org');
  a.setUsername('ana@x.org', 'ana');
  const b = new Allowlist(file, KEY);
  assert.deepEqual(b.list(), ['ana@x.org']);
  assert.equal(b.usernameOf('ANA@x.org'), 'ana');
  assert.equal(b.emailOfUsername('ana'), 'ana@x.org');

  const legacy = tmp();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(KEY, 'hex'), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(['old@x.org'])), cipher.final()]);
  writeFileSync(legacy, JSON.stringify({ iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') }));
  const c = new Allowlist(legacy, KEY);
  assert.deepEqual(c.list(), ['old@x.org']);
  assert.equal(c.usernameOf('old@x.org'), null);
});

test('a username stays reserved after its email is removed', () => {
  const a = new Allowlist(tmp(), KEY);
  a.add('ana@x.org');
  a.setUsername('ana@x.org', 'ana');
  a.remove('ana@x.org');
  assert.equal(a.emailOfUsername('ana'), 'ana@x.org');
});

test('format and reserved names are refused', async () => {
  const ctx = { allowlist: new Allowlist(tmp(), KEY), signups: fakeSignups(), bridgeTypes: types, matrix: freeMatrix, email: 'a@x.org' };
  for (const bad of ['', 'a', 'Ana Souza', '-ana', '.ana', 'ana@x', 'x'.repeat(33), 'admin', 'slack_s002_u1', 'slackbot_s002', 'discordbotx']) {
    assert.equal((await checkUsername(bad, ctx)).ok, false, bad);
  }
  assert.equal((await checkUsername('  ANA.souza-1 ', ctx)).username, 'ana.souza-1');
  assert.equal(reservedReason('slack', types), null);
});

test('duplicates are refused against the allowlist, other requests and Matrix', async () => {
  const allowlist = new Allowlist(tmp(), KEY);
  allowlist.add('ana@x.org');
  allowlist.setUsername('ana@x.org', 'ana');
  const requests = [
    { id: 'r1', status: 'pending', email: 'bia@x.org', username: 'bia' },
    { id: 'r2', status: 'approved', email: 'caio@x.org', username: 'caio' },
    { id: 'r3', status: 'rejected', email: 'duda@x.org', username: 'duda' },
  ];
  const base = { allowlist, signups: fakeSignups(requests), bridgeTypes: types, matrix: freeMatrix };

  assert.equal((await checkUsername('ana', { ...base, email: 'novo@x.org' })).ok, false);
  assert.equal((await checkUsername('ana', { ...base, email: 'ANA@x.org' })).ok, true); // same person
  assert.equal((await checkUsername('bia', { ...base, email: 'novo@x.org' })).ok, false);
  assert.equal((await checkUsername('bia', { ...base, email: 'bia@x.org' })).ok, true);
  assert.equal((await checkUsername('bia', { ...base, email: 'novo@x.org', ignoreRequestId: 'r1' })).ok, true); // approving r1 itself doesn't collide with r1
  assert.equal((await checkUsername('caio', { ...base, email: 'novo@x.org' })).ok, false);
  assert.equal((await checkUsername('duda', { ...base, email: 'novo@x.org' })).ok, true); // rejected requests release the name

  const taken = { isTaken: async (u) => u === 'eva', ownedBy: async (u, email) => email === 'eva@x.org' };
  assert.equal((await checkUsername('eva', { ...base, matrix: taken, email: 'novo@x.org' })).ok, false);
  assert.equal((await checkUsername('eva', { ...base, matrix: taken, email: 'eva@x.org' })).ok, true); // existing account, same person
});

test('a Matrix outage is an error, never "free"', async () => {
  const down = { isTaken: async () => { throw new Error('mas down'); }, ownedBy: async () => false };
  await assert.rejects(checkUsername('ana', { allowlist: new Allowlist(tmp(), KEY), signups: fakeSignups(), bridgeTypes: types, matrix: down, email: 'a@x.org' }));
});

test('suggestFromEmail cleans the local part', () => {
  assert.equal(suggestFromEmail('Marcos.M+tag@x.org'), 'marcos.mtag');
  assert.equal(suggestFromEmail('__x@y.org'), 'x');
});

test('a running allowlist picks up changes made by another process', () => {
  const file = tmp();
  const server = new Allowlist(file, KEY);
  server.add('ana@x.org');
  const cli = new Allowlist(file, KEY);
  cli.setUsername('ana@x.org', 'ana');
  assert.equal(server.usernameOf('ana@x.org'), 'ana');
  server.add('bia@x.org'); // must not drop the name the other process wrote
  assert.equal(new Allowlist(file, KEY).usernameOf('ana@x.org'), 'ana');
});
