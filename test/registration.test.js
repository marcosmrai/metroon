import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { BridgePool } from '../src/bridge-pool.js';

const pool = new BridgePool(mkdtempSync(path.join(os.tmpdir(), 'pool-')));
const slot = pool.getSlot('slack', '10.10.0.3');

test('a slot registration only covers its owner when the owner is known', () => {
  const plain = pool.formatRegistrationYaml(slot);
  assert.equal(plain.includes('exclusive: false'), false);

  const withOwner = pool.formatRegistrationYaml(slot, '@ana.souza:agorae.dedyn.io');
  const users = withOwner.slice(withOwner.indexOf('  users:'), withOwner.indexOf('  aliases:'));
  assert.equal((users.match(/regex:/g) || []).length, 2);
  assert.ok(users.includes("    - exclusive: false\n      regex: '@ana\\.souza:agorae\\.dedyn\\.io'\n"));
  assert.ok(users.includes('exclusive: true')); // the ghosts stay exclusive
  assert.ok(withOwner.includes('  aliases: []\n  rooms: []'));
});
