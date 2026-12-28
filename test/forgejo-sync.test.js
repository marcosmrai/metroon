import { test } from 'node:test';
import assert from 'node:assert/strict';

import { sameEmail } from '../src/forgejo-sync.js';

test('profile sync only edits the account whose email matches', () => {
  assert.equal(sameEmail('Alice@Unicamp.br', 'alice@unicamp.br'), true);
  assert.equal(sameEmail('alice@unicamp.br', 'alice@gmail.com'), false);
  assert.equal(sameEmail('', 'alice@gmail.com'), false);
  assert.equal(sameEmail(undefined, 'alice@gmail.com'), false);
});
