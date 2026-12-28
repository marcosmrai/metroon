import { test } from 'node:test';
import assert from 'node:assert/strict';

import { googleEmailVerified, isSameOrigin, safeNext, secretMatches } from '../src/request-guards.js';

test('safeNext keeps local paths and drops other hosts', () => {
  assert.equal(safeNext('/admin'), '/admin');
  assert.equal(safeNext('/profile?x=1'), '/profile?x=1');
  for (const bad of ['//evil.example', '/\\evil.example', 'https://evil.example', 'evil', '', undefined, ['/a'], '/\tx', '/\n/evil']) {
    assert.equal(safeNext(bad), '/', String(bad));
  }
});

test('isSameOrigin accepts only this site', () => {
  const issuer = 'https://metroon.example.org';
  assert.equal(isSameOrigin(issuer, 'https://metroon.example.org', ''), true);
  assert.equal(isSameOrigin(issuer, 'https://praxis.example.org', ''), false);
  assert.equal(isSameOrigin(issuer, 'null', ''), false);
  assert.equal(isSameOrigin(issuer, '', 'https://metroon.example.org/admin'), true);
  assert.equal(isSameOrigin(issuer, '', 'https://archeion.example.org/x'), false);
  assert.equal(isSameOrigin(issuer, '', 'not a url'), false);
  assert.equal(isSameOrigin(issuer, '', ''), true); // non-browser client
});

test('secretMatches', () => {
  assert.equal(secretMatches('s3cret', 's3cret'), true);
  assert.equal(secretMatches('s3cret', 's3cre'), false);
  assert.equal(secretMatches('', ''), false);
  assert.equal(secretMatches(undefined, 'x'), false);
  assert.equal(secretMatches('s3cret', undefined), false);
});

test('googleEmailVerified', () => {
  assert.equal(googleEmailVerified({ email_verified: true }), true);
  assert.equal(googleEmailVerified({ email_verified: 'true' }), true);
  assert.equal(googleEmailVerified({ email_verified: false }), false);
  assert.equal(googleEmailVerified({}), false);
  assert.equal(googleEmailVerified(null), false);
});
