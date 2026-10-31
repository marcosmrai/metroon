import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Allowlist } from '../src/allowlist.js';
import { BridgePool } from '../src/bridge-pool.js';
import { displayName, personDetails } from '../src/people.js';
import { Profiles } from '../src/profiles.js';
import { BridgeReleases } from '../src/releases.js';
import { SignupRequests } from '../src/signup.js';
import { WireguardPeers } from '../src/wireguard.js';

const KEY = 'a'.repeat(64);
const tmp = () => mkdtempSync(path.join(os.tmpdir(), 'people-'));

function stores() {
  const dir = tmp();
  return {
    dir,
    allowlist: new Allowlist(path.join(dir, 'allowlist.enc'), KEY),
    profiles: new Profiles(dir),
    signups: new SignupRequests(dir),
    peers: new WireguardPeers(dir),
    pool: new BridgePool(dir),
    releases: new BridgeReleases(dir),
    adminEmail: 'Admin@x.org',
  };
}

test('the allowlist remembers when an email was added, and forgets it on removal', () => {
  const s = stores();
  s.allowlist.add('Ana@x.org');
  const added = s.allowlist.addedOn('ana@x.org');
  assert.ok(added && !Number.isNaN(Date.parse(added)));
  s.allowlist.add('ana@x.org'); // adding again keeps the first date
  assert.equal(s.allowlist.addedOn('ana@x.org'), added);
  // survives a reload from disk
  assert.equal(new Allowlist(path.join(s.dir, 'allowlist.enc'), KEY).addedOn('ana@x.org'), added);
  s.allowlist.remove('ana@x.org');
  assert.equal(s.allowlist.addedOn('ana@x.org'), null);
});

test('the shown name is the profile name, else the signup request name', () => {
  const s = stores();
  assert.equal(displayName('bia@x.org', s), null);
  s.signups.addRequest({ linkToken: 't', email: 'Bia@x.org', name: 'Beatriz', username: 'bia' });
  assert.equal(displayName('bia@x.org', s), 'Beatriz');
  s.profiles.set('bia@x.org', { name: 'Bia Souza', avatar: null });
  assert.equal(displayName('bia@x.org', s), 'Bia Souza');
});

test('person details gather access, signup, VPN and bridges', () => {
  const s = stores();
  s.signups.addRequest({ linkToken: 't', email: 'caio@x.org', name: 'Caio', username: 'caio' });
  s.allowlist.add('caio@x.org');
  s.allowlist.setUsername('caio@x.org', 'caio');
  const peer = s.peers.ensure('caio@x.org');
  s.pool.markClaimed('discord', peer.ip, 'caio@x.org');

  let p = personDetails('Caio@x.org', s);
  assert.equal(p.allowed, true);
  assert.equal(p.isAdmin, false);
  assert.equal(p.name, 'Caio');
  assert.equal(p.username, 'caio');
  assert.equal(p.requests.length, 1);
  assert.equal(p.vpn.ip, peer.ip);
  assert.equal(p.vpn.hasKey, false);
  assert.deepEqual(p.bridges.claimed, ['discord']);
  assert.equal(p.bridges.release, 'pending');

  s.releases.release({ email: 'caio@x.org', owner: 'caio', slot: p.bridges.slot });
  p = personDetails('caio@x.org', s);
  assert.equal(p.bridges.release, 'released');

  const nobody = personDetails('nobody@x.org', s);
  assert.equal(nobody.allowed, false);
  assert.equal(nobody.vpn, null);
  assert.equal(nobody.bridges, null);
  assert.equal(personDetails('admin@x.org', s).isAdmin, true);
});
