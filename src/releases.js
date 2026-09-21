import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

// A person's bridges only work with double puppeting once the server's copy
// of their slot registrations lists their Matrix account (see agorae's
// playbooks/liberar-pontes.yml). That step needs root on the server, so
// metroon never does it: it only records what the admin's playbook reports
// back. A record is { owner, slot, releasedAt } — exactly what was applied,
// so a later change of username or IP means "pending again".
export class BridgeReleases {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'bridge-releases.json');
    this.byEmail = {};
    this.loadedMtime = 0;
    this._load();
  }

  _load() {
    if (!existsSync(this.file)) return;
    this.loadedMtime = statSync(this.file).mtimeMs;
    this.byEmail = JSON.parse(readFileSync(this.file, 'utf8'));
  }

  // The playbook records releases from outside this process (a docker exec),
  // so pick up a newer file before every read or write.
  _refresh() {
    if (existsSync(this.file) && statSync(this.file).mtimeMs !== this.loadedMtime) this._load();
  }

  get(email) {
    this._refresh();
    return this.byEmail[email.toLowerCase()] || null;
  }

  isReleased(email, owner, slot) {
    const record = this.get(email);
    return !!record && record.owner === owner && record.slot === slot;
  }

  release({ email, owner, slot }) {
    this._refresh();
    this.byEmail[email.toLowerCase()] = { owner, slot, releasedAt: new Date().toISOString() };
    writeFileSync(this.file, JSON.stringify(this.byEmail, null, 2), { mode: 0o600 });
    this.loadedMtime = statSync(this.file).mtimeMs;
  }
}

// The slot number is the last part of the person's WireGuard IP: 10.10.0.3 -> "003".
export function slotOfIp(ip) {
  return String(Number(ip.split('.').pop())).padStart(3, '0');
}

// Everyone who has reserved a VPN IP (so has a slot) and still needs the
// server told about their account. `blocked` are those who can't be released
// yet because there's no username recorded for them.
export function releaseStatus({ peers, allowlist, releases }) {
  const pending = [];
  const blocked = [];
  const released = [];
  for (const [email, peer] of Object.entries(peers.byEmail)) {
    const slot = slotOfIp(peer.ip);
    const owner = allowlist.usernameOf(email);
    if (!owner) {
      blocked.push({ email, ip: peer.ip, slot, reason: 'sem username Matrix definido' });
    } else if (releases.isReleased(email, owner, slot)) {
      released.push({ email, owner, slot, ip: peer.ip, releasedAt: releases.get(email).releasedAt });
    } else {
      pending.push({ email, owner, slot, ip: peer.ip });
    }
  }
  const byIp = (a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true });
  return { pending: pending.sort(byIp), blocked: blocked.sort(byIp), released: released.sort(byIp) };
}
