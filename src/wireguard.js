import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';

const HELPER_SOCKET = process.env.WIREGUARD_HELPER_SOCKET;

// Per-person WireGuard VPN bookkeeping for propylaia's bridge tutorial —
// metroon auto-assigns each person the next free IP in the tunnel's subnet
// and lets them paste their own public key here, replacing the old "email
// the admin your public key and wait for an IP" round-trip (still
// documented as the fallback in docs/WIREGUARD.md). Plain JSON, not
// encrypted like allowlist.enc — same reasoning as profiles.js: an IP and a
// public key aren't the access-control secret the allowlist is, and
// nothing here grants VPN access on its own until syncPeerToHost (below)
// actually applies it on the live WireGuard interface.
const RESERVED_IPS = new Set([
  '10.10.0.1', // the server itself
]);
const SUBNET_PREFIX = '10.10.0.';
const SUBNET_MAX = 254;

export class WireguardPeers {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'wireguard-peers.json');
    this.byEmail = existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
  }

  _save() {
    writeFileSync(this.file, JSON.stringify(this.byEmail, null, 2), { mode: 0o600 });
  }

  _nextFreeIp() {
    const used = new Set([...RESERVED_IPS, ...Object.values(this.byEmail).map((p) => p.ip)]);
    for (let i = 2; i <= SUBNET_MAX; i++) {
      const ip = `${SUBNET_PREFIX}${i}`;
      if (!used.has(ip)) return ip;
    }
    throw new Error('WireGuard subnet is full');
  }

  // Idempotent — an email that already has a peer just gets it back, so
  // this is safe to call on every /propylaia page view.
  ensure(email) {
    const key = email.toLowerCase();
    let changed = false;
    if (!this.byEmail[key]) {
      this.byEmail[key] = { ip: this._nextFreeIp(), publicKey: null, updatedAt: new Date().toISOString() };
      changed = true;
    }
    // Backfilled lazily so peers registered before bridge-pool.js existed
    // (see /api/bridge-pool) still get one — this token is what bridgectl
    // sends to fetch its pre-registered slot credentials, nothing else.
    if (!this.byEmail[key].apiToken) {
      this.byEmail[key].apiToken = randomBytes(24).toString('hex');
      changed = true;
    }
    if (changed) this._save();
    return this.byEmail[key];
  }

  findByApiToken(token) {
    const entry = Object.entries(this.byEmail).find(([, p]) => p.apiToken === token);
    return entry ? entry[0] : null;
  }

  setPublicKey(email, publicKey) {
    const peer = this.ensure(email);
    peer.publicKey = publicKey;
    peer.updatedAt = new Date().toISOString();
    this._save();
    return peer;
  }

  // Everyone with a submitted key — what renderAdmin lists for the admin
  // to copy into /etc/wireguard/wg0.conf (see docs/WIREGUARD.md).
  listWithKeys() {
    return Object.entries(this.byEmail)
      .filter(([, p]) => p.publicKey)
      .map(([email, p]) => ({ email, ...p }))
      .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
  }
}

// WireGuard public keys are a 32-byte value, base64-encoded — always 44
// characters, always ending in "=". Just enough validation to catch a
// pasted private key, a truncated paste, or plain garbage before it lands
// in the admin's peer list.
export function isValidWireguardPublicKey(value) {
  return typeof value === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(value);
}

// Best-effort call to the host-side wireguard-helper daemon (see
// roles/wireguard) that actually applies the peer to the live WireGuard
// interface. The caller (server.js's POST /propylaia/key) has already
// confirmed this is a logged-in, allowlisted agorae account via the signed
// session cookie — the helper only re-validates the *shape* of what it's
// given, it makes no access decision of its own. Resolves to null on
// success, or a human-readable error string if the live sync didn't
// happen (the submitted key is still saved locally either way, so nothing
// is lost — just not yet active on the server).
export function syncPeerToHost({ email, ip, publicKey }) {
  return new Promise((resolve) => {
    if (!HELPER_SOCKET) { resolve('WIREGUARD_HELPER_SOCKET não configurado neste ambiente'); return; }
    let settled = false;
    const finish = (result) => { if (!settled) { settled = true; resolve(result); } };

    const socket = net.createConnection(HELPER_SOCKET);
    let buf = '';
    socket.setTimeout(5000, () => { socket.destroy(); finish('tempo esgotado ao falar com o wireguard-helper'); });
    socket.on('connect', () => socket.end(`${JSON.stringify({ email, ip, publicKey })}\n`));
    socket.on('data', (chunk) => { buf += chunk; });
    socket.on('error', (err) => finish(err.message));
    socket.on('close', () => {
      try {
        const res = JSON.parse(buf);
        finish(res.ok ? null : (res.error || 'wireguard-helper recusou o pedido'));
      } catch {
        finish('resposta inválida do wireguard-helper');
      }
    });
  });
}
