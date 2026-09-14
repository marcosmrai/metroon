import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';

// Pending "please register my bridge" requests from propylaia — replaces
// emailing a registration.yaml to the admin with a form submission that
// shows up in /admin. Plain JSON, not encrypted like allowlist.enc: this
// data (as_token/hs_token included) is exactly what would otherwise have
// sat in plaintext in an email, so storing it here is no less secure than
// the process it replaces — but unlike allowlist.js/wireguard.js, nothing
// here is meant to become "live" on its own. Registering an appservice with
// Synapse grants it real Matrix-level power (it can act as any account in
// its namespace), and doing that requires copying the file to the server,
// editing matrix-docker-ansible-deploy's vars, and re-running its playbook
// — a full deploy of the Matrix stack, not a quick reversible edit like
// wireguard-helper's. That's deliberately not automated here: "aprovar" in
// /admin only marks the request as handled, the admin still does the actual
// install by hand (see docs/ADICIONAR-PONTE.md).
export class BridgeRequests {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'bridge-requests.json');
    this.requests = existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
  }

  _save() {
    writeFileSync(this.file, JSON.stringify(this.requests, null, 2), { mode: 0o600 });
  }

  add({ email, bridgeId, registrationYaml }) {
    const id = randomBytes(8).toString('hex');
    this.requests[id] = {
      email, bridgeId, registrationYaml,
      createdAt: new Date().toISOString(),
      status: 'pending',
    };
    this._save();
    return id;
  }

  list(status) {
    return Object.entries(this.requests)
      .map(([id, r]) => ({ id, ...r }))
      .filter((r) => !status || r.status === status)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  listForEmail(email) {
    return this.list().filter((r) => r.email.toLowerCase() === email.toLowerCase());
  }

  get(id) {
    return this.requests[id] ? { id, ...this.requests[id] } : null;
  }

  setStatus(id, status) {
    if (this.requests[id]) {
      this.requests[id].status = status;
      this._save();
    }
  }
}

// Just enough validation to catch an empty paste or the wrong clipboard
// content — not real YAML parsing, same "stay hand-editable, touch as
// little as possible" reasoning bridgectl itself uses for config.yaml.
export function looksLikeRegistrationYaml(text) {
  return /^id:\s*\S/m.test(text) && /^url:\s*\S/m.test(text)
    && /as_token:/.test(text) && /hs_token:/.test(text);
}

export function extractBridgeId(text) {
  const m = text.match(/^id:\s*(.+)\s*$/m);
  return m ? m[1].trim() : null;
}
