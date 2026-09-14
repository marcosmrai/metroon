import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

// Admin-issued signup links + the pending requests they produce. Plain
// JSON, not encrypted like allowlist.enc — same reasoning as profiles.js:
// a link token and a name/email/requested-username aren't the
// access-control secret the allowlist itself is, and nothing here grants
// access on its own. A link only ever lets someone reach the request
// *form*; approving a request (an admin action, see server.js's
// /admin/requests/:id/approve) is the only thing that ever calls
// allowlist.add — this class never touches the allowlist itself.
export class SignupRequests {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'signup.json');
    const initial = existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : { links: {}, requests: {} };
    this.links = initial.links;
    this.requests = initial.requests;
  }

  _save() {
    writeFileSync(this.file, JSON.stringify({ links: this.links, requests: this.requests }, null, 2), { mode: 0o600 });
  }

  createLink({ maxUses, expiresHours }) {
    const token = randomBytes(16).toString('hex');
    this.links[token] = {
      maxUses,
      uses: 0,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + expiresHours * 60 * 60 * 1000).toISOString(),
      revoked: false,
    };
    this._save();
    return token;
  }

  // Active, not-yet-exhausted, not-yet-expired — the only state a link
  // needs to be in for GET /signup/:token to show the "continue with
  // Google" step at all.
  linkStatus(token) {
    const link = this.links[token];
    if (!link) return 'not_found';
    if (link.revoked) return 'revoked';
    if (new Date(link.expiresAt) < new Date()) return 'expired';
    if (link.uses >= link.maxUses) return 'exhausted';
    return 'active';
  }

  consumeLink(token) {
    this.links[token].uses += 1;
    this._save();
  }

  revokeLink(token) {
    if (this.links[token]) {
      this.links[token].revoked = true;
      this._save();
    }
  }

  listLinks() {
    return Object.entries(this.links)
      .map(([token, link]) => ({ token, ...link, status: this.linkStatus(token) }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  addRequest({ linkToken, email, name, username }) {
    const id = randomBytes(8).toString('hex');
    this.requests[id] = {
      linkToken, email, name, username,
      createdAt: new Date().toISOString(),
      status: 'pending',
    };
    this._save();
    return id;
  }

  listRequests(status) {
    return Object.entries(this.requests)
      .map(([id, req]) => ({ id, ...req }))
      .filter((req) => !status || req.status === status)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getRequest(id) {
    return this.requests[id] ? { id, ...this.requests[id] } : null;
  }

  setRequestStatus(id, status) {
    if (this.requests[id]) {
      this.requests[id].status = status;
      this._save();
    }
  }
}
