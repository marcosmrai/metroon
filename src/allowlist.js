import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';

// The list of emails allowed into agorae, encrypted at rest with AES-256-GCM
// under a key that lives only in the deploy's vars.yml (never in this repo,
// never in plaintext on disk) — this is the registry the whole service
// exists for, so it doesn't sit in a plain JSON file on the server.
//
// Besides the emails it also holds each person's Matrix username (email ->
// username): metroon is the one place that decides it, and hands it to MAS
// as the `preferred_username` claim. The map is kept apart from the list on
// purpose — the admin has a username without being "on" the list — and a
// username stays reserved after its email is removed, because the Matrix
// account it named still exists. When each email was added is kept too (a
// third map), so the admin page can say since when someone has access; emails
// added before this was recorded simply have no date.
export class Allowlist {
  constructor(path, keyHex) {
    this.path = path;
    this.key = Buffer.from(keyHex, 'hex');
    if (this.key.length !== 32) {
      throw new Error('ALLOWLIST_KEY must be 32 bytes hex-encoded (64 hex chars)');
    }
    this.emails = new Set();
    this.usernames = new Map();
    this.addedAt = new Map();
    this.loadedMtime = 0;
    this._load();
  }

  // The file can also be changed from outside the server process (the
  // src/*.js maintenance commands), so every public method first picks up a
  // newer copy instead of trusting what was read at startup.
  _refresh() {
    if (existsSync(this.path) && statSync(this.path).mtimeMs !== this.loadedMtime) this._load();
  }

  _load() {
    if (!existsSync(this.path)) return;
    this.loadedMtime = statSync(this.path).mtimeMs;
    const { iv, tag, data } = JSON.parse(readFileSync(this.path, 'utf8'));
    const decipher = createDecipheriv('aes-256-gcm', this.key, Buffer.from(iv, 'base64'));
    decipher.setAuthTag(Buffer.from(tag, 'base64'));
    const plain = Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]);
    const parsed = JSON.parse(plain.toString('utf8'));
    // Older files are a bare array of emails.
    const emails = Array.isArray(parsed) ? parsed : parsed.emails;
    this.emails = new Set(emails);
    this.usernames = new Map(Object.entries(Array.isArray(parsed) ? {} : parsed.usernames || {}));
    this.addedAt = new Map(Object.entries(Array.isArray(parsed) ? {} : parsed.addedAt || {}));
  }

  _save() {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const data = Buffer.concat([cipher.update(JSON.stringify({
      emails: [...this.emails],
      usernames: Object.fromEntries(this.usernames),
      addedAt: Object.fromEntries(this.addedAt),
    })), cipher.final()]);
    const tag = cipher.getAuthTag();
    writeFileSync(this.path, JSON.stringify({
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: data.toString('base64'),
    }), { mode: 0o600 });
    this.loadedMtime = statSync(this.path).mtimeMs;
  }

  has(email) {
    this._refresh();
    return this.emails.has(email.toLowerCase());
  }

  add(email) {
    this._refresh();
    const key = email.toLowerCase();
    if (!this.emails.has(key)) this.addedAt.set(key, new Date().toISOString());
    this.emails.add(key);
    this._save();
  }

  remove(email) {
    this._refresh();
    this.emails.delete(email.toLowerCase());
    this.addedAt.delete(email.toLowerCase());
    this._save();
  }

  list() {
    this._refresh();
    return [...this.emails].sort();
  }

  // ISO timestamp, or null for an email added before dates were recorded.
  addedOn(email) {
    this._refresh();
    return this.addedAt.get(email.toLowerCase()) || null;
  }

  usernameOf(email) {
    this._refresh();
    return this.usernames.get(email.toLowerCase()) || null;
  }

  emailOfUsername(username) {
    this._refresh();
    for (const [email, name] of this.usernames) if (name === username) return email;
    return null;
  }

  setUsername(email, username) {
    this._refresh();
    this.usernames.set(email.toLowerCase(), username);
    this._save();
  }
}
