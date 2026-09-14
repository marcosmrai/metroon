import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

// The list of emails allowed into agorae, encrypted at rest with AES-256-GCM
// under a key that lives only in the deploy's vars.yml (never in this repo,
// never in plaintext on disk) — this is the registry the whole service
// exists for, so it doesn't sit in a plain JSON file on the server.
export class Allowlist {
  constructor(path, keyHex) {
    this.path = path;
    this.key = Buffer.from(keyHex, 'hex');
    if (this.key.length !== 32) {
      throw new Error('ALLOWLIST_KEY must be 32 bytes hex-encoded (64 hex chars)');
    }
    this.emails = new Set();
    this._load();
  }

  _load() {
    if (!existsSync(this.path)) return;
    const { iv, tag, data } = JSON.parse(readFileSync(this.path, 'utf8'));
    const decipher = createDecipheriv('aes-256-gcm', this.key, Buffer.from(iv, 'base64'));
    decipher.setAuthTag(Buffer.from(tag, 'base64'));
    const plain = Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]);
    this.emails = new Set(JSON.parse(plain.toString('utf8')));
  }

  _save() {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const data = Buffer.concat([cipher.update(JSON.stringify([...this.emails])), cipher.final()]);
    const tag = cipher.getAuthTag();
    writeFileSync(this.path, JSON.stringify({
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: data.toString('base64'),
    }), { mode: 0o600 });
  }

  has(email) {
    return this.emails.has(email.toLowerCase());
  }

  add(email) {
    this.emails.add(email.toLowerCase());
    this._save();
  }

  remove(email) {
    this.emails.delete(email.toLowerCase());
    this._save();
  }

  list() {
    return [...this.emails].sort();
  }
}
