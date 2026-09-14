import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import path from 'node:path';

// Display name + avatar photo for anyone who's ever logged in — the "single
// profile editing terminal" every other agorae service's own copy of this
// (Matrix's profile, Forgejo's full_name/avatar) gets synced from. Plain
// JSON, not encrypted like allowlist.enc — a display name and a profile
// photo aren't the access-control secret the allowlist is, so there's
// nothing here that needs to be unreadable at rest.
export class Profiles {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'profiles.json');
    this.avatarDir = path.join(dataDir, 'avatars');
    mkdirSync(this.avatarDir, { recursive: true });
    this.byEmail = existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
  }

  _save() {
    writeFileSync(this.file, JSON.stringify(this.byEmail, null, 2), { mode: 0o600 });
  }

  get(email) {
    return this.byEmail[email.toLowerCase()] || null;
  }

  avatarPath(email) {
    const profile = this.get(email);
    return profile?.avatarExt ? path.join(this.avatarDir, `${this._key(email)}.${profile.avatarExt}`) : null;
  }

  _key(email) {
    return createHash('sha256').update(email.toLowerCase()).digest('hex');
  }

  // avatar is { buffer, ext, contentType } or null to leave the existing
  // photo untouched (a blank file input on the edit form shouldn't wipe it).
  set(email, { name, avatar }) {
    const key = email.toLowerCase();
    const existing = this.byEmail[key] || {};
    const profile = { name: name || existing.name || '', avatarExt: existing.avatarExt || null };

    if (avatar) {
      if (existing.avatarExt) {
        try { unlinkSync(path.join(this.avatarDir, `${this._key(key)}.${existing.avatarExt}`)); } catch { /* already gone */ }
      }
      writeFileSync(path.join(this.avatarDir, `${this._key(key)}.${avatar.ext}`), avatar.buffer, { mode: 0o600 });
      profile.avatarExt = avatar.ext;
      profile.avatarContentType = avatar.contentType;
    }

    profile.updatedAt = new Date().toISOString();
    this.byEmail[key] = profile;
    this._save();
    return profile;
  }
}
