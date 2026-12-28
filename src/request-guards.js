// Small, dependency-free checks used by server.js's routes, kept here so
// they can be unit-tested without starting the OIDC provider.
import crypto from 'node:crypto';

// Where /login may send someone back to: a path on this site only. A bare
// startsWith('/') let "//evil.example" and "/\evil.example" through, which
// browsers treat as another host (an open redirect after a real login).
export function safeNext(next) {
  if (typeof next !== 'string') return '/';
  if (!/^\/(?![/\\])/.test(next)) return '/';
  if (/[\u0000-\u001f\u007f]/.test(next)) return '/';
  return next;
}

// CSRF guard for state-changing requests. Every sibling service
// (*.agorae.dedyn.io) is "same-site" for SameSite=Lax cookies, so Lax alone
// doesn't stop a form posted from one of them. Browsers always send Origin on
// a cross-origin POST; a request with neither Origin nor Referer can only
// come from a non-browser client, which can't ride a victim's cookie.
export function isSameOrigin(issuer, origin, referer) {
  const expected = new URL(issuer).origin;
  if (origin) return origin === expected;
  if (referer) {
    try {
      return new URL(referer).origin === expected;
    } catch {
      return false;
    }
  }
  return true;
}

// Constant-time string comparison for shared secrets.
export function secretMatches(expected, given) {
  if (!expected || typeof given !== 'string') return false;
  const a = crypto.createHash('sha256').update(expected).digest();
  const b = crypto.createHash('sha256').update(given).digest();
  return crypto.timingSafeEqual(a, b);
}

// Google's userinfo says whether it verified the address; an unverified one
// proves nothing about who owns the mailbox.
export function googleEmailVerified(userinfo) {
  return userinfo?.email_verified === true || userinfo?.email_verified === 'true';
}
