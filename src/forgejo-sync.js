// Pushes a profile edit into Forgejo — best effort, never throws, and
// quietly no-ops if the env vars below aren't set (same reasoning as
// matrix-sync.js).
const { FORGEJO_URL, FORGEJO_ADMIN_USERNAME, FORGEJO_ADMIN_PASSWORD } = process.env;

function authHeader() {
  return `Basic ${Buffer.from(`${FORGEJO_ADMIN_USERNAME}:${FORGEJO_ADMIN_PASSWORD}`).toString('base64')}`;
}

// Matches app.ini's `[oauth2_client] USERNAME = email` — Forgejo derives the
// username from the local part of the email address that signed in.
function usernameFor(email) {
  return email.split('@')[0].toLowerCase();
}

export function sameEmail(a, b) {
  return !!a && !!b && a.trim().toLowerCase() === b.trim().toLowerCase();
}

export async function syncForgejoProfile({ email, name, avatar }) {
  if (!FORGEJO_URL || !FORGEJO_ADMIN_USERNAME || !FORGEJO_ADMIN_PASSWORD) return;
  const username = usernameFor(email);
  try {
    const checkRes = await fetch(`${FORGEJO_URL}/api/v1/users/${encodeURIComponent(username)}`, {
      headers: { Authorization: authHeader() },
    });
    if (checkRes.status === 404) return; // no Forgejo account for this email yet
    if (!checkRes.ok) throw new Error(`user lookup failed: ${checkRes.status}`);
    // Two emails can share a local part (alice@unicamp.br, alice@gmail.com):
    // only ever edit the account that really belongs to this email.
    const account = await checkRes.json();
    if (!sameEmail(account.email, email)) {
      console.warn(`forgejo profile sync: ${username} belongs to another email, not updated`);
      return;
    }

    // /user/settings (not /admin/users/{username}) deliberately — the admin
    // edit-user endpoint's login_name/source_id are REQUIRED fields on that
    // schema, and we have no reliable way to read an account's current
    // source_id back to pass it through unchanged; getting either wrong
    // risks silently rebinding the account's login source. /user/settings
    // has no such fields at all — it just edits whichever account ?sudo=
    // impersonates.
    const patchRes = await fetch(`${FORGEJO_URL}/api/v1/user/settings?sudo=${encodeURIComponent(username)}`, {
      method: 'PATCH',
      headers: { Authorization: authHeader(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ full_name: name }),
    });
    if (!patchRes.ok) throw new Error(`full_name update failed: ${patchRes.status}`);

    if (avatar) {
      // /user/avatar operates on "the authenticated user" — Forgejo's
      // generic admin impersonation (?sudo=) makes that the target account
      // instead of our own admin account.
      const avatarRes = await fetch(`${FORGEJO_URL}/api/v1/user/avatar?sudo=${encodeURIComponent(username)}`, {
        method: 'POST',
        headers: { Authorization: authHeader(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ image: avatar.buffer.toString('base64') }),
      });
      if (!avatarRes.ok) throw new Error(`avatar upload failed: ${avatarRes.status}`);
    }
  } catch (err) {
    console.error('forgejo profile sync failed:', err);
  }
}
