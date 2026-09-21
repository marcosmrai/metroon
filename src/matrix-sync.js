// Pushes a profile edit into Matrix, using Synapse's admin API — best
// effort, never throws (a sync failure here shouldn't stop someone from
// saving their own profile, and this also has to behave when Matrix isn't
// deployed at all yet, which is why every step no-ops quietly if the two
// env vars below aren't set).
import { randomBytes } from 'node:crypto';

const {
  MATRIX_HOMESERVER_URL, MATRIX_ADMIN_TOKEN, MATRIX_DOMAIN,
  MAS_URL, MAS_ADMIN_CLIENT_ID, MAS_ADMIN_CLIENT_SECRET,
} = process.env;

async function adminFetch(pathname, options) {
  const res = await fetch(`${MATRIX_HOMESERVER_URL}${pathname}`, {
    ...options,
    headers: { ...options?.headers, Authorization: `Bearer ${MATRIX_ADMIN_TOKEN}` },
  });
  return res;
}

// Matrix account provisioning (via MAS) only happens on first login, and the
// localpart is user-suggested (see docs/GOOGLE-SSO.md), so this has to look
// the account up rather than guess a user id from the email. Synapse's own
// threepid index (the old way to do this) is NOT the right tool once MAS
// owns authentication — confirmed live against this deployment, it's empty
// even for real accounts created through Google/metroon SSO, since MAS never
// mirrors emails into Synapse's legacy threepid table. MAS's own admin API
// is the real source of truth instead: every SSO login leaves an
// upstream_oauth_link whose `subject` is exactly the claim metroon issues as
// `sub` (this deployment's metroon uses the email itself — confirmed against
// a real link), so filtering by that finds the account MAS made for it.
export async function findUserId(email) {
  const adminToken = await masAdminToken();
  const headers = { Authorization: `Bearer ${adminToken}` };
  const params = new URLSearchParams({ 'filter[subject]': email });
  const linkRes = await fetch(`${MAS_URL}/api/admin/v1/upstream-oauth-links?${params}`, { headers });
  if (!linkRes.ok) throw new Error(`upstream-oauth-link lookup failed: ${linkRes.status}`);
  const { data: links } = await linkRes.json();
  if (!links.length) return null; // no account linked to this email yet

  const userRes = await fetch(`${MAS_URL}/api/admin/v1/users/${links[0].attributes.user_id}`, { headers });
  if (!userRes.ok) throw new Error(`MAS user lookup failed: ${userRes.status}`);
  const { data: user } = await userRes.json();
  if (user.attributes.deactivated_at) return null; // deactivated — nothing to sync into

  return `@${user.attributes.username}:${MATRIX_DOMAIN}`;
}

// True when MAS already has an account with this localpart — deactivated
// ones included, since MAS never hands a name out twice. Throws when MAS
// can't be asked (never answers "free" on a failure); with no MAS
// configured at all there's nothing to collide with.
export async function matrixUsernameTaken(username) {
  if (!MAS_URL) return false;
  const adminToken = await masAdminToken();
  const res = await fetch(`${MAS_URL}/api/admin/v1/users/by-username/${encodeURIComponent(username)}`, {
    headers: { Authorization: `Bearer ${adminToken}` },
  });
  if (res.status === 404) return false;
  if (!res.ok) throw new Error(`MAS username lookup failed: ${res.status}`);
  return true;
}

async function masAdminToken() {
  const res = await fetch(`${MAS_URL}/oauth2/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      scope: 'urn:mas:admin',
      client_id: MAS_ADMIN_CLIENT_ID,
      client_secret: MAS_ADMIN_CLIENT_SECRET,
    }),
  });
  if (!res.ok) throw new Error(`MAS admin token request failed: ${res.status}`);
  const { access_token } = await res.json();
  return access_token;
}

// MAS's personal-sessions API wants the target's own MAS user id (a ULID),
// not their Matrix ID — the only way to get that is by localpart, via MAS's
// own admin API (not Synapse's).
async function masUserUlid(masAdminAccessToken, mxid) {
  const localpart = mxid.replace(/^@/, '').split(':')[0];
  const res = await fetch(`${MAS_URL}/api/admin/v1/users/by-username/${encodeURIComponent(localpart)}`, {
    headers: { Authorization: `Bearer ${masAdminAccessToken}` },
  });
  if (!res.ok) throw new Error(`MAS user lookup failed: ${res.status}`);
  const { data } = await res.json();
  return data.id;
}

// Short-lived impersonation via MAS's "personal sessions" admin API — used
// by syncMatrixProfile's avatar upload below to act as a specific user
// (upload media, set their avatar) without ever holding their real access
// token. This replaces Synapse's own admin
// "login as a user" endpoint, which stops existing once MAS delegation is
// enabled (confirmed live against this deployment: that endpoint now
// answers `404 M_UNRECOGNIZED` — Synapse no longer issues access tokens
// itself at all). Always close() when done — this revokes the session
// server-side, not just logs it out.
export async function impersonate(userId) {
  const adminToken = await masAdminToken();
  const actorUserId = await masUserUlid(adminToken, userId);
  // The `api:*` scope alone isn't enough — confirmed live: Synapse's
  // RoomSendEventRestServlet throws `AssertionError: Requester must have an
  // access_token_id` without a device also attached to the session, which
  // only happens with an explicit device scope too (this is what a normal
  // login token gets automatically; a personal session doesn't unless asked).
  const deviceId = randomBytes(5).toString('hex').toUpperCase();
  const res = await fetch(`${MAS_URL}/api/admin/v1/personal-sessions`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      actor_user_id: actorUserId,
      human_name: `metroon impersonation (${userId})`,
      scope: `urn:matrix:org.matrix.msc2967.client:api:* urn:matrix:org.matrix.msc2967.client:device:${deviceId}`,
      expires_in: 300,
    }),
  });
  if (!res.ok) throw new Error(`personal session creation failed: ${res.status}`);
  const { data } = await res.json();
  const token = data.attributes.access_token;
  const sessionId = data.id;
  let closed = false;
  return {
    token,
    async close() {
      if (closed) return;
      closed = true;
      await fetch(`${MAS_URL}/api/admin/v1/personal-sessions/${encodeURIComponent(sessionId)}/revoke`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${adminToken}` },
      }).catch(() => {});
    },
  };
}

export async function syncMatrixProfile({ email, name, avatar }) {
  if (!MATRIX_HOMESERVER_URL || !MATRIX_ADMIN_TOKEN) return;
  try {
    const userId = await findUserId(email);
    if (!userId) return; // no Matrix account for this email yet — nothing to update

    let avatarUrl;
    if (avatar) {
      // Uploading media is a client-server (not admin) API call, so it has
      // to run as the target user.
      const imp = await impersonate(userId);
      try {
        const uploadRes = await fetch(`${MATRIX_HOMESERVER_URL}/_matrix/media/v3/upload?filename=avatar`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${imp.token}`, 'Content-Type': avatar.contentType },
          body: avatar.buffer,
        });
        if (!uploadRes.ok) throw new Error(`avatar upload failed: ${uploadRes.status}`);
        ({ content_uri: avatarUrl } = await uploadRes.json());
      } finally {
        await imp.close();
      }
    }

    const body = { displayname: name };
    if (avatarUrl) body.avatar_url = avatarUrl;
    const putRes = await adminFetch(`/_synapse/admin/v2/users/${encodeURIComponent(userId)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!putRes.ok) throw new Error(`profile update failed: ${putRes.status}`);
  } catch (err) {
    console.error('matrix profile sync failed:', err);
  }
}
