// Pushes a profile edit into Matrix, using Synapse's admin API — best
// effort, never throws (a sync failure here shouldn't stop someone from
// saving their own profile, and this also has to behave when Matrix isn't
// deployed at all yet, which is why every step no-ops quietly if the two
// env vars below aren't set).
import { randomBytes } from 'node:crypto';

const {
  MATRIX_HOMESERVER_URL, MATRIX_ADMIN_TOKEN,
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
// localpart is user-suggested (see docs/GOOGLE-SSO.md), so the only
// reliable way to find "the Matrix account for this email" is Synapse's own
// threepid index rather than guessing a user id from the email.
export async function findUserId(email) {
  const res = await adminFetch(`/_synapse/admin/v1/threepid/email/users/${encodeURIComponent(email)}`, {});
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`threepid lookup failed: ${res.status}`);
  const body = await res.json();
  return body.user_id || null;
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

// Short-lived impersonation via MAS's "personal sessions" admin API — reused
// by bridge-login.js (and syncMatrixProfile's avatar upload below) to act as
// a specific user (create/read/send in a room, upload media) without ever
// holding their real access token. This replaces Synapse's own admin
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
