// Pushes a profile edit into praxis.md — best effort, never throws, and
// quietly no-ops if the env vars below aren't set (same reasoning as
// matrix-sync.js/forgejo-sync.js). Unlike those two, praxis.md has no admin
// API of its own to look up or impersonate accounts, so this calls a small
// internal endpoint (see praxis.md's app/main.py, /api/internal/profile-sync)
// that praxis.md itself guards with a shared secret and its own
// find_username_by_email lookup.
const { PRAXIS_URL, PRAXIS_INTERNAL_SYNC_SECRET } = process.env;

export async function syncPraxisProfile({ email, name, avatar }) {
  if (!PRAXIS_URL || !PRAXIS_INTERNAL_SYNC_SECRET) return;
  try {
    const photo = avatar ? `data:${avatar.contentType};base64,${avatar.buffer.toString('base64')}` : undefined;
    const res = await fetch(`${PRAXIS_URL}/api/internal/profile-sync`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Internal-Secret': PRAXIS_INTERNAL_SYNC_SECRET },
      body: JSON.stringify({ email, full_name: name, photo }),
    });
    if (!res.ok) throw new Error(`profile sync failed: ${res.status}`);
  } catch (err) {
    console.error('praxis profile sync failed:', err);
  }
}
