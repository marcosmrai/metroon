import { slotOfIp } from './releases.js';

// Everything metroon knows about one person, gathered from the stores that
// each keep their own slice of it (allowlist, profiles, signup requests,
// WireGuard peers, the bridge pool and bridge releases) — for the admin's
// list and detail pages. Read-only: nothing here changes any store.

// The name to show for someone: their own profile name, else the name they
// typed on their signup request, else nothing (only the email is known).
export function displayName(email, { profiles, signups }) {
  const key = email.toLowerCase();
  const profileName = profiles.get(key)?.name;
  if (profileName) return profileName;
  const request = signups.listRequests().find((r) => r.email.toLowerCase() === key && r.name);
  return request?.name || null;
}

export function personDetails(email, { allowlist, profiles, signups, peers, pool, releases, adminEmail }) {
  const key = email.toLowerCase();
  const profile = profiles.get(key);
  const requests = signups.listRequests().filter((r) => r.email.toLowerCase() === key);
  const peer = peers.byEmail[key] || null;
  const username = allowlist.usernameOf(key);

  let bridges = null;
  if (peer) {
    const slot = slotOfIp(peer.ip);
    const release = releases.get(key);
    const claimed = pool.bridgeTypes().filter((type) => pool.getSlot(type, peer.ip)?.claimedBy?.toLowerCase() === key);
    bridges = {
      slot,
      claimed,
      release: !username ? 'blocked' : releases.isReleased(key, username, slot) ? 'released' : 'pending',
      releasedAt: release?.releasedAt || null,
    };
  }

  return {
    email: key,
    isAdmin: key === adminEmail.toLowerCase(),
    allowed: key === adminEmail.toLowerCase() || allowlist.has(key),
    addedAt: allowlist.addedOn(key),
    name: displayName(key, { profiles, signups }),
    username,
    hasAvatar: !!profile?.avatarExt,
    profileUpdatedAt: profile?.updatedAt || null,
    requests: requests.map((r) => ({ name: r.name, username: r.username, createdAt: r.createdAt, status: r.status })),
    vpn: peer ? { ip: peer.ip, hasKey: !!peer.publicKey, updatedAt: peer.updatedAt || null } : null,
    bridges,
  };
}
