// Drives a bridge bot's own chat-command login flow (login-qr, login qr,
// login app — see docs/PROPOSTA-LOGIN-WEB.md) on the student's behalf, so
// /propylaia can show the QR code / credential form directly instead of
// the student having to find and DM their own numbered bot in Element.
// Everything here acts as the bridge slot's OWNER via short-lived
// impersonation (matrix-sync.js's impersonate()) — never as a separate
// identity — so it needs no new bridge.permissions grant beyond what
// apply_pool_config already writes for the owner.
const { MATRIX_HOMESERVER_URL, MATRIX_ADMIN_TOKEN } = process.env;

// The literal command each bridge type's bot understands to kick off its
// own login flow — confirmed against each bridge's actual source this
// session (see docs/PROPOSTA-LOGIN-WEB.md): all three still answer to the
// legacy chat-command interface even where a newer HTTP provisioning API
// also exists (whatsapp/slack), which is why one mechanism covers all three.
export const LOGIN_COMMANDS = {
  discord: 'login-qr',
  whatsapp: 'login qr',
  slack: 'login app',
};

async function clientFetch(token, pathname, options = {}) {
  const res = await fetch(`${MATRIX_HOMESERVER_URL}${pathname}`, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${token}` },
  });
  return res;
}

async function adminFetch(pathname, options = {}) {
  const res = await fetch(`${MATRIX_HOMESERVER_URL}${pathname}`, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${MATRIX_ADMIN_TOKEN}` },
  });
  return res;
}

// Admin room-membership API works by room id regardless of whether the
// admin account itself is a member — unlike the client-server API, which
// would need the impersonated owner to already be joined (true only AFTER
// this function confirms it).
async function roomMembers(roomId) {
  const res = await adminFetch(`/_synapse/admin/v1/rooms/${encodeURIComponent(roomId)}/members`);
  if (!res.ok) throw new Error(`room members lookup failed: ${res.status}`);
  const body = await res.json();
  return body.members || [];
}

async function waitForBotJoin(roomId, botMxid, { attempts = 10, delayMs = 500 } = {}) {
  for (let i = 0; i < attempts; i++) {
    const members = await roomMembers(roomId);
    if (members.includes(botMxid)) return true;
    await new Promise((r) => setTimeout(r, delayMs));
  }
  return false;
}

// Reuses the room from a previous session if the bot is (still) in it;
// otherwise opens a fresh 1:1 and waits for the bot to actually join
// before returning — sending the login command any earlier would land in
// a room the bot doesn't yet consider itself part of (see
// docs/PROPOSTA-LOGIN-WEB.md, "junção assíncrona").
export async function ensureLoginRoom({ token, existingRoomId, botMxid, ownerMxid }) {
  if (existingRoomId) {
    const members = await roomMembers(existingRoomId);
    // Both have to still be in the room — the bot alone isn't enough: if the
    // OWNER left (e.g. left the auto-created Discord space, which can take
    // the room with it), sending as them into a cached room they're no
    // longer part of fails with 403, not something worth caching past.
    if (members.includes(botMxid) && members.includes(ownerMxid)) return existingRoomId;
  }
  const createRes = await clientFetch(token, '/_matrix/client/v3/createRoom', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ is_direct: true, invite: [botMxid], preset: 'trusted_private_chat' }),
  });
  if (!createRes.ok) throw new Error(`createRoom failed: ${createRes.status}`);
  const { room_id: roomId } = await createRes.json();
  const joined = await waitForBotJoin(roomId, botMxid);
  if (!joined) {
    throw new Error(
      `${botMxid} não entrou na sala — confira se "bridgectl setup" e "systemctl --user enable --now" já rodaram nessa ponte`
    );
  }
  return roomId;
}

let txnCounter = 0;

export async function sendMessage(token, roomId, body) {
  const txnId = `bridge-login-${Date.now()}-${txnCounter++}`;
  const res = await clientFetch(token, `/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/send/m.room.message/${txnId}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ msgtype: 'm.text', body }),
  });
  if (!res.ok) throw new Error(`send message failed: ${res.status}`);
}

// Downloads a bot-sent mxc:// (the QR code image) using the same
// impersonated token that read it — the browser never gets a Matrix
// access token of its own, this is the only thing that touches media.
export async function downloadMedia(token, mxc) {
  const m = /^mxc:\/\/([^/]+)\/(.+)$/.exec(mxc);
  if (!m) throw new Error('mxc inválido');
  const [, serverName, mediaId] = m;
  const res = await clientFetch(token, `/_matrix/client/v1/media/download/${encodeURIComponent(serverName)}/${encodeURIComponent(mediaId)}`);
  if (!res.ok) throw new Error(`media download failed: ${res.status}`);
  return { contentType: res.headers.get('content-type') || 'application/octet-stream', buffer: Buffer.from(await res.arrayBuffer()) };
}

async function recentBotEvent(token, roomId, botMxid, sinceTs) {
  const res = await clientFetch(token, `/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/messages?dir=b&limit=20`);
  if (!res.ok) throw new Error(`messages lookup failed: ${res.status}`);
  const { chunk = [] } = await res.json();
  return chunk.find((e) => e.sender === botMxid && e.origin_server_ts > sinceTs && e.type === 'm.room.message') || null;
}

// Latest message from the bot itself, after `sinceTs` — always "the most
// recent one", never a diff against what a previous call already returned,
// so this naturally tracks a multi-step flow (e.g. slack's two token
// prompts) without any extra state beyond loginStartedAt.
export async function latestBotMessage(token, roomId, botMxid, sinceTs) {
  const event = await recentBotEvent(token, roomId, botMxid, sinceTs);
  if (!event) return null;
  const { msgtype, body, url } = event.content || {};
  if (msgtype === 'm.image' && url) return { type: 'image', mxc: url };
  return { type: 'text', text: body || '' };
}

// For commands that reply near-instantly (guilds status/bridge/unbridge —
// unlike login, which can wait on a human scanning a QR code) — sends the
// command, then polls briefly server-side instead of leaving the polling to
// the browser, since callers just want the one reply.
export async function sendCommandAndWait(token, roomId, botMxid, command, { attempts = 10, delayMs = 500 } = {}) {
  const sinceTs = Date.now() - 500;
  await sendMessage(token, roomId, command);
  for (let i = 0; i < attempts; i++) {
    await new Promise((r) => setTimeout(r, delayMs));
    const event = await recentBotEvent(token, roomId, botMxid, sinceTs);
    if (event) return event.content || {};
  }
  return null;
}

// Parses mautrix-discord's `guilds status` reply — confirmed against its
// actual source (fnListGuilds in commands.go): an HTML <ul><li> list, each
// item "<li>[<img.../>]NAME (<code>ID</code>) - MODE</li>". No parser
// dependency added just for this — same regex-on-known-format approach the
// rest of this file already uses on hand-editable YAML.
const GUILD_LIST_ITEM = /<li>(?:<img[^>]*>\s*)?([^(<]+?)\s*\(<code>(\d+)<\/code>\)\s*-\s*([^<]+)<\/li>/g;

function unescapeHtml(s) {
  return s.replace(/&amp;|&lt;|&gt;|&quot;|&#39;/g, (m) => ({
    '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'",
  }[m]));
}

export function parseGuildList(content) {
  const html = content?.formatted_body || '';
  return [...html.matchAll(GUILD_LIST_ITEM)].map(([, name, id, mode]) => {
    const trimmedMode = mode.trim();
    return {
      id,
      name: unescapeHtml(name.trim()),
      mode: trimmedMode,
      bridged: trimmedMode.toLowerCase() !== 'never bridge messages',
    };
  });
}
