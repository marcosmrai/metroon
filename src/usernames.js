// Matrix usernames are decided here, in metroon, and forced onto the MAS
// account (`preferred_username` claim) — so this is the one place that has
// to make sure a name is well formed, isn't one the bridges own, and isn't
// already taken by anyone or anything.

export const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;
export const USERNAME_HINT = '2 a 32 caracteres: letras minúsculas, números, ponto, hífen ou underscore, começando por letra ou número';

// Names that belong to the platform itself. The bridge prefixes are
// derived from the bridge types, so a new type reserves its own ghosts
// (`slack_s002_…`) and bot (`slackbot_s002`) automatically.
const RESERVED_NAMES = new Set([
  'admin', 'administrator', 'root', 'system', 'support', 'moderator', 'mod',
  'metroon', 'matrix', 'synapse', 'mas', 'praxis', 'archeion', 'stoa',
  'forgejo', 'propylaia', 'agorae', 'bridge', 'bot', 'noreply',
]);

export function reservedReason(username, bridgeTypes = []) {
  if (RESERVED_NAMES.has(username)) return `"${username}" é um nome reservado.`;
  for (const type of bridgeTypes) {
    if (username.startsWith(`${type}_`) || username.startsWith(`${type}bot`)) {
      return `nomes começando com "${type}_" ou "${type}bot" são reservados para a ponte de ${type}.`;
    }
  }
  return null;
}

// Every place a name can already be spoken for, cheapest first:
//  - another email's entry in the allowlist,
//  - another person's signup request that's pending or approved,
//  - an account that already exists in Matrix (MAS) — belonging to someone
//    other than this email (an existing user re-confirming their own name
//    is fine).
// `matrix` is { isTaken(username), ownedBy(username, email) }; it throws if
// MAS can't be reached, and callers must treat that as "try again", never as
// "free".
export async function checkUsername(raw, { email, allowlist, signups, bridgeTypes, matrix, ignoreRequestId = null }) {
  const username = String(raw || '').trim().toLowerCase();
  const fail = (reason) => ({ ok: false, username, reason });

  if (!USERNAME_RE.test(username)) return fail(`Nome de usuário inválido — ${USERNAME_HINT}.`);
  const reserved = reservedReason(username, bridgeTypes);
  if (reserved) return fail(`Nome de usuário inválido — ${reserved}`);

  const mine = String(email || '').toLowerCase();
  const holder = allowlist.emailOfUsername(username);
  if (holder && holder !== mine) return fail(`O nome de usuário "${username}" já está em uso.`);

  const requests = [...signups.listRequests('pending'), ...signups.listRequests('approved')];
  if (requests.some((r) => r.id !== ignoreRequestId && r.username === username && r.email.toLowerCase() !== mine)) {
    return fail(`O nome de usuário "${username}" já foi pedido por outra pessoa.`);
  }

  if (matrix && await matrix.isTaken(username) && !(await matrix.ownedBy(username, mine))) {
    return fail(`O nome de usuário "${username}" já existe no Matrix.`);
  }
  return { ok: true, username };
}

// For allowlist entries from before usernames were recorded: the same
// suggestion MAS used to derive on its own (the email's local part), cleaned
// up to fit the rules above. Only a fallback so the claim is never empty —
// the entries that matter are backfilled with their real names.
export function suggestFromEmail(email) {
  const local = String(email || '').split('@')[0].toLowerCase().replace(/[^a-z0-9._-]/g, '');
  return local.replace(/^[^a-z0-9]+/, '').slice(0, 32);
}
