// Sets the Matrix username of someone already on the allowlist (or the
// admin) who has none yet — e.g. a person added before usernames existed and
// who hasn't made a Matrix account. Same checks as the admin form: format,
// reserved names, duplicates (allowlist, signup requests, MAS). Refuses to
// change a name that's already set, since the Matrix account is permanent.
//
//   docker exec metroon node src/set-username.js <email> <username>
import { Allowlist } from './allowlist.js';
import { findUserId, matrixUsernameTaken } from './matrix-sync.js';
import { BridgePool } from './bridge-pool.js';
import { SignupRequests } from './signup.js';
import { checkUsername } from './usernames.js';

const { DATA_DIR = '/data', ALLOWLIST_KEY, ADMIN_EMAIL, MATRIX_DOMAIN = 'agorae.dedyn.io' } = process.env;
const [emailArg, usernameArg] = process.argv.slice(2);
if (!emailArg || !usernameArg) {
  console.error('uso: node src/set-username.js <email> <username>');
  process.exit(2);
}
const email = emailArg.toLowerCase();

const allowlist = new Allowlist(`${DATA_DIR}/allowlist.enc`, ALLOWLIST_KEY);
if (email !== ADMIN_EMAIL.toLowerCase() && !allowlist.has(email)) {
  console.error(`${email} não está na allowlist — adicione em /admin primeiro.`);
  process.exit(1);
}
const current = allowlist.usernameOf(email);
if (current) {
  console.error(`${email} já tem o usuário "${current}" — não altero.`);
  process.exit(1);
}
const mxid = await findUserId(email);
if (mxid) {
  console.error(`${email} já tem conta no Matrix (${mxid}) — use backfill-usernames.js para registrar o nome real.`);
  process.exit(1);
}

const check = await checkUsername(usernameArg, {
  email,
  allowlist,
  signups: new SignupRequests(DATA_DIR),
  bridgeTypes: new BridgePool(DATA_DIR).bridgeTypes(),
  matrix: { isTaken: matrixUsernameTaken, ownedBy: async (username, e) => (await findUserId(e)) === `@${username}:${MATRIX_DOMAIN}` },
});
if (!check.ok) {
  console.error(`Recusado: ${check.reason}`);
  process.exit(1);
}
allowlist.setUsername(email, check.username);
console.log(`${email} → @${check.username}:${MATRIX_DOMAIN}`);
