// Compares the full name saved in metroon with each person's display name in
// Matrix and, with --apply, sets Matrix's to metroon's. New accounts get
// metroon's name from MAS when they're created; this is for the ones that
// already existed. Nothing is written without --apply.
//
//   docker exec metroon node src/resync-names.js
//   docker exec metroon node src/resync-names.js --apply
import { Allowlist } from './allowlist.js';
import { findUserId, syncMatrixProfile } from './matrix-sync.js';
import { Profiles } from './profiles.js';

const { DATA_DIR = '/data', ALLOWLIST_KEY, ADMIN_EMAIL, MATRIX_HOMESERVER_URL, MATRIX_ADMIN_TOKEN } = process.env;
const apply = process.argv.includes('--apply');

const allowlist = new Allowlist(`${DATA_DIR}/allowlist.enc`, ALLOWLIST_KEY);
const profiles = new Profiles(DATA_DIR);
const emails = [...new Set([ADMIN_EMAIL.toLowerCase(), ...allowlist.list()])];

for (const email of emails) {
  const name = profiles.get(email)?.name;
  if (!name) { console.log(`${email}\t-\tsem nome salvo no metroon`); continue; }
  const mxid = await findUserId(email);
  if (!mxid) { console.log(`${email}\t-\tsem conta no Matrix ainda (o nome "${name}" será usado na criação)`); continue; }
  const res = await fetch(`${MATRIX_HOMESERVER_URL}/_synapse/admin/v2/users/${encodeURIComponent(mxid)}`, {
    headers: { Authorization: `Bearer ${MATRIX_ADMIN_TOKEN}` },
  });
  if (!res.ok) { console.log(`${email}\t${mxid}\terro ao ler o perfil (${res.status})`); continue; }
  const current = (await res.json()).displayname || '';
  if (current === name) { console.log(`${email}\t${mxid}\tigual ("${name}")`); continue; }
  console.log(`${email}\t${mxid}\tMatrix: "${current}" → metroon: "${name}"\t${apply ? 'aplicando' : 'seria aplicado'}`);
  if (apply) await syncMatrixProfile({ email, name });
}
