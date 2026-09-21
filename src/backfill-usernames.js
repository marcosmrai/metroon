// One-off: records, for everyone who already has a Matrix account, the
// username that account really has — so the `preferred_username` claim
// metroon sends to MAS matches it from now on. Nothing is written unless
// --apply is given; without it this only prints what it would do.
//
//   docker exec metroon node src/backfill-usernames.js            # preview
//   docker exec metroon node src/backfill-usernames.js --apply
//   docker restart metroon                                        # after --apply
//
// The restart matters: the running server keeps the allowlist in memory and
// would otherwise write its old copy (without these names) back to disk.
import { Allowlist } from './allowlist.js';
import { findUserId } from './matrix-sync.js';

const { DATA_DIR = '/data', ALLOWLIST_KEY, ADMIN_EMAIL } = process.env;
const apply = process.argv.includes('--apply');

const allowlist = new Allowlist(`${DATA_DIR}/allowlist.enc`, ALLOWLIST_KEY);
const emails = [...new Set([ADMIN_EMAIL.toLowerCase(), ...allowlist.list()])];

let changed = 0;
for (const email of emails) {
  const current = allowlist.usernameOf(email);
  if (current) {
    console.log(`${email}\t@${current}\t(já definido)`);
    continue;
  }
  const mxid = await findUserId(email);
  if (!mxid) {
    console.log(`${email}\t-\tsem conta no Matrix ainda — defina o usuário ao adicionar/aprovar`);
    continue;
  }
  const localpart = mxid.replace(/^@/, '').split(':')[0];
  const holder = allowlist.emailOfUsername(localpart);
  if (holder && holder !== email) {
    console.log(`${email}\t${mxid}\tCONFLITO: "${localpart}" já está registrado para ${holder} — não gravado`);
    continue;
  }
  console.log(`${email}\t${mxid}\t${apply ? 'gravado' : 'seria gravado'}`);
  if (apply) allowlist.setUsername(email, localpart);
  changed += 1;
}
console.log(apply ? `\n${changed} usuário(s) gravado(s).` : `\n${changed} usuário(s) seriam gravados. Rode com --apply para gravar.`);
