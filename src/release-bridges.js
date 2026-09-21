// What agorae's playbooks/liberar-pontes.yml runs inside the metroon
// container (docker exec metroon node src/release-bridges.js ...):
//
//   list                                 JSON with who is pending / blocked / released
//   mark <email>:<owner>:<slot> ...      records that the server was updated for those people
//
// `mark` only accepts exactly what `list` currently reports as pending, so a
// username or IP that changed while the admin was confirming can't be marked
// as applied by mistake.
import { Allowlist } from './allowlist.js';
import { BridgeReleases, releaseStatus } from './releases.js';
import { WireguardPeers } from './wireguard.js';

const { DATA_DIR = '/data', ALLOWLIST_KEY } = process.env;
const allowlist = new Allowlist(`${DATA_DIR}/allowlist.enc`, ALLOWLIST_KEY);
const releases = new BridgeReleases(DATA_DIR);
const status = () => releaseStatus({ peers: new WireguardPeers(DATA_DIR), allowlist, releases });

const [command, ...args] = process.argv.slice(2);
if (command === 'list') {
  console.log(JSON.stringify(status()));
} else if (command === 'mark' && args.length) {
  const { pending } = status();
  const requested = args.map((a) => {
    const [email, owner, slot] = a.split(':');
    return { email: (email || '').toLowerCase(), owner, slot };
  });
  const unknown = requested.filter((r) => !pending.some((p) => p.email === r.email && p.owner === r.owner && p.slot === r.slot));
  if (unknown.length) {
    console.error(`Não estão pendentes (ou mudaram desde a lista): ${unknown.map((u) => `${u.email}:${u.owner}:${u.slot}`).join(', ')}`);
    process.exit(1);
  }
  for (const r of requested) {
    releases.release(r);
    console.log(`liberado: ${r.email} → @${r.owner} (slot ${r.slot})`);
  }
} else {
  console.error('uso: node src/release-bridges.js list | mark <email>:<owner>:<slot> ...');
  process.exit(2);
}
