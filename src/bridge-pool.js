import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import path from 'node:path';

// Bulk-preregistered bridge appservices, one pool per bridge type that
// ships an "everyone on this homeserver is allowed" default in its own
// upstream docs (confirmed for mautrix-discord/slack/whatsapp — see
// docs/ADICIONAR-PONTE.md "Pool de pontes" for why: it lets adding a new
// person to an ALREADY-INSTALLED bridge type cost nothing server-side,
// without giving up the one-appservice-per-person isolation that keeps
// each person's bridge running on their own machine, over their own
// outbound IP to Discord/etc. — see the WIREGUARD.md rationale note this
// mirrors).
//
// Each slot is keyed by the WireGuard IP suffix (2..N) the person already
// owns via wireguard.js — reusing that stable, already-live-syncable
// address instead of inventing a second identity/claim scheme. A slot's
// `url` is fixed forever at generation time: whoever ends up with that
// WireGuard IP is, by construction, whoever the slot belongs to. There is
// deliberately no separate "claim"/"release" state to get out of sync with
// wireguard.js's own bookkeeping.
const BRIDGE_PORTS = { discord: 29334, slack: 29335, whatsapp: 29336, signal: 29337 };
const SUBNET_PREFIX = '10.10.0.';
const INITIAL_POOL_SIZE = 100; // suffixes 2..101 — see docs/ADICIONAR-PONTE.md

export class BridgePool {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'bridge-pool.json');
    this.pool = existsSync(this.file) ? JSON.parse(readFileSync(this.file, 'utf8')) : {};
    let changed = false;
    for (const bridgeType of Object.keys(BRIDGE_PORTS)) {
      if (!this.pool[bridgeType]) this.pool[bridgeType] = {};
      if (Object.keys(this.pool[bridgeType]).length === 0) {
        this._generateRange(bridgeType, 2, INITIAL_POOL_SIZE + 1);
        changed = true;
      }
    }
    if (changed) this._save();
  }

  _save() {
    writeFileSync(this.file, JSON.stringify(this.pool, null, 2), { mode: 0o600 });
  }

  // Idempotent per suffix — never regenerates (and so never invalidates)
  // an existing slot's as_token/hs_token.
  _generateRange(bridgeType, fromSuffix, toSuffix) {
    const port = BRIDGE_PORTS[bridgeType];
    for (let suffix = fromSuffix; suffix <= toSuffix; suffix++) {
      if (this.pool[bridgeType][suffix]) continue;
      const n = String(suffix).padStart(3, '0');
      this.pool[bridgeType][suffix] = {
        id: `${bridgeType}-slot-${n}`,
        as_token: randomBytes(32).toString('hex'),
        hs_token: randomBytes(32).toString('hex'),
        usernameLocalpartRegex: `${bridgeType}_s${n}_.+`,
        usernameTemplate: `${bridgeType}_s${n}_{{.}}`,
        botUsername: `${bridgeType}bot_s${n}`,
        url: `http://${SUBNET_PREFIX}${suffix}:${port}`,
      };
    }
  }

  bridgeTypes() {
    return Object.keys(BRIDGE_PORTS);
  }

  capacity(bridgeType) {
    return Object.keys(this.pool[bridgeType] || {}).length;
  }

  claimedCount(bridgeType) {
    return Object.values(this.pool[bridgeType] || {}).filter((s) => s.claimedBy).length;
  }

  // Adds `count` more slots right after the current highest suffix — a
  // rare, batch, admin-triggered operation (see /admin), not something
  // that happens per person. Doesn't touch Synapse itself: still needs
  // exportBundle()'s output applied by hand (docs/ADICIONAR-PONTE.md).
  expand(bridgeType, count) {
    const current = Object.keys(this.pool[bridgeType] || {}).map(Number);
    const from = (current.length ? Math.max(...current) : 1) + 1;
    const to = from + count - 1;
    this._generateRange(bridgeType, from, to);
    this._save();
    return { from, to };
  }

  // A person's slot for a bridge type is simply whichever pre-generated
  // entry matches their own WireGuard IP suffix — see the module comment.
  getSlot(bridgeType, wireguardIp) {
    const suffix = Number(wireguardIp.split('.').pop());
    return this.pool[bridgeType]?.[suffix] || null;
  }

  markClaimed(bridgeType, wireguardIp, email) {
    const suffix = Number(wireguardIp.split('.').pop());
    const slot = this.pool[bridgeType]?.[suffix];
    if (!slot) return;
    slot.claimedBy = email;
    slot.claimedAt = new Date().toISOString();
    this._save();
  }

  // ownerMxid, when known, adds a NON-exclusive namespace for exactly that
  // one account: it's what lets the slot's own as_token act as its owner
  // (double puppeting, docs/ADICIONAR-PONTE.md) — and nobody else. The copy
  // the person keeps is only a mirror; what makes it work is the same line in
  // the server's copy (agorae/playbooks/bridge-owner-namespace.yml).
  formatRegistrationYaml(slot, ownerMxid = null) {
    const ownerNamespace = ownerMxid
      ? `    - exclusive: false\n      regex: '${ownerMxid.replace(/\./g, '\\.')}'\n`
      : '';
    return `id: ${slot.id}
url: ${slot.url}
as_token: "${slot.as_token}"
hs_token: "${slot.hs_token}"
sender_localpart: ${slot.botUsername}
namespaces:
  users:
    - exclusive: true
      regex: '@${slot.usernameLocalpartRegex}:agorae\\.dedyn\\.io'
${ownerNamespace}  aliases: []
  rooms: []
rate_limited: false
# MSC2409 to-device push — without this Synapse never delivers the Olm/
# Megolm key-sharing events this appservice needs, even though the bridge's
# own config.yaml turns on encryption.appservice (bridgectl's
# apply_house_style). Confirmed missing live on every already-issued pool
# slot — this only fixes slots generated from here on; already-deployed
# registration.yaml files on the server need the same line added by hand
# and Synapse restarted (see docs/ADICIONAR-PONTE.md).
de.sorunome.msc2409.push_ephemeral: true
receive_ephemeral: true
# Our homeserver delegates auth to MAS (matrix_authentication_service_enabled:
# true), which doesn't serve the classic m.login.application_service login
# flow bridges normally use to create their crypto device — confirmed live
# ("homeserver does not support appservice login" at bridge startup). MSC4190
# is the replacement, and Synapse only allows it for an appservice whose own
# registration declares this capability (mirrors how the upstream
# matrix-docker-ansible-deploy roles always pair this with MAS + bridge
# encryption — see matrix_bridges_msc4190_enabled in agorae's vendored
# ansible/roles/custom/matrix-base/defaults/main.yml). Same rollout gap as
# push_ephemeral above: only new slots get this from here on; already-issued
# ones need the same line added by hand and Synapse restarted.
io.element.msc4190: true
# MSC3202 — makes Synapse include device-list changes (and one-time-key
# counts) in the transactions it sends this appservice. Without it the
# bridge never learns a user got a new Element session, keeps sharing
# Megolm keys only with the devices it saw the first time, and everything
# it bridges shows "Unable to decrypt message" on the newer session —
# even with the homeserver-wide msc3202_transaction_extensions flag on,
# which only takes effect for registrations declaring this. Already-issued
# slots need the same line added by hand and Synapse restarted.
org.matrix.msc3202: true
`;
  }

  // Everything the admin needs to apply a range to Synapse by hand — the
  // registration.yaml files (concatenated, one marker line each) plus the
  // vars.yml snippet for the two lists in
  // inventory/host_vars/boule.agorae.dedyn.io/vars.yml. See
  // docs/ADICIONAR-PONTE.md "Pool de pontes".
  exportBundle(bridgeType, fromSuffix, toSuffix) {
    const slots = [];
    for (let suffix = fromSuffix; suffix <= toSuffix; suffix++) {
      if (this.pool[bridgeType]?.[suffix]) slots.push({ suffix, slot: this.pool[bridgeType][suffix] });
    }
    const files = slots
      .map(({ slot }) => `--- ${slot.id}.yaml ---\n${this.formatRegistrationYaml(slot)}`)
      .join('\n');
    const volumeLines = slots
      .map(({ slot }) => `  - src: "/opt/external-bridges/${slot.id}.yaml"\n    dst: "/matrix-external-bridges/${slot.id}.yaml"\n    options: "ro"`)
      .join('\n');
    const appserviceLines = slots.map(({ slot }) => `  - "/matrix-external-bridges/${slot.id}.yaml"`).join('\n');
    return {
      files,
      varsSnippet: `matrix_synapse_container_additional_volumes:\n${volumeLines}\n\nmatrix_synapse_app_service_config_files:\n${appserviceLines}`,
    };
  }
}
