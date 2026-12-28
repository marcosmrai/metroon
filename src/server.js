import crypto from 'node:crypto';
import { createReadStream, existsSync, readFileSync } from 'node:fs';
import { bodyParser } from '@koa/bodyparser';
import multer from '@koa/multer';
import Router from '@koa/router';
import Provider from 'oidc-provider';
import { Allowlist } from './allowlist.js';
import { syncForgejoProfile } from './forgejo-sync.js';
import { syncPraxisProfile } from './praxis-sync.js';
import { googleAuthUrl, googleExchangeCode } from './google.js';
import { loadOrCreateJwks } from './jwks.js';
import { escapeHtml, layout } from './layout.js';
import { syncMatrixProfile, findUserId, matrixUsernameTaken } from './matrix-sync.js';
import { Profiles } from './profiles.js';
import { SignupRequests } from './signup.js';
import { USERNAME_HINT, checkUsername, suggestFromEmail } from './usernames.js';
import { WireguardPeers, isValidWireguardPublicKey, syncPeerToHost } from './wireguard.js';
import { BridgePool } from './bridge-pool.js';
import { googleEmailVerified, isSameOrigin, safeNext, secretMatches } from './request-guards.js';
import { BridgeReleases, releaseStatus, slotOfIp } from './releases.js';
import { displayName, personDetails } from './people.js';

// The literal command each bridge type's bot understands to kick off its own
// login flow — sent by hand in the bot's own chat, not automated by metroon
// (see renderPropylaia's "Conecte sua conta" step: no server-side
// impersonation is used for this anymore, on purpose — the student talks to
// their own bot directly, in their own Matrix client).
const LOGIN_COMMANDS = { discord: 'login-qr', whatsapp: 'login qr', slack: 'login token', signal: 'login' };

const {
  ISSUER,
  PORT = '4000',
  DATA_DIR = '/data',
  ADMIN_EMAIL,
  COOKIE_SECRET,
  ALLOWLIST_KEY,
  GOOGLE_CLIENT_ID,
  GOOGLE_CLIENT_SECRET,
  CLIENTS_FILE = '/config/clients.json',
} = process.env;

for (const name of ['ISSUER', 'ADMIN_EMAIL', 'COOKIE_SECRET', 'ALLOWLIST_KEY', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET']) {
  if (!process.env[name]) throw new Error(`Missing required env var ${name}`);
}

const clients = JSON.parse(readFileSync(CLIENTS_FILE, 'utf8'));
const jwks = loadOrCreateJwks(`${DATA_DIR}/jwks.json`);
const allowlist = new Allowlist(`${DATA_DIR}/allowlist.enc`, ALLOWLIST_KEY);
const profiles = new Profiles(DATA_DIR);
const signups = new SignupRequests(DATA_DIR);
const wireguardPeers = new WireguardPeers(DATA_DIR);
const bridgePool = new BridgePool(DATA_DIR);
const bridgeReleases = new BridgeReleases(DATA_DIR);
const GOOGLE_REDIRECT_URI = `${ISSUER}/google/callback`;
const adminEmailLower = ADMIN_EMAIL.toLowerCase();
const SESSION_MAX_AGE = 30 * 24 * 60 * 60 * 1000; // 30 days — long-lived on purpose, see /login
const AVATAR_EXT_BY_MIME = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp' };
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 2 * 1024 * 1024 } });

const provider = new Provider(ISSUER, {
  jwks,
  clients,
  cookies: { keys: [COOKIE_SECRET] },
  claims: {
    openid: ['sub'],
    email: ['email', 'email_verified'],
    profile: ['name', 'picture', 'preferred_username'],
  },
  features: {
    devInteractions: { enabled: false },
  },
  async findAccount(ctx, id) {
    // Checked here, not only at login: oidc-provider reuses its own session
    // and grant without a new interaction, so without this a person removed
    // from the allowlist kept signing in to every client until that session
    // expired. An unknown account makes the provider ask for a fresh login
    // (which the interaction route then refuses) and fails token/userinfo.
    if (!isAllowed(String(id || '').toLowerCase())) return undefined;
    return {
      accountId: id,
      async claims() {
        const profile = profiles.get(id);
        return {
          sub: id,
          email: id,
          email_verified: true,
          // MAS forces this onto the Matrix account when it's created (the
          // `localpart` import in vars.yml), so it must always be present.
          preferred_username: allowlist.usernameOf(id) || suggestFromEmail(id),
          ...(profile?.name ? { name: profile.name } : {}),
          ...(profile?.avatarExt ? { picture: `${ISSUER}/avatar/${encodeURIComponent(id)}` } : {}),
        };
      },
    };
  },
  interactions: {
    // No local login form at all — every interaction goes straight to Google
    // (or, if there's already a metroon session, skips even that — see below).
    url(ctx, interaction) {
      return `/interaction/${interaction.uid}`;
    },
  },
  async renderError(ctx, out, error) {
    console.error('oidc-provider error:', out, error?.stack || error);
    ctx.type = 'json';
    ctx.body = out;
  },
});
provider.proxy = true;

// Custom routes are mounted directly on provider.app (its own Koa
// instance, wired up during `new Provider(...)` above) rather than a
// separate app wrapping provider.callback() — the latter is a plain
// node-style (req, res) handler, not Koa middleware, so calling it via
// app.use() inside a second Koa app breaks under the hood (this is also
// how oidc-provider's own examples mount custom routes).
const { app } = provider;
app.keys = [COOKIE_SECRET];

const router = new Router();

// Scoped to our own router only — never a global app.use(), which is what
// caused the bodyparser 499 bug (see the comment near the bottom).
router.use((ctx, next) => {
  console.log(`${ctx.method} ${ctx.path} session=${sessionEmail(ctx) || 'none'}`);
  return next();
});

// Every POST here is a browser form acting on the signed-in person's
// session: refuse one posted from another origin (see isSameOrigin).
router.use((ctx, next) => {
  if (ctx.method === 'POST' && !isSameOrigin(ISSUER, ctx.get('origin'), ctx.get('referer'))) {
    ctx.status = 403;
    ctx.body = 'Cross-site request refused.';
    return undefined;
  }
  return next();
});

function setPending(ctx, value) {
  ctx.cookies.set('metroon.pending', JSON.stringify(value), {
    signed: true, httpOnly: true, sameSite: 'lax', maxAge: 5 * 60 * 1000,
  });
}

function getPending(ctx) {
  const raw = ctx.cookies.get('metroon.pending', { signed: true });
  return raw ? JSON.parse(raw) : null;
}

function sessionEmail(ctx) {
  return ctx.cookies.get('metroon.session', { signed: true }) || null;
}

// A signup link only ever proves "this Google account is real" — it's
// deliberately its own short-lived cookie, never metroon.session, so
// finishing Google auth through a signup link can never itself grant real
// access. Only an admin approving the resulting request (see
// /admin/requests/:id/approve) ever calls allowlist.add.
function getSignupVerified(ctx) {
  const raw = ctx.cookies.get('metroon.signup-verified', { signed: true });
  return raw ? JSON.parse(raw) : null;
}

function signupStatusLabel(status) {
  return { active: 'ativo', expired: 'expirado', exhausted: 'esgotado', revoked: 'revogado', not_found: 'inválido' }[status] || status;
}

function isAllowed(email) {
  return !!email && (email === adminEmailLower || allowlist.has(email));
}

function isAdminSession(ctx) {
  return sessionEmail(ctx) === adminEmailLower;
}

const usernameMatrix = {
  isTaken: matrixUsernameTaken,
  ownedBy: async (username, email) => (await findUserId(email)) === `@${username}:${MATRIX_DOMAIN}`,
};

// Everything that can turn down a name, in one call — see usernames.js. A
// MAS outage is reported as such (never treated as "free").
async function checkUsernameFor(raw, email, ignoreRequestId = null) {
  try {
    return await checkUsername(raw, {
      email, allowlist, signups, bridgeTypes: bridgePool.bridgeTypes(), matrix: usernameMatrix, ignoreRequestId,
    });
  } catch (err) {
    console.error('username check failed:', err);
    return { ok: false, username: String(raw || '').trim().toLowerCase(), reason: 'Não consegui consultar o Matrix para conferir o nome de usuário — tente de novo em instantes.', transient: true };
  }
}

function renderHome(ctx) {
  const email = sessionEmail(ctx);
  const admin = email === adminEmailLower;
  ctx.type = 'html';
  if (!isAllowed(email)) {
    ctx.body = layout('metroon', `
      <h1>metroon</h1>
      <p>O registro de acesso da agorae — decide, com login do Google, quem pode entrar nos outros serviços.</p>
      <div class="card">
        <h2>Entrar</h2>
        <p class="muted">Faça login com uma conta Google autorizada para ver seu status e, sendo admin, gerenciar quem tem acesso.</p>
        <a class="btn-primary" href="/login"><span class="material-symbols-outlined">login</span> Entrar com Google</a>
      </div>
    `);
    return;
  }
  const profile = profiles.get(email);
  ctx.body = layout('metroon', `
    <h1>metroon</h1>
    <div class="card">
      <h2>Sua conta</h2>
      <div class="profile-summary">
        ${profile?.avatarExt
          ? `<img class="avatar-preview avatar-preview-sm" src="/avatar/${encodeURIComponent(email)}" alt="">`
          : `<span class="material-symbols-outlined avatar-placeholder">account_circle</span>`}
        <div>
          <p><strong>${escapeHtml(profile?.name || email)}</strong> ${admin ? '<span class="badge">admin</span>' : '<span class="badge badge-success">permitido</span>'}</p>
          <p class="muted">${escapeHtml(email)}</p>
        </div>
      </div>
      <p class="muted">Essa sessão vale para todos os serviços da agorae — uma vez logado aqui, os outros já reconhecem você sem pedir o Google de novo.</p>
      <a class="btn-outline" href="/profile"><span class="material-symbols-outlined">edit</span> Editar perfil</a>
      <a class="btn-outline" href="/logout"><span class="material-symbols-outlined">logout</span> Sair</a>
    </div>
    <div class="card">
      <h2>Serviços</h2>
      <ul class="app-list">
        <li><a href="https://archeion.agorae.dedyn.io/user/oauth2/metroon"><span class="material-symbols-outlined">folder_code</span> archeion — git</a></li>
        <li><a href="https://stoa.agorae.dedyn.io"><span class="material-symbols-outlined">forum</span> stoa — chat</a></li>
        <li><a href="https://praxis.agorae.dedyn.io"><span class="material-symbols-outlined">checklist</span> praxis — tarefas</a></li>
      </ul>
    </div>
    <div class="card">
      <h2><span class="material-symbols-outlined" style="vertical-align:text-bottom">hub</span> propylaia</h2>
      <p class="muted">Ligue seu próprio Slack/Discord/WhatsApp/Telegram ao stoa — o guia passo a passo, com seu IP de VPN e sua chave WireGuard já registrados aqui.</p>
      <a class="btn-primary" href="/propylaia"><span class="material-symbols-outlined">arrow_forward</span> Ver o guia da ponte</a>
    </div>
    ${admin ? `<div class="card">
      <h2>Administração</h2>
      <p class="muted">Gerenciar quem mais pode entrar na agorae.</p>
      <a class="btn-primary" href="/admin"><span class="material-symbols-outlined">manage_accounts</span> Gerenciar allowlist</a>
    </div>` : ''}
  `);
}

function renderProfile(ctx) {
  const email = sessionEmail(ctx);
  const profile = profiles.get(email);
  const resync = typeof ctx.query.resync === 'string' ? ctx.query.resync : null;
  ctx.type = 'html';
  ctx.body = layout('seu perfil', `
    <h1>Seu perfil</h1>
    ${resync === 'ok' ? '<div class="callout-success"><p>Perfil aplicado aos outros serviços.</p></div>' : ''}
    ${resync === 'error' ? '<div class="callout-warning"><p>Salve um nome antes de aplicar aos outros serviços.</p></div>' : ''}
    <div class="card">
      <form method="post" action="/profile" enctype="multipart/form-data">
        <div class="profile-summary">
          ${profile?.avatarExt
            ? `<img class="avatar-preview" src="/avatar/${encodeURIComponent(email)}" alt="">`
            : `<span class="material-symbols-outlined avatar-placeholder">account_circle</span>`}
          <div style="flex:1">
            <label>Nome de exibição
              <input type="text" name="name" value="${escapeHtml(profile?.name || '')}" required>
            </label>
            <label>Foto (PNG, JPEG ou WebP, até 2MB)
              <input type="file" name="avatar" accept="image/png,image/jpeg,image/webp">
            </label>
          </div>
        </div>
        <button type="submit" class="btn-primary"><span class="material-symbols-outlined">save</span> Salvar</button>
      </form>
      <p class="muted">Isso atualiza seu nome e foto aqui e, quando já existir uma conta com esse e-mail, também no stoa (Matrix), no archeion (Forgejo) e no praxis.md.</p>
      ${profile?.name ? `
      <form method="post" action="/profile/resync" style="margin-top:14px">
        <button type="submit" class="btn-outline"><span class="material-symbols-outlined">sync</span> Aplicar aos serviços</button>
      </form>
      <p class="muted" style="margin-top:6px">Reenvia o nome e a foto salvos acima pros outros serviços agora — útil se você criou uma conta lá (Matrix/Forgejo/praxis.md) depois de já ter mexido no seu perfil aqui, e por isso ela nunca recebeu essa atualização.</p>
      ` : ''}
    </div>
    <a class="btn-outline" href="/">← voltar</a>
  `);
}

function avatarHtml(email, cls) {
  return profiles.get(email)?.avatarExt
    ? `<img class="avatar-preview ${cls}" src="/avatar/${encodeURIComponent(email)}" alt="">`
    : `<span class="material-symbols-outlined avatar-placeholder ${cls}">account_circle</span>`;
}

const fmtDate = (iso) => (iso ? new Date(iso).toLocaleString('pt-BR') : null);

// One person's page under /admin: who they are and every place metroon has
// a record of them, so the admin doesn't have to cross the cards by email.
function renderPerson(ctx, email) {
  const p = personDetails(email, {
    allowlist, profiles, signups, peers: wireguardPeers, pool: bridgePool, releases: bridgeReleases, adminEmail: ADMIN_EMAIL,
  });
  const requestStatus = { pending: 'pendente', approved: 'aprovado', rejected: 'rejeitado' };
  const releaseLabel = {
    released: `liberadas ${fmtDate(p.bridges?.releasedAt) || ''}`,
    pending: 'aguardando liberação (playbooks/liberar-pontes.yml)',
    blocked: 'bloqueadas: sem usuário Matrix definido',
  };
  const field = (label, value) => `<div class="field"><span class="muted">${label}</span><span>${value}</span></div>`;
  ctx.type = 'html';
  ctx.body = layout(p.name || p.email, `
    <a class="btn-outline" href="/admin" style="margin-bottom:16px">← allowlist</a>
    <div class="card">
      <div class="profile-summary">
        ${avatarHtml(p.email, '')}
        <div>
          <h1 style="margin:0">${p.name ? escapeHtml(p.name) : escapeHtml(p.email)}</h1>
          <p class="muted" style="margin:4px 0 0">${escapeHtml(p.email)}</p>
        </div>
      </div>
      <div class="fields">
        ${field('Acesso', p.isAdmin ? 'administrador (sempre permitido)' : p.allowed ? `na allowlist${p.addedAt ? ` desde ${fmtDate(p.addedAt)}` : ''}` : '<strong>fora da allowlist</strong>')}
        ${field('Usuário Matrix', p.username ? `<code>@${escapeHtml(p.username)}:${MATRIX_DOMAIN}</code>` : 'não definido')}
        ${field('Perfil', p.profileUpdatedAt ? `atualizado em ${fmtDate(p.profileUpdatedAt)}${p.hasAvatar ? ', com foto' : ', sem foto'}` : 'nunca editado')}
      </div>
    </div>
    <div class="card">
      <h2>Cadastro</h2>
      ${p.requests.length ? `<ul class="allowlist">${p.requests.map((r) => `
        <li><span><strong>${escapeHtml(r.name)}</strong> (${escapeHtml(r.username)}) <span class="muted">pedido em ${fmtDate(r.createdAt)}</span></span>
          <span class="badge${r.status === 'approved' ? ' badge-success' : ''}">${requestStatus[r.status] || escapeHtml(r.status)}</span></li>`).join('')}</ul>`
        : '<p class="muted">Sem pedido de cadastro: entrou adicionado direto pela allowlist.</p>'}
    </div>
    <div class="card">
      <h2>VPN e pontes (propylaia)</h2>
      ${p.vpn ? `<div class="fields">
        ${field('IP na VPN', `<code>${escapeHtml(p.vpn.ip)}</code>${p.vpn.hasKey ? '' : ' <span class="muted">(chave pública ainda não enviada)</span>'}`)}
        ${field('Slot', `<code>${p.bridges.slot}</code>`)}
        ${field('Pontes em uso', p.bridges.claimed.length ? p.bridges.claimed.map(escapeHtml).join(', ') : 'nenhuma')}
        ${field('Double puppeting', releaseLabel[p.bridges.release])}
      </div>` : '<p class="muted">Ainda não abriu a propylaia (sem IP reservado).</p>'}
    </div>
    ${p.allowed && !p.isAdmin ? `
    <form method="post" action="/admin/remove" onsubmit="return confirm(${escapeHtml(JSON.stringify(`Remover ${p.email} da allowlist?`))})">
      <input type="hidden" name="email" value="${escapeHtml(p.email)}">
      <button type="submit" class="btn-outline"><span class="material-symbols-outlined">person_remove</span> Remover da allowlist</button>
    </form>` : ''}
  `);
}

function renderAdmin(ctx) {
  const rows = allowlist.list().map((email) => {
    const name = displayName(email, { profiles, signups });
    const username = allowlist.usernameOf(email);
    return `
    <li class="person-row">
      <a class="person-link" href="/admin/people/${encodeURIComponent(email)}">
        ${avatarHtml(email, 'avatar-xs')}
        <span class="person-text">
          <strong>${name ? escapeHtml(name) : '<span class="muted">sem nome</span>'}</strong>
          <span class="muted">${username ? `@${escapeHtml(username)}` : 'sem usuário definido'} · ${escapeHtml(email)}</span>
        </span>
      </a>
      <form method="post" action="/admin/remove" style="display:inline" onsubmit="return confirm(${escapeHtml(JSON.stringify(`Remover ${email} da allowlist?`))})">
        <input type="hidden" name="email" value="${escapeHtml(email)}">
        <button type="submit">remover</button>
      </form>
    </li>`;
  }).join('');

  const pendingRows = signups.listRequests('pending').map((req) => `
    <li>
      <span><strong>${escapeHtml(req.name)}</strong> (${escapeHtml(req.username)}) — <span class="muted">${escapeHtml(req.email)}</span></span>
      <span>
        <form method="post" action="/admin/requests/${req.id}/approve" style="display:inline">
          <button type="submit" class="btn-primary">aprovar</button>
        </form>
        <form method="post" action="/admin/requests/${req.id}/reject" style="display:inline">
          <button type="submit">rejeitar</button>
        </form>
      </span>
    </li>`).join('');

  const linkRow = (link) => `
    <li>
      <span><code>${ISSUER}/signup/${link.token}</code>
        <span class="badge${link.status === 'active' ? ' badge-success' : ''}">${signupStatusLabel(link.status)}</span>
        <span class="muted">${link.uses}/${link.maxUses} usos · expira ${new Date(link.expiresAt).toLocaleString('pt-BR')}</span>
      </span>
      ${link.status === 'active' ? `
      <form method="post" action="/admin/signup-links/${link.token}/revoke" style="display:inline">
        <button type="submit">revogar</button>
      </form>` : ''}
    </li>`;
  // Only the links that still work are listed; expired, used-up and revoked
  // ones stay out of the way under a collapsed line (nothing is deleted).
  const allLinks = signups.listLinks();
  const activeLinks = allLinks.filter((link) => link.status === 'active');
  const inactiveLinks = allLinks.filter((link) => link.status !== 'active');
  const linkRows = activeLinks.map(linkRow).join('');
  const inactiveLinksHtml = inactiveLinks.length ? `
      <details class="inactive-links">
        <summary class="muted">${inactiveLinks.length} ${inactiveLinks.length === 1 ? 'link expirado, esgotado ou revogado' : 'links expirados, esgotados ou revogados'}</summary>
        <ul class="allowlist">${inactiveLinks.map(linkRow).join('')}</ul>
      </details>` : '';

  const wireguardRows = wireguardPeers.listWithKeys().map((peer) => `
    <li>
      <span><strong>${peer.ip}</strong> — ${escapeHtml(peer.email)} <span class="muted">${escapeHtml(peer.publicKey)}</span></span>
    </li>`).join('');

  const poolRows = bridgePool.bridgeTypes().map((bridgeType) => `
    <li>
      <span><strong>${bridgeType}</strong> — <span class="muted">${bridgePool.claimedCount(bridgeType)}/${bridgePool.capacity(bridgeType)} usados</span></span>
      <span>
        <a class="btn-outline" href="/admin/bridge-pool/${bridgeType}/export" style="padding:4px 12px;font-size:12px">baixar lote atual</a>
        <form class="inline" method="post" action="/admin/bridge-pool/${bridgeType}/expand" style="display:inline-flex">
          <input type="number" name="count" placeholder="+quantos" min="1" style="width:80px">
          <button type="submit">expandir</button>
        </form>
      </span>
    </li>`).join('');

  const releaseInfo = releaseStatus({ peers: wireguardPeers, allowlist, releases: bridgeReleases });
  const releaseRow = (item, note) => `<li><span><strong>${escapeHtml(item.email)}</strong> ${item.owner ? `<span class="muted">→ @${escapeHtml(item.owner)}, slot ${item.slot}</span>` : `<span class="muted">slot ${item.slot}</span>`}</span><span class="muted">${escapeHtml(note)}</span></li>`;
  const releaseRows = [
    ...releaseInfo.pending.map((i) => releaseRow(i, 'aguardando')),
    ...releaseInfo.blocked.map((i) => releaseRow(i, i.reason)),
    ...releaseInfo.released.map((i) => releaseRow(i, `liberado ${new Date(i.releasedAt).toLocaleString('pt-BR')}`)),
  ].join('');

  ctx.type = 'html';
  const adminError = typeof ctx.query.error === 'string' ? ctx.query.error : null;
  ctx.body = layout('metroon admin', `
    ${adminError ? `<div class="callout-warning"><p>${escapeHtml(adminError)}</p></div>` : ''}
    <h1>Allowlist</h1>
    <p class="muted">E-mails abaixo (além de ${escapeHtml(ADMIN_EMAIL)}, sempre permitido) podem entrar em qualquer serviço da agorae.</p>
    <div class="card">
      <ul class="allowlist">${rows || '<li class="muted">ninguém mais ainda</li>'}</ul>
      <form class="inline" method="post" action="/admin/add">
        <input type="email" name="email" placeholder="alguem@exemplo.com" required>
        <input type="text" name="username" placeholder="usuário no Matrix" pattern="[a-z0-9][a-z0-9._-]{1,31}" title="${escapeHtml(USERNAME_HINT)}" required>
        <button type="submit" class="btn-primary">adicionar</button>
      </form>
    </div>
    <div class="card">
      <h2>Pedidos de cadastro pendentes</h2>
      <p class="muted">Vieram de alguém que preencheu um link de cadastro abaixo — nada aqui dá acesso sozinho; "aprovar" é o que efetivamente adiciona o e-mail à allowlist.</p>
      <ul class="allowlist">${pendingRows || '<li class="muted">nenhum pedido pendente</li>'}</ul>
    </div>
    <div class="card">
      <h2>Links de cadastro</h2>
      <p class="muted">Cada link vale só para o número de usos e o prazo definidos ao criá-lo.</p>
      <ul class="allowlist">${linkRows || `<li class="muted">${allLinks.length ? 'nenhum link ativo' : 'nenhum link criado ainda'}</li>`}</ul>
      ${inactiveLinksHtml}
      <form class="inline" method="post" action="/admin/signup-links">
        <label class="muted">usos <input type="number" name="max_uses" value="1" min="1" style="width:56px"></label>
        <label class="muted">validade (h) <input type="number" name="expires_hours" value="24" min="1" style="width:64px"></label>
        <button type="submit" class="btn-primary">gerar link</button>
      </form>
    </div>
    <div class="card">
      <h2>Chaves WireGuard (propylaia)</h2>
      <p class="muted">Cada pessoa reserva seu IP e cola sua chave pública em <code>/propylaia</code> — já é aplicada automaticamente no servidor nesse momento (ver roles/wireguard), sem precisar editar <code>wg0.conf</code> à mão. Esta lista é só para conferência.</p>
      <ul class="allowlist">${wireguardRows || '<li class="muted">ninguém registrou uma chave ainda</li>'}</ul>
    </div>
    <div class="card">
      <h2>Liberação de pontes</h2>
      <p class="muted">Quem já reservou o IP de VPN e precisa que o servidor conheça a sua conta antes de as pontes funcionarem com double puppeting. ${releaseInfo.pending.length ? `<strong>${releaseInfo.pending.length} aguardando</strong> — no seu notebook, em <code>agorae/</code>: <code>ansible-playbook playbooks/liberar-pontes.yml</code>.` : 'Ninguém aguardando.'} Até a liberação, o <code>bridgectl setup</code> da pessoa recebe "aguardando liberação".</p>
      <ul class="allowlist">${releaseRows || '<li class="muted">ninguém reservou IP ainda</li>'}</ul>
    </div>
    <div class="card">
      <h2>Pool de pontes (propylaia)</h2>
      <p class="muted">Discord/Slack/WhatsApp/Signal já vêm pré-registrados em lote — <code>bridgectl</code> busca as credenciais sozinho (ver docs/ADICIONAR-PONTE.md "Pool de pontes"), sem passar por aprovação aqui. "baixar lote atual" gera o <code>registration.yaml</code> de cada slot já gerado + o trecho de <code>vars.yml</code> — precisa disso aplicado no servidor (copiar os arquivos + rodar o ansible, uma vez só) antes que os slots realmente funcionem no Synapse. "expandir" só gera mais slots aqui; ainda precisa baixar o lote de novo e aplicar.</p>
      <ul class="allowlist">${poolRows}</ul>
    </div>
    <a class="btn-outline" href="/">← voltar</a>
  `);
}

// "Propylaia" — the monumental gateway the Acropolis's other buildings sat
// behind: the fitting Greek name for a "how to get in" tutorial. This one
// walks someone through bridging their own Slack/Discord/WhatsApp/etc. into
// stoa via bridgectl (https://github.com/recod-ai/mautrix-bridge), which
// runs on THEIR OWN computer (not this server) and reaches Synapse over a
// personal WireGuard tunnel — see docs/WIREGUARD.md and
// docs/ADICIONAR-PONTE.md in the ops repo for the admin's side of this
// same handshake.
const BRIDGE_REPO_URL = 'https://github.com/recod-ai/mautrix-bridge';
const WIREGUARD_ENDPOINT = 'boule.agorae.dedyn.io:51820'; // hostname, not the raw IP — same DNS record everything else here already depends on, so it keeps working even if the underlying IP ever changes (just needs the WireGuard interface restarted on your side after)
// Unlike its neighbors above/below, this one is cryptographic material
// generated fresh by roles/wireguard's bootstrap task (`wg genkey`) whenever
// /etc/wireguard/wg0.conf doesn't already exist — so a full server wipe
// regenerates it, and this constant goes stale until manually re-synced
// (confirmed live: a stale key here makes every handshake silently fail —
// WireGuard drops an initiation it can't authenticate, so the client just
// sees 0 bytes received, no error). After any wipe: `sudo wg show` on the
// server for the current value, paste it here, redeploy metroon.
const WIREGUARD_SERVER_PUBKEY = 'wfGHVhKPn8PkS6irWWowx8oa14KmKh3fJFAhUs+a6Rg=';
const WIREGUARD_SERVER_VPN_IP = '10.10.0.1';
const SYNAPSE_URL = 'https://boule.agorae.dedyn.io';
const MATRIX_DOMAIN = 'agorae.dedyn.io';
const ELEMENT_URL = 'https://stoa.agorae.dedyn.io';

function renderPropylaia(ctx) {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) {
    ctx.redirect(`/login?next=${encodeURIComponent('/propylaia')}`);
    return;
  }
  const peer = wireguardPeers.ensure(email);
  const syncError = typeof ctx.query.sync_error === 'string' ? ctx.query.sync_error : null;

  // Per-app extra guidance, appended after the common "open chat + send
  // this command" guide. Only real per-service particularities — Discord
  // needs a second round of commands to actually bridge a guild, and Slack's
  // bot can fall back to asking for a token instead of showing a link.
  const BRIDGE_EXTRA_GUIDE = {
    discord: `
      <p style="margin-top:14px">Isso só loga sua conta — nenhum servidor (guild) é trazido pro Matrix ainda. Na mesma conversa, envie:</p>
      <pre><code>guilds status</code></pre>
      <p>Ele lista seus servidores com o ID de cada um. Pra trazer um pro Matrix:</p>
      <pre><code>guilds bridge &lt;id&gt;</code></pre>
      <p class="muted">Repita pra cada servidor que quiser. <code>guilds unbridge &lt;id&gt;</code> desfaz.</p>
    `,
    whatsapp: `
      <p style="margin-top:14px">Ele responde com um QR code (imagem). No celular: WhatsApp → <strong>Aparelhos conectados</strong> → <strong>Conectar um aparelho</strong> → aponte a câmera pra imagem que apareceu no Element.</p>
    `,
    signal: `
      <p style="margin-top:14px">Ele responde com um QR code (imagem). No celular: Signal → <strong>Configurações</strong> → <strong>Dispositivos conectados</strong> → <strong>+</strong> (vincular novo dispositivo) → aponte a câmera pra imagem que apareceu no Element.</p>
    `,
    slack: `
      <p style="margin-top:14px">O bot vai pedir dois valores em vez de um link — puxados de uma aba do Slack já aberta e logada no navegador, sem criar nada no Slack e sem senha aqui:</p>
      <p><strong>auth_token</strong> (começa com <code>xoxc-</code>) — com o Slack aberto e logado, abra o Console do DevTools (F12) e rode:</p>
      <pre><code>JSON.parse(localStorage.localConfig_v2).teams[document.location.pathname.match(/^\\/client\\/([A-Z0-9]+)/)[1]].token</code></pre>
      <p><strong>cookie_token</strong> (começa com <code>xoxd-</code>) — esse cookie é <code>httpOnly</code>, o console não alcança: DevTools → aba <strong>Application</strong> (ou "Armazenamento") → <strong>Cookies</strong> → domínio do Slack → ache a linha <code>d</code> → copie o valor.</p>
      <p>Junte os dois e mande pro bot:</p>
      <pre><code>{"auth_token":"xoxc-...","cookie_token":"xoxd-..."}</code></pre>
      <p class="muted">Alternativa sem caçar nada na mão: aba <strong>Network</strong> do DevTools, faça qualquer ação no Slack (troque de canal, mande uma mensagem) pra aparecer uma requisição pra <code>slack.com/api/...</code>, clique com o botão direito nela → <strong>Copy</strong> → <strong>Copy as cURL</strong>, e cole o comando inteiro como resposta — ele extrai os dois valores sozinho, cookie incluso.</p>
    `,
  };

  // No server-side impersonation here on purpose: the button below is a
  // plain matrix.to link the browser opens in the student's OWN Matrix
  // client (whichever one is registered for that URI, e.g. Element), and
  // the login command is something the student types themselves, as
  // themselves — metroon never acts on their behalf or holds a token for
  // this. Each bot is looked up straight from the local pool file, keyed by
  // the student's own WireGuard IP — no Matrix call needed to show this.
  const ownerName = allowlist.usernameOf(email);
  const bridgesReleased = !!ownerName && bridgeReleases.isReleased(email, ownerName, slotOfIp(peer.ip));
  const bridgeLoginStep = `
    ${bridgesReleased ? '' : `<div class="callout-warning"><p><strong>Aguardando liberação do administrador.</strong> ${ownerName ? 'O servidor ainda não conhece a sua conta para as pontes' : 'Ainda não há um nome de usuário Matrix definido para você'} — até lá o <code>bridgectl setup</code> vai avisar que está aguardando. Avise o administrador.</p></div>`}
    <p class="muted">Cada ponte tem seu próprio bot — só você fala com ele.</p>
    <div class="tabs">
      ${['discord', 'whatsapp', 'slack', 'signal'].map((t, i) => `<button type="button" class="tab-btn${i === 0 ? ' active' : ''}" data-tab="${t}">${t}</button>`).join('')}
    </div>
    ${['discord', 'whatsapp', 'slack', 'signal'].map((t, i) => {
      const slot = bridgePool.getSlot(t, peer.ip);
      const botMxid = slot ? `@${slot.botUsername}:${MATRIX_DOMAIN}` : null;
      return `
      <div class="tab-panel${i === 0 ? ' active' : ''}" data-tab-panel="${t}">
        ${botMxid ? `
        <div class="copy-row">
          <span class="muted">Bot desta ponte</span>
          <code>${escapeHtml(botMxid)}</code>
          <button type="button" class="btn-outline copy-btn" data-copy="${escapeHtml(botMxid)}">Copiar</button>
        </div>
        <a class="btn-primary" style="margin-top:12px" href="${ELEMENT_URL}/#/user/${encodeURIComponent(botMxid)}" target="_blank" rel="noopener">Abrir bot no stoa</a>
        <p class="muted" style="margin-top:6px">Abre o perfil do bot direto no stoa (o Element deste servidor, não app.element.io) — clique em "Enviar mensagem" lá pra abrir a conversa.</p>
        <p style="margin-top:14px">Envie esta mensagem pra ele:</p>
        <div class="copy-row">
          <code>${escapeHtml(LOGIN_COMMANDS[t])}</code>
          <button type="button" class="btn-outline copy-btn" data-copy="${escapeHtml(LOGIN_COMMANDS[t])}">Copiar</button>
        </div>
        <p class="muted" style="margin-top:6px">${t === 'slack' ? 'Ele vai pedir os dois valores explicados abaixo — sem link, sem senha aqui.' : `Ele responde com um link (ou QR code) pra você autorizar direto no ${{ discord: 'Discord', whatsapp: 'WhatsApp', signal: 'Signal' }[t]} — sem digitar senha aqui.`}</p>
        ${t !== 'slack' ? `
        <div style="margin-top:14px">
          <button type="button" class="btn-outline qr-btn" data-bridge="${t}">Ver QR code aqui</button>
          <p class="muted" style="margin-top:4px">Alternativa caso a imagem apareça quebrada no Element (bug conhecido do bridge, não do Element).</p>
          <div class="qr-preview-wrap" data-bridge="${t}" style="margin-top:10px"></div>
        </div>
        ` : ''}
        ${BRIDGE_EXTRA_GUIDE[t]}
        ` : `<p class="muted">Rode <code>bridgectl setup ${t}</code> primeiro — ele ainda não tem um slot reservado do pool pra essa ponte.</p>`}
      </div>
    `;
    }).join('')}
  `;

  const WIZARD_STEPS = [
    {
      title: 'Configurar VPN',
      body: `
        <p>Instale as dependências e o <a href="${BRIDGE_REPO_URL}">bridgectl</a> (precisa de sessão gráfica — ele guarda os segredos no chaveiro do GNOME/KDE):</p>
        <pre><code>sudo pacman -S python-keyring gnome-keyring wireguard-tools networkmanager   # Arch; noutras distros: pip install --user keyring
./install.sh</code></pre>

        <p style="margin-top:16px" class="muted">O metroon já reservou um IP fixo pra você nesta VPN:</p>
        <div class="copy-row">
          <span class="muted">Seu IP na VPN</span>
          <code>${peer.ip}</code>
          <button type="button" class="btn-outline copy-btn" data-copy="${peer.ip}">Copiar</button>
        </div>

        <p style="margin-top:16px">Configure o peer deste servidor uma única vez (o <code>bridgectl</code> grava isso e não pergunta de novo):</p>
        <pre><code>bridgectl vpn-init</code></pre>
        <p>Responda com:</p>
        <pre><code>Chave pública do servidor: ${WIREGUARD_SERVER_PUBKEY}
Endereço do servidor: ${WIREGUARD_ENDPOINT}
IP do servidor na VPN: ${WIREGUARD_SERVER_VPN_IP}
Token de API (propylaia): ${peer.apiToken}</code></pre>
        <p>Gere sua chave e conecte — a privada nunca sai da sua máquina, nunca toca disco fora de um arquivo temporário que o próprio comando apaga, e é movida pro chaveiro do sistema (não fica em <code>/etc/wireguard</code>):</p>
        <pre><code>bridgectl vpn</code></pre>
        <p>Ele mostra sua chave pública e para, esperando você confirmar. Cole essa chave no campo abaixo, envie, e só então responda "s" no terminal — ele importa a conexão no NetworkManager e já sobe o túnel sozinho. Isso é feito uma vez só, não por ponte — a conexão fica disponível no painel de rede do seu sistema igual uma VPN comum (aparece como "bridgectl-vpn"), e trocar de rede/Wi-Fi não a derruba.</p>

        <form method="post" action="/propylaia/key" style="margin-top:16px">
          <label>Sua chave pública WireGuard
            <input type="text" name="public_key" value="${escapeHtml(peer.publicKey || '')}" placeholder="ex.: 4NnP...xyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234=" required>
          </label>
          <button type="submit" class="btn-primary">${peer.publicKey ? 'Atualizar chave' : 'Registrar chave'}</button>
        </form>
        ${peer.publicKey && !syncError ? '<p class="muted" style="margin-top:8px"><span class="badge badge-success">ativa</span> assim que enviar, ela já é liberada no servidor automaticamente, sem precisar de um administrador no meio do caminho.</p>' : ''}
      `,
      verify: `
        <p>Pra confirmar a conexão, rode este comando:</p>
        <div class="copy-row">
          <code>ping ${WIREGUARD_SERVER_VPN_IP}</code>
          <button type="button" class="btn-outline copy-btn" data-copy="ping ${WIREGUARD_SERVER_VPN_IP}">Copiar</button>
        </div>
      `,
    },
    {
      title: 'Configure o servidor',
      body: `
        <p>Rode <code>bridgectl init</code> uma vez — ele pergunta o domínio do Synapse (<code>agorae.dedyn.io</code>), o endereço público HTTPS dele (<code>${SYNAPSE_URL}</code>), <strong>seu IP nesta VPN</strong> (o do passo anterior, <code>${peer.ip}</code>) e seu Matrix ID.</p>
      `,
      verify: `<p>Rode <code>bridgectl init</code> de novo — se mostrar os dados que você acabou de digitar (em vez de perguntar tudo de novo), foi salvo.</p>`,
    },
    {
      title: 'Configure sua ponte e conecte sua conta',
      body: `
        <p>Para <strong>Discord, Slack, WhatsApp ou Signal</strong>, rode <code>bridgectl setup &lt;ponte&gt;</code> — já vêm pré-registrados no Synapse em lote, então isso busca sozinho suas credenciais reais (usando o token de API do passo 1) e não pede mais nada: sem "reveal", sem esperar aprovação. Pra qualquer outra ponte (ex.: Telegram, Teams), <code>setup</code> gera um registro novo do zero e o passo de registrar no servidor (mais abaixo, fora deste assistente) ainda se aplica.</p>
        <p class="muted">No Slack especificamente, o login é por <strong>token</strong> (<code>xoxc</code>/<code>xoxd</code> caçados no DevTools do navegador) — veja o passo a passo completo logo abaixo, na aba Slack.</p>
        <p>Ligue o serviço e acompanhe o log:</p>
        <pre><code>systemctl --user enable --now mautrix-bridge@&lt;ponte&gt;
journalctl --user -u mautrix-bridge@&lt;ponte&gt; -f</code></pre>
        <p class="muted" style="margin-top:14px">Antes de ir com tudo pro stoa de verdade, o <code>docs/TESTING.md</code> do bridgectl tem um passo a passo pra validar cada peça isolada.</p>
        <div class="verify-box" style="margin-top:16px">
          <strong>Como confirmar que funcionou</strong>
          <p>Acompanhe o <code>journalctl</code> acima por alguns segundos — se não aparecer nenhum <code>ERR</code> logo de cara e o processo continuar rodando, a ponte subiu.</p>
        </div>

        <h3 style="margin:24px 0 8px;font-size:14px">Conecte sua conta</h3>
        ${bridgeLoginStep}
      `,
      verify: null,
    },
    {
      title: 'Double puppeting',
      body: `
        <p class="muted">Opcional, mas recomendado. Sem isso, quando você manda uma mensagem de verdade pelo Discord/Slack/WhatsApp/Signal, ela aparece no Matrix vinda de um "fantasma" da ponte (algo como <code>@discord_seuvoce:agorae.dedyn.io</code>) — não da sua conta, como se fosse outra pessoa falando.</p>
        <p>Isso resolve: você dá pra ponte um token de acesso da <strong>sua própria</strong> conta Matrix, e ela passa a mandar suas mensagens como você mesmo.</p>
        <p>Gere um token <strong>dedicado</strong> pra isso — não reaproveite o token da sua sessão atual do Element, usar o mesmo em dois lugares causa problema de sincronização de chave de criptografia. Como o login aqui é só por Google (sem senha), a forma de conseguir um token dedicado é abrir uma sessão nova e separada:</p>
        <ol style="margin:8px 0 0 20px; padding:0">
          <li>Abra uma aba anônima/privada do navegador (ou outro navegador) em <code>${ELEMENT_URL}</code> e faça login normalmente pelo Google.</li>
          <li>Nessa sessão nova: <strong>Configurações</strong> (engrenagem) → <strong>Ajuda e sobre</strong> → role até <strong>Avançado</strong> → <strong>Access Token</strong> → clique pra revelar e copie o valor.</li>
          <li>Feche a aba <strong>sem clicar em sair/logout</strong> — deslogar invalida o token. Só fechar já basta, a sessão fica parada, só sendo usada pela ponte.</li>
        </ol>
        <p class="muted" style="margin-top:8px">Repita esse processo pra cada ponte (um token dedicado por ponte, ex.: uma sessão só pro Discord, outra só pro Slack).</p>
        <p>Mande este comando na sala onde você já conversa com o bot da sua ponte:</p>
        <pre><code>login-matrix &lt;access_token&gt;</code></pre>
        <p class="muted">Não precisa guardar esse token em lugar nenhum depois de mandar — a própria ponte já fica com ele. Se ele for revogado ou você perder o registro dele, sem problema: gere outro com o comando acima e rode <code>login-matrix</code> de novo, nada mais quebra. Não existe (nem precisa existir) um cofre separado pra isso — veja <code>docs/SERVIDOR.md</code> ("Double puppeting") pra mais detalhes e a variante automática.</p>
        <p class="muted">Esse token expira de tempos em tempos (é assim mesmo, sob MAS). Quando isso acontece, os DMs que já existiam podem sumir de "Pessoas" no Element e mensagens podem parar de decifrar — nenhum dos dois se resolve sozinho só de renovar o token. Depois de rodar <code>login-matrix</code> de novo, mande <code>sync-portal</code> na sala que quer corrigir (ou reinicie a ponte pra corrigir todas de uma vez).</p>
      `,
      verify: `<p>Mande uma mensagem por conta própria (pelo app oficial do Discord/Slack/WhatsApp/Signal) e veja se ela aparece no Element como <strong>você</strong>, não como um fantasma da ponte.</p>`,
    },
  ];

  const allSteps = WIZARD_STEPS;

  ctx.type = 'html';
  ctx.body = layout('propylaia', `
    <h1>propylaia</h1>
    <p class="muted">Como ligar sua própria ponte (Slack, Discord, WhatsApp, Telegram, Signal...) ao stoa, usando <a href="${BRIDGE_REPO_URL}">bridgectl</a> — ela roda no <strong>seu computador</strong>, não neste servidor.</p>

    <div class="callout-warning">
      <p><strong>Antes de começar:</strong> essas pontes não são oficiais das plataformas que conectam — usar uma delas pode violar os termos de uso do Discord/WhatsApp/etc. e, em tese, gerar um banimento da sua conta lá. É o mesmo risco que qualquer cliente não-oficial (a maioria vem com avisos parecidos). Rodar a ponte no seu próprio computador (em vez de num servidor compartilhado) reduz esse risco — é o comportamento de acesso mais parecido com o de um app oficial — mas não o elimina. Use por sua conta e risco, com uma conta que você não se importaria de perder.</p>
    </div>

    ${syncError ? `<div class="callout-warning"><p><strong>Chave salva, mas não conseguimos aplicá-la no servidor agora:</strong> ${escapeHtml(syncError)}. Tente enviar de novo em instantes ou avise ${escapeHtml(ADMIN_EMAIL)}.</p></div>` : ''}

    <div class="wizard">
      <div class="wizard-progress">
        ${allSteps.map((s, i) => `${i > 0 ? '<span class="sep"></span>' : ''}<button type="button" class="wizard-dot" data-goto="${i}" title="${escapeHtml(s.title)}"><span class="dot">${i + 1}</span></button>`).join('')}
      </div>
      <p class="muted wizard-counter"></p>

      ${allSteps.map((s, i) => `
        <div class="wizard-step" data-step="${i}">
          <div class="card">
            <h2>${escapeHtml(s.title)}</h2>
            ${s.body}
            ${s.verify ? `<div class="verify-box"><strong>Como confirmar que funcionou</strong>${s.verify}</div>` : ''}
          </div>
        </div>
      `).join('')}

      <div class="wizard-nav">
        <button type="button" class="btn-outline" data-nav="prev">← Voltar</button>
        <button type="button" class="btn-primary" data-nav="next">Próximo →</button>
      </div>
    </div>

    <script>
    (function () {
      var wizard = document.querySelector('.wizard');
      if (wizard) {
        var steps = Array.prototype.slice.call(wizard.querySelectorAll('.wizard-step'));
        var dots = Array.prototype.slice.call(wizard.querySelectorAll('.wizard-dot'));
        var counter = wizard.querySelector('.wizard-counter');
        var prevBtn = wizard.querySelector('[data-nav="prev"]');
        var nextBtn = wizard.querySelector('[data-nav="next"]');
        var current = 0;

        function show(i) {
          current = Math.max(0, Math.min(steps.length - 1, i));
          steps.forEach(function (s, idx) { s.classList.toggle('active', idx === current); });
          dots.forEach(function (d, idx) {
            d.classList.toggle('active', idx === current);
            d.classList.toggle('done', idx < current);
          });
          counter.textContent = 'Passo ' + (current + 1) + ' de ' + steps.length;
          prevBtn.style.visibility = current === 0 ? 'hidden' : 'visible';
          nextBtn.style.visibility = current === steps.length - 1 ? 'hidden' : 'visible';
          wizard.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }

        dots.forEach(function (d, idx) {
          d.addEventListener('click', function () { show(idx); });
        });
        prevBtn.addEventListener('click', function () { show(current - 1); });
        nextBtn.addEventListener('click', function () { show(current + 1); });

        show(0);
      }

      document.querySelectorAll('.copy-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          if (!navigator.clipboard || !navigator.clipboard.writeText) return;
          navigator.clipboard.writeText(btn.dataset.copy || '').then(function () {
            var original = btn.textContent;
            btn.textContent = 'Copiado!';
            setTimeout(function () { btn.textContent = original; }, 1500);
          }).catch(function () {});
        });
      });

      document.querySelectorAll('.tabs').forEach(function (tabs) {
        var buttons = Array.prototype.slice.call(tabs.querySelectorAll('.tab-btn'));
        var panels = Array.prototype.slice.call(tabs.parentElement.querySelectorAll('.tab-panel'));
        buttons.forEach(function (btn) {
          btn.addEventListener('click', function () {
            buttons.forEach(function (b) { b.classList.toggle('active', b === btn); });
            panels.forEach(function (p) { p.classList.toggle('active', p.dataset.tabPanel === btn.dataset.tab); });
          });
        });
      });

      document.querySelectorAll('.qr-btn').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var bridgeType = btn.dataset.bridge;
          var wrap = document.querySelector('.qr-preview-wrap[data-bridge="' + bridgeType + '"]');
          wrap.innerHTML = '<p class="muted">carregando…</p>';
          var img = new Image();
          img.style.maxWidth = '220px';
          img.style.display = 'block';
          img.onload = function () {
            wrap.innerHTML = '';
            wrap.appendChild(img);
          };
          img.onerror = function () {
            wrap.innerHTML = '<p class="muted">Nenhum QR code recente — mande o comando de login pro bot primeiro (ele expira rápido, pode ser preciso mandar de novo e clicar aqui outra vez).</p>';
          };
          img.src = '/propylaia/bridge-qr/' + bridgeType + '?t=' + Date.now();
        });
      });
    })();
    </script>

    <a class="btn-outline" href="/" style="margin-top:20px">← Voltar para a página inicial</a>
  `);
}

async function finishInteraction(ctx, uid, email) {
  const details = await provider.interactionDetails(ctx.req, ctx.res);
  const grant = new provider.Grant({ accountId: email, clientId: details.params.client_id });
  grant.addOIDCScope('openid email profile');
  const grantId = await grant.save();
  await provider.interactionFinished(ctx.req, ctx.res, {
    login: { accountId: email },
    consent: { grantId },
  }, { mergeWithLastSubmission: false });
}

router.get('/', renderHome);
router.get('/propylaia', renderPropylaia);

router.post('/propylaia/key', bodyParser(), async (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }
  const publicKey = (ctx.request.body.public_key || '').trim();
  if (!isValidWireguardPublicKey(publicKey)) {
    ctx.status = 400;
    ctx.type = 'html';
    ctx.body = layout('propylaia', `
      <h1>Chave inválida</h1>
      <p class="muted">Isso não parece uma chave pública WireGuard (44 caracteres, terminando em "="). Confira se colou o conteúdo de <code>publickey</code>, não de <code>privatekey</code>.</p>
      <a class="btn-outline" href="/propylaia">← voltar</a>
    `);
    return;
  }
  const peer = wireguardPeers.setPublicKey(email, publicKey);
  const syncError = await syncPeerToHost({ email, ip: peer.ip, publicKey });
  ctx.redirect(`/propylaia${syncError ? `?sync_error=${encodeURIComponent(syncError)}` : ''}`);
});

async function botFetch(slot, pathname, options = {}) {
  return fetch(`${SYNAPSE_URL}${pathname}`, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${slot.as_token}` },
  });
}

// Shows the bot's own most recent QR-code image inline on this page instead
// of relying on Element to render it — works around a real upstream bug
// (confirmed against mautrix-discord v0.7.7's own source: sendQRCode()
// never sets the image event's `info`, which breaks Element's inline
// rendering with "Unable to show image due to error"). This is NOT
// impersonation: the request is authenticated as the bot's own appservice
// identity (`slot.as_token`, omitting `user_id` so it acts as its own
// sender_localpart) — the same credential the bot already used to upload
// the image itself. It never acts as, or needs anything from, the student's
// own Matrix account.
// A bridge bot ends up joined to every portal room it ever bridged (one per
// Discord channel/guild, potentially dozens — confirmed live: 50+ rooms for
// a single student) on top of the one management room it actually takes
// login commands in. A plain /sync as the bot's own appservice identity
// 500s on this homeserver once a bot has that many rooms (confirmed live,
// even with an empty filter — looks like a Synapse quirk with device-less
// appservice accounts), so finding "the management room" can't go through
// /sync either. Instead: narrow down via the cheap /joined_members call
// (fired in parallel across every room) to the one room whose only two
// members are the bot and its actual owner — a portal room's other member
// is always a bridge ghost, never the owner's real MXID — then read
// messages from just that one room.
router.get('/propylaia/bridge-qr/:bridgeType', async (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }
  const bridgeType = ctx.params.bridgeType;
  const peer = wireguardPeers.byEmail[email];
  const slot = peer && bridgePool.getSlot(bridgeType, peer.ip);
  if (!slot) { ctx.status = 404; ctx.type = 'json'; ctx.body = { error: 'sem slot de pool pra essa ponte ainda' }; return; }
  const botMxid = `@${slot.botUsername}:${MATRIX_DOMAIN}`;
  try {
    const ownerMxid = await findUserId(email);
    if (!ownerMxid) {
      ctx.status = 409;
      ctx.type = 'json';
      ctx.body = { error: 'ainda não existe conta Matrix para o seu e-mail — entre no Element pelo menos uma vez e tente de novo' };
      return;
    }
    const roomsRes = await botFetch(slot, '/_matrix/client/v3/joined_rooms');
    if (!roomsRes.ok) throw new Error(`joined_rooms failed: ${roomsRes.status}`);
    const { joined_rooms: roomIds = [] } = await roomsRes.json();
    const membersByRoom = await Promise.all(roomIds.map(async (roomId) => {
      const res = await botFetch(slot, `/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/joined_members`);
      return res.ok ? { roomId, joined: (await res.json()).joined || {} } : null;
    }));
    const managementRoom = membersByRoom.find((r) => {
      if (!r) return false;
      const members = Object.keys(r.joined);
      return members.length === 2 && members.includes(botMxid) && members.includes(ownerMxid);
    });
    if (!managementRoom) {
      ctx.status = 404;
      ctx.type = 'json';
      ctx.body = { error: 'não achei uma conversa sua com esse bot ainda — abra o chat com ele primeiro' };
      return;
    }
    const msgsRes = await botFetch(slot, `/_matrix/client/v3/rooms/${encodeURIComponent(managementRoom.roomId)}/messages?dir=b&limit=20`);
    if (!msgsRes.ok) throw new Error(`messages failed: ${msgsRes.status}`);
    const { chunk = [] } = await msgsRes.json();
    const latest = chunk.find((e) => e.sender === botMxid && e.type === 'm.room.message' && e.content?.msgtype === 'm.image');
    if (!latest) {
      ctx.status = 404;
      ctx.type = 'json';
      ctx.body = { error: 'nenhum QR code recente — mande o comando de login pro bot primeiro' };
      return;
    }
    const m = /^mxc:\/\/([^/]+)\/(.+)$/.exec(latest.content.url || '');
    if (!m) { ctx.status = 502; return; }
    const mediaRes = await botFetch(slot, `/_matrix/client/v1/media/download/${encodeURIComponent(m[1])}/${encodeURIComponent(m[2])}`);
    if (!mediaRes.ok) throw new Error(`media download failed: ${mediaRes.status}`);
    ctx.type = mediaRes.headers.get('content-type') || 'image/png';
    ctx.body = Buffer.from(await mediaRes.arrayBuffer());
  } catch (err) {
    console.error('bridge-qr proxy failed:', err);
    ctx.status = 502;
    ctx.type = 'json';
    ctx.body = { error: err.message || 'falha ao buscar o QR code' };
  }
});

// bridgectl's own client (not a browser) — auth is the per-person API
// token shown on /propylaia (see wireguard.js's ensure()), not the login
// cookie. Hands back a pre-registered appservice's real credentials for
// whichever bridge type was requested — nothing here touches Synapse or
// the allowlist, it only reads what bridge-pool.js already generated.
router.get('/api/bridge-pool/:bridgeType', async (ctx) => {
  const token = (ctx.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
  const email = token && wireguardPeers.findByApiToken(token);
  // the token outlives allowlist membership; someone removed must not keep
  // pulling appservice credentials with it
  if (!email || !isAllowed(email)) { ctx.status = 401; ctx.type = 'json'; ctx.body = { error: 'invalid or missing token' }; return; }
  const bridgeType = ctx.params.bridgeType;
  if (!bridgePool.bridgeTypes().includes(bridgeType)) {
    ctx.status = 404;
    ctx.type = 'json';
    ctx.body = { error: `unknown bridge type — one of: ${bridgePool.bridgeTypes().join(', ')}` };
    return;
  }
  const peer = wireguardPeers.byEmail[email];
  const slot = bridgePool.getSlot(bridgeType, peer.ip);
  if (!slot) {
    ctx.status = 409;
    ctx.type = 'json';
    ctx.body = { error: 'pool esgotado para essa ponte — avise o administrador para expandir em /admin' };
    return;
  }
  // The bot's bridge.permissions must only ever grant "user" to its actual
  // owner's own MXID, never to the whole homeserver domain — otherwise any
  // other student could DM someone else's bot (e.g. @discordbot_s003) and
  // link their own account through it, defeating the whole point of running
  // one appservice per student. That MXID isn't known from the email alone
  // (the Matrix localpart is only a suggestion at account creation, and can
  // be changed — see matrix-sync.js), so it's looked up fresh every time via
  // Synapse's own threepid index.
  let ownerMxid;
  try {
    ownerMxid = await findUserId(email);
  } catch (err) {
    console.error('bridge-pool: MXID lookup failed:', err);
    ctx.status = 502;
    ctx.type = 'json';
    ctx.body = { error: 'falha ao consultar o Matrix para achar seu usuário — tente de novo em instantes' };
    return;
  }
  if (!ownerMxid) {
    ctx.status = 409;
    ctx.type = 'json';
    ctx.body = { error: 'ainda não existe conta Matrix para o seu e-mail — entre no Element pelo menos uma vez e tente de novo' };
    return;
  }
  // The slot only works with double puppeting once the admin's playbook has
  // told the server about this account (docs/ADICIONAR-PONTE.md), so hand it
  // out only then: 423 rather than 409, which bridgectl reads as "pool full".
  const ownerLocalpart = ownerMxid.replace(/^@/, '').split(':')[0];
  if (!bridgeReleases.isReleased(email, ownerLocalpart, slotOfIp(peer.ip))) {
    ctx.status = 423;
    ctx.type = 'json';
    ctx.body = { error: 'aguardando liberação do administrador — o servidor ainda não conhece a sua conta para as pontes. Avise o administrador e rode "bridgectl setup" de novo depois.' };
    return;
  }
  bridgePool.markClaimed(bridgeType, peer.ip, email);
  ctx.type = 'json';
  ctx.body = {
    id: slot.id,
    url: slot.url,
    as_token: slot.as_token,
    hs_token: slot.hs_token,
    username_template: slot.usernameTemplate,
    bot_username: slot.botUsername,
    domain: MATRIX_DOMAIN,
    owner_mxid: ownerMxid,
    registration_yaml: bridgePool.formatRegistrationYaml(slot, ownerMxid),
  };
});


// General login: sets a 30-day metroon session for any allowed email. Used
// directly (root/admin) and reused below for OIDC interactions — logging
// in once here is what makes every other agorae service "already logged
// in" (no repeated Google prompts per app).
router.get('/login', (ctx) => {
  const state = crypto.randomBytes(16).toString('hex');
  const next = safeNext(ctx.query.next);
  setPending(ctx, { kind: 'login', state, next });
  ctx.redirect(googleAuthUrl({ clientId: GOOGLE_CLIENT_ID, redirectUri: GOOGLE_REDIRECT_URI, state }));
});

router.get('/logout', (ctx) => {
  ctx.cookies.set('metroon.session', '', { maxAge: 0 });
  ctx.redirect('/');
});

// Landed here by oidc-provider when a client starts an authorization
// request. If there's already a valid metroon session, finish immediately
// (true SSO: a second app never re-prompts Google) — otherwise fall
// through to Google like a fresh login.
router.get('/interaction/:uid', async (ctx) => {
  const email = sessionEmail(ctx);
  if (isAllowed(email)) {
    await finishInteraction(ctx, ctx.params.uid, email);
    return;
  }
  const state = crypto.randomBytes(16).toString('hex');
  setPending(ctx, { kind: 'interaction', uid: ctx.params.uid, state });
  ctx.redirect(googleAuthUrl({ clientId: GOOGLE_CLIENT_ID, redirectUri: GOOGLE_REDIRECT_URI, state }));
});

// oidc-provider's own `_interaction` cookie (needed by interactionDetails/
// interactionFinished above) is scoped to path=/interaction/<uid> — it
// never reaches a shared /google/callback. So after resolving the email
// there, we bounce the browser once more through a URL under that same
// path, which the browser *does* still hold the cookie for.
router.get('/interaction/:uid/complete', async (ctx) => {
  const pending = getPending(ctx);
  if (!pending || pending.kind !== 'interaction' || pending.uid !== ctx.params.uid || !pending.email) {
    ctx.status = 400;
    ctx.body = 'Login expired or invalid — go back and try again.';
    return;
  }
  ctx.cookies.set('metroon.pending', '', { maxAge: 0 });
  await finishInteraction(ctx, ctx.params.uid, pending.email);
});

router.get('/profile', (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) {
    ctx.redirect(`/login?next=${encodeURIComponent('/profile')}`);
    return;
  }
  renderProfile(ctx);
});

// Shared by the save-form handler below and /profile/resync: pushes
// whatever's currently saved in `profile` (not a fresh upload) out to
// Matrix/Forgejo/praxis.md. Reads the avatar back off disk when the caller
// doesn't already have the bytes in hand (the resync path — a save that
// just uploaded a new photo already has it as `avatar`, no need to re-read
// what it just wrote).
async function pushProfileSync(email, { name, avatar }) {
  let resolvedAvatar = avatar;
  if (resolvedAvatar === undefined) {
    const profile = profiles.get(email);
    const avatarPath = profile && profiles.avatarPath(email);
    resolvedAvatar = avatarPath && existsSync(avatarPath)
      ? { buffer: readFileSync(avatarPath), ext: profile.avatarExt, contentType: profile.avatarContentType }
      : null;
  }
  await Promise.all([
    syncMatrixProfile({ email, name, avatar: resolvedAvatar }),
    syncForgejoProfile({ email, name, avatar: resolvedAvatar }),
    syncPraxisProfile({ email, name, avatar: resolvedAvatar }),
  ]);
}

// The single profile-editing terminal the rest of agorae's identity flows
// through: name + photo, saved here, then best-effort pushed out to
// whichever other services already have an account for this email (see
// matrix-sync.js / forgejo-sync.js / praxis-sync.js — all three no-op
// quietly if that service isn't reachable or has no account for this email
// yet).
router.post('/profile', upload.single('avatar'), async (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }

  const name = (ctx.request.body.name || '').trim();
  if (!name) { ctx.status = 400; ctx.body = 'Nome é obrigatório.'; return; }

  let avatar = null;
  if (ctx.file) {
    const ext = AVATAR_EXT_BY_MIME[ctx.file.mimetype];
    if (!ext) { ctx.status = 400; ctx.body = 'Formato de imagem não suportado (use PNG, JPEG ou WebP).'; return; }
    avatar = { buffer: ctx.file.buffer, ext, contentType: ctx.file.mimetype };
  }

  profiles.set(email, { name, avatar });
  await pushProfileSync(email, { name, avatar });

  ctx.redirect('/profile');
});

// Re-pushes the profile already saved here, without touching it — for
// whenever the automatic push above missed a service (most commonly: the
// person set their name/photo before ever logging into Matrix/Forgejo/
// praxis.md with this email, so that first push had no account yet to find
// there — see each sync module's own "no account for this email yet"
// early return). No form fields to validate, just re-reads profiles.get
// and tries again against whatever exists *now*.
router.post('/profile/resync', async (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }
  const profile = profiles.get(email);
  if (!profile || !profile.name) { ctx.redirect('/profile?resync=error'); return; }

  await pushProfileSync(email, { name: profile.name });
  ctx.redirect('/profile?resync=ok');
});

router.get('/avatar/:email', (ctx) => {
  const profile = profiles.get(ctx.params.email);
  const filePath = profile && profiles.avatarPath(ctx.params.email);
  if (!filePath || !existsSync(filePath)) { ctx.status = 404; return; }
  ctx.type = profile.avatarContentType || 'application/octet-stream';
  ctx.body = createReadStream(filePath);
});

// The full agorae directory (everyone allowed through metroon, name,
// email and photo URL) — lets praxis.md offer an autocomplete when adding a project/kb
// member instead of asking an admin to type someone's email from memory
// (see praxis.md's app/main.py, GET /api/directory). Reuses the same
// shared secret as the profile-sync calls that go the other direction
// (metroon → praxis.md); it's the one trust boundary between the two, not
// specific to either direction.
router.get('/internal/directory', (ctx) => {
  // Only for praxis over the internal Docker network: anything that came
  // through Traefik (the public entrance) carries X-Forwarded-For.
  if (ctx.get('x-forwarded-for')) { ctx.status = 404; return; }
  const secret = process.env.PRAXIS_INTERNAL_SYNC_SECRET;
  if (!secretMatches(secret, ctx.get('x-internal-secret'))) { ctx.status = 401; return; }
  const emails = new Set([adminEmailLower, ...allowlist.list()]);
  ctx.type = 'json';
  ctx.body = [...emails].map((email) => ({
    email,
    name: displayName(email, { profiles, signups }),
    picture: profiles.get(email)?.avatarExt ? `${ISSUER}/avatar/${encodeURIComponent(email)}` : null,
  }));
});

router.get('/admin', (ctx) => {
  if (!isAdminSession(ctx)) {
    ctx.redirect(`/login?next=${encodeURIComponent('/admin')}`);
    return;
  }
  renderAdmin(ctx);
});

router.get('/admin/people/:email', (ctx) => {
  if (!isAdminSession(ctx)) {
    ctx.redirect(`/login?next=${encodeURIComponent(ctx.path)}`);
    return;
  }
  const email = ctx.params.email.toLowerCase();
  const known = email === adminEmailLower || allowlist.has(email) || profiles.get(email)
    || signups.listRequests().some((r) => r.email.toLowerCase() === email);
  if (!known) { ctx.status = 404; return; }
  renderPerson(ctx, email);
});

router.get('/google/callback', async (ctx) => {
  const pending = getPending(ctx);
  if (!pending || pending.state !== ctx.query.state) {
    ctx.status = 400;
    ctx.body = 'Login expired or invalid — go back and try again.';
    return;
  }
  ctx.cookies.set('metroon.pending', '', { maxAge: 0 });

  const userinfo = await googleExchangeCode({
    clientId: GOOGLE_CLIENT_ID,
    clientSecret: GOOGLE_CLIENT_SECRET,
    redirectUri: GOOGLE_REDIRECT_URI,
    code: ctx.query.code,
  });
  const email = (userinfo.email || '').toLowerCase();
  if (!googleEmailVerified(userinfo)) {
    ctx.status = 403;
    ctx.body = 'Esta conta Google não tem o e-mail verificado — verifique-o no Google e tente de novo.';
    return;
  }

  // Signing in through a signup link is deliberately never enough on its
  // own to reach the allowlist check below — it only proves the Google
  // account is real, then hands off to the registration form (still
  // gated on the link being active, in case it expired/got used up
  // mid-flow). See getSignupVerified's docstring.
  if (pending.kind === 'signup') {
    if (signups.linkStatus(pending.token) !== 'active') {
      ctx.status = 410;
      ctx.body = 'Este link de cadastro não está mais disponível.';
      return;
    }
    ctx.cookies.set('metroon.signup-verified', JSON.stringify({ token: pending.token, email }), {
      signed: true, httpOnly: true, sameSite: 'lax', maxAge: 10 * 60 * 1000,
    });
    ctx.redirect(`/signup/${pending.token}/form`);
    return;
  }

  if (!isAllowed(email)) {
    ctx.status = 403;
    ctx.body = `${email} isn't on agorae's allowlist yet — ask ${ADMIN_EMAIL} to add it.`;
    return;
  }

  ctx.cookies.set('metroon.session', email, {
    signed: true, httpOnly: true, sameSite: 'lax', maxAge: SESSION_MAX_AGE,
  });

  if (pending.kind === 'login') {
    ctx.redirect(pending.next);
    return;
  }

  setPending(ctx, { kind: 'interaction', uid: pending.uid, email });
  ctx.redirect(`/interaction/${pending.uid}/complete`);
});

// --- signup links: an admin-issued way in that doesn't require already
// knowing someone's email ahead of time, gated on manual approval — see
// docs/METROON.md and renderAdmin's "Pedidos de cadastro" section ---

router.get('/signup/:token', (ctx) => {
  const status = signups.linkStatus(ctx.params.token);
  ctx.type = 'html';
  if (status !== 'active') {
    ctx.body = layout('cadastro', `<h1>Link inválido</h1><p class="muted">Este link de cadastro está ${signupStatusLabel(status)}. Peça um novo ao administrador.</p>`);
    return;
  }
  ctx.body = layout('cadastro', `
    <h1>Cadastro na agorae</h1>
    <div class="card">
      <p class="muted">Confirme sua identidade com uma conta Google para continuar — isso só verifica quem você é, ainda não te dá acesso a nada.</p>
      <a class="btn-primary" href="/signup/${ctx.params.token}/start"><span class="material-symbols-outlined">login</span> Continuar com Google</a>
    </div>
  `);
});

router.get('/signup/:token/start', (ctx) => {
  if (signups.linkStatus(ctx.params.token) !== 'active') {
    ctx.status = 410;
    ctx.body = 'Este link de cadastro não está mais disponível.';
    return;
  }
  const state = crypto.randomBytes(16).toString('hex');
  setPending(ctx, { kind: 'signup', token: ctx.params.token, state });
  ctx.redirect(googleAuthUrl({ clientId: GOOGLE_CLIENT_ID, redirectUri: GOOGLE_REDIRECT_URI, state }));
});

function renderSignupForm(ctx, verified, { error = null, name = '', username = '' } = {}) {
  ctx.type = 'html';
  ctx.body = layout('cadastro', `
    <h1>Complete seu cadastro</h1>
    <div class="card">
      ${error ? `<div class="callout-warning"><p>${escapeHtml(error)}</p></div>` : ''}
      <p class="muted">Identidade confirmada: <strong>${escapeHtml(verified.email)}</strong></p>
      <form method="post" action="/signup/${ctx.params.token}/submit">
        <label>Nome completo
          <input type="text" name="name" value="${escapeHtml(name)}" required>
        </label>
        <label>Nome de usuário desejado (para o stoa/Element)
          <input type="text" name="username" value="${escapeHtml(username)}" pattern="[a-z0-9][a-z0-9._-]{1,31}" title="${escapeHtml(USERNAME_HINT)}" required>
        </label>
        <p class="muted">${escapeHtml(USERNAME_HINT)}. Depois de criada a conta, esse nome não muda.</p>
        <button type="submit" class="btn-primary">Enviar para aprovação</button>
      </form>
      <p class="muted">Um administrador vai revisar seu pedido — você só tem acesso depois que ele(a) aprovar.</p>
    </div>
  `);
}

router.get('/signup/:token/form', (ctx) => {
  const verified = getSignupVerified(ctx);
  ctx.type = 'html';
  if (!verified || verified.token !== ctx.params.token) {
    ctx.redirect(`/signup/${ctx.params.token}`);
    return;
  }
  if (signups.linkStatus(ctx.params.token) !== 'active') {
    ctx.body = layout('cadastro', `<h1>Link inválido</h1><p class="muted">Este link de cadastro não está mais disponível.</p>`);
    return;
  }
  renderSignupForm(ctx, verified);
});

router.post('/signup/:token/submit', bodyParser(), async (ctx) => {
  const verified = getSignupVerified(ctx);
  ctx.type = 'html';
  if (!verified || verified.token !== ctx.params.token) {
    ctx.status = 400;
    ctx.body = layout('cadastro', `<h1>Sessão expirada</h1><p class="muted">Comece o cadastro de novo.</p>`);
    return;
  }
  if (signups.linkStatus(ctx.params.token) !== 'active') {
    ctx.status = 410;
    ctx.body = layout('cadastro', `<h1>Link inválido</h1><p class="muted">Este link de cadastro não está mais disponível.</p>`);
    return;
  }
  const name = (ctx.request.body.name || '').trim();
  const requestedUsername = (ctx.request.body.username || '').trim().toLowerCase();
  if (!name || !requestedUsername) {
    ctx.status = 400;
    ctx.body = layout('cadastro', `<h1>Faltou algo</h1><p class="muted">Nome e nome de usuário são obrigatórios.</p>`);
    return;
  }
  const check = await checkUsernameFor(requestedUsername, verified.email);
  if (!check.ok) {
    ctx.status = check.transient ? 502 : 409;
    renderSignupForm(ctx, verified, { error: check.reason, name, username: requestedUsername });
    return;
  }
  const username = check.username;
  signups.addRequest({ linkToken: ctx.params.token, email: verified.email, name, username });
  signups.consumeLink(ctx.params.token);
  ctx.cookies.set('metroon.signup-verified', '', { maxAge: 0 });
  ctx.body = layout('cadastro', `
    <h1>Recebido!</h1>
    <div class="card">
      <p class="muted">Seu pedido foi enviado para aprovação. Assim que ${escapeHtml(ADMIN_EMAIL)} aprovar, você já pode entrar normalmente pelo Google.</p>
    </div>
  `);
});

router.post('/admin/signup-links', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const maxUses = Math.max(1, parseInt(ctx.request.body.max_uses, 10) || 1);
  const expiresHours = Math.max(1, parseFloat(ctx.request.body.expires_hours) || 24);
  signups.createLink({ maxUses, expiresHours });
  ctx.redirect('/admin');
});

router.post('/admin/signup-links/:token/revoke', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  signups.revokeLink(ctx.params.token);
  ctx.redirect('/admin');
});

router.post('/admin/requests/:id/approve', bodyParser(), async (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const req = signups.getRequest(ctx.params.id);
  if (req && req.status === 'pending') {
    // Re-checked here, not just at submission: the name may have been taken
    // in the meantime (an account made by hand, another approval).
    const check = await checkUsernameFor(req.username, req.email, req.id);
    if (!check.ok) {
      ctx.redirect(`/admin?error=${encodeURIComponent(`Não aprovado (${req.email}): ${check.reason}`)}`);
      return;
    }
    allowlist.add(req.email);
    allowlist.setUsername(req.email, check.username);
    profiles.set(req.email, { name: req.name, avatar: null });
    signups.setRequestStatus(req.id, 'approved');
  }
  ctx.redirect('/admin');
});

router.post('/admin/requests/:id/reject', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  signups.setRequestStatus(ctx.params.id, 'rejected');
  ctx.redirect('/admin');
});

// The pool itself never needs a Synapse restart to hand out a slot (see
// bridge-pool.js) — but growing it does still need the admin to copy these
// files + vars.yml lines to the server and run ansible once, exactly like
// docs/ADICIONAR-PONTE.md's old per-person flow, just per-batch instead of
// per-person. This route is that "copy" step.
router.get('/admin/bridge-pool/:bridgeType/export', (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const bridgeType = ctx.params.bridgeType;
  if (!bridgePool.bridgeTypes().includes(bridgeType)) { ctx.status = 404; return; }
  const to = bridgePool.capacity(bridgeType) + 1; // suffixes start at 2
  const { files, varsSnippet } = bridgePool.exportBundle(bridgeType, 2, to);
  ctx.type = 'text/plain';
  ctx.set('Content-Disposition', `attachment; filename="${bridgeType}-pool-2-${to}.txt"`);
  ctx.body = `${files}\n\n--- cole em inventory/host_vars/boule.agorae.dedyn.io/vars.yml ---\n${varsSnippet}\n`;
});

router.post('/admin/bridge-pool/:bridgeType/expand', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const bridgeType = ctx.params.bridgeType;
  if (!bridgePool.bridgeTypes().includes(bridgeType)) { ctx.status = 404; return; }
  const count = parseInt(ctx.request.body.count, 10);
  if (count > 0) bridgePool.expand(bridgeType, count);
  ctx.redirect('/admin');
});

router.post('/admin/add', bodyParser(), async (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const email = (ctx.request.body.email || '').trim().toLowerCase();
  if (!email) { ctx.redirect('/admin'); return; }
  // An email that already has a name keeps it (adding again is harmless);
  // a new one must come with a name that passes the same checks as a signup.
  const existing = allowlist.usernameOf(email);
  const check = await checkUsernameFor(existing || ctx.request.body.username, email);
  if (!check.ok) {
    ctx.redirect(`/admin?error=${encodeURIComponent(`Não adicionado (${email}): ${check.reason}`)}`);
    return;
  }
  allowlist.add(email);
  allowlist.setUsername(email, check.username);
  ctx.redirect('/admin');
});

router.post('/admin/remove', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const email = (ctx.request.body.email || '').trim().toLowerCase();
  if (email) allowlist.remove(email);
  ctx.redirect('/admin');
});

// Scoped to our own router only (via the two POST routes above), never
// applied globally on `app` — @koa/bodyparser's `ctx.req.closed` check is
// a false positive for any request whose body has already fully arrived
// by the time it runs (true of virtually every small POST, not just
// aborted ones), which silently 499'd oidc-provider's own POST /token
// requests when this was mounted with `app.use(bodyParser())` instead.
app.use(router.routes()).use(router.allowedMethods());

app.listen(Number(PORT), () => {
  console.log(`metroon listening on :${PORT}, issuer ${ISSUER}`);
});
