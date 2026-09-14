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
import { syncMatrixProfile, findUserId, impersonate } from './matrix-sync.js';
import { Profiles } from './profiles.js';
import { SignupRequests } from './signup.js';
import { WireguardPeers, isValidWireguardPublicKey, syncPeerToHost } from './wireguard.js';
import { BridgeRequests, looksLikeRegistrationYaml, extractBridgeId } from './bridge-requests.js';
import { BridgePool } from './bridge-pool.js';
import { LOGIN_COMMANDS, ensureLoginRoom, sendMessage, latestBotMessage, downloadMedia } from './bridge-login.js';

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
const bridgeRequests = new BridgeRequests(DATA_DIR);
const bridgePool = new BridgePool(DATA_DIR);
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
    profile: ['name', 'picture'],
  },
  features: {
    devInteractions: { enabled: false },
  },
  async findAccount(ctx, id) {
    return {
      accountId: id,
      async claims() {
        const profile = profiles.get(id);
        return {
          sub: id,
          email: id,
          email_verified: true,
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

function bridgeStatusLabel(status) {
  return { pending: 'pendente', approved: 'instalado', rejected: 'rejeitado' }[status] || status;
}

function isAllowed(email) {
  return !!email && (email === adminEmailLower || allowlist.has(email));
}

function isAdminSession(ctx) {
  return sessionEmail(ctx) === adminEmailLower;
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
        <li><a href="https://archeion.agorae.dedyn.io:3000/user/oauth2/metroon"><span class="material-symbols-outlined">folder_code</span> archeion — git</a></li>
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
  ctx.type = 'html';
  ctx.body = layout('seu perfil', `
    <h1>Seu perfil</h1>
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
      <p class="muted">Isso atualiza seu nome e foto aqui e, quando já existir uma conta com esse e-mail, também no stoa (Matrix) e no archeion (Forgejo).</p>
    </div>
    <a class="btn-outline" href="/">← voltar</a>
  `);
}

function renderAdmin(ctx) {
  const rows = allowlist.list().map((email) => `
    <li>${escapeHtml(email)}
      <form method="post" action="/admin/remove" style="display:inline">
        <input type="hidden" name="email" value="${escapeHtml(email)}">
        <button type="submit">remover</button>
      </form>
    </li>`).join('');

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

  const linkRows = signups.listLinks().map((link) => `
    <li>
      <span><code>${ISSUER}/signup/${link.token}</code>
        <span class="badge${link.status === 'active' ? ' badge-success' : ''}">${signupStatusLabel(link.status)}</span>
        <span class="muted">${link.uses}/${link.maxUses} usos · expira ${new Date(link.expiresAt).toLocaleString('pt-BR')}</span>
      </span>
      ${link.status === 'active' ? `
      <form method="post" action="/admin/signup-links/${link.token}/revoke" style="display:inline">
        <button type="submit">revogar</button>
      </form>` : ''}
    </li>`).join('');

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

  const bridgeRows = bridgeRequests.list('pending').map((r) => `
    <li>
      <span><strong>${escapeHtml(r.bridgeId || '(sem id)')}</strong> — <span class="muted">${escapeHtml(r.email)}</span></span>
      <span>
        <a class="btn-outline" href="/admin/bridge-requests/${r.id}/raw" style="padding:4px 12px;font-size:12px">baixar yaml</a>
        <form method="post" action="/admin/bridge-requests/${r.id}/approve" style="display:inline">
          <button type="submit" class="btn-primary">instalado</button>
        </form>
        <form method="post" action="/admin/bridge-requests/${r.id}/reject" style="display:inline">
          <button type="submit">rejeitar</button>
        </form>
      </span>
    </li>`).join('');

  ctx.type = 'html';
  ctx.body = layout('metroon admin', `
    <h1>Allowlist</h1>
    <p class="muted">E-mails abaixo (além de ${escapeHtml(ADMIN_EMAIL)}, sempre permitido) podem entrar em qualquer serviço da agorae.</p>
    <div class="card">
      <ul class="allowlist">${rows || '<li class="muted">ninguém mais ainda</li>'}</ul>
      <form class="inline" method="post" action="/admin/add">
        <input type="email" name="email" placeholder="alguem@exemplo.com" required>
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
      <ul class="allowlist">${linkRows || '<li class="muted">nenhum link criado ainda</li>'}</ul>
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
      <h2>Pool de pontes (propylaia)</h2>
      <p class="muted">Discord/Slack/WhatsApp já vêm pré-registrados em lote — <code>bridgectl</code> busca as credenciais sozinho (ver docs/ADICIONAR-PONTE.md "Pool de pontes"), sem passar por aprovação aqui. "baixar lote atual" gera o <code>registration.yaml</code> de cada slot já gerado + o trecho de <code>vars.yml</code> — precisa disso aplicado no servidor (copiar os arquivos + rodar o ansible, uma vez só) antes que os slots realmente funcionem no Synapse. "expandir" só gera mais slots aqui; ainda precisa baixar o lote de novo e aplicar.</p>
      <ul class="allowlist">${poolRows}</ul>
    </div>
    <div class="card">
      <h2>Pedidos de registro de ponte (propylaia)</h2>
      <p class="muted">Só para pontes fora do pool acima (sem um default "todo mundo pode usar" documentado, ex.: Teams). Vem do formulário em <code>/propylaia</code> — "baixar yaml" pega o <code>registration.yaml</code> pra seguir docs/ADICIONAR-PONTE.md. "instalado" só marca o pedido como resolvido depois que você fizer isso à mão; nada aqui mexe no Synapse sozinho.</p>
      <ul class="allowlist">${bridgeRows || '<li class="muted">nenhum pedido pendente</li>'}</ul>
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
const WIREGUARD_SERVER_PUBKEY = 'SKBuKOiVVewnu7v5urhQR16RLOpzamcX2+onMV3v8A0=';
const WIREGUARD_SERVER_VPN_IP = '10.10.0.1';
const SYNAPSE_URL = 'https://boule.agorae.dedyn.io';
const MATRIX_DOMAIN = 'agorae.dedyn.io';

function renderPropylaia(ctx) {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) {
    ctx.redirect(`/login?next=${encodeURIComponent('/propylaia')}`);
    return;
  }
  const peer = wireguardPeers.ensure(email);
  const syncError = typeof ctx.query.sync_error === 'string' ? ctx.query.sync_error : null;
  const bridgeSubmitted = ctx.query.bridge_submitted === '1';
  const myBridgeRequests = bridgeRequests.listForEmail(email);
  const myBridgeRows = myBridgeRequests.length ? `
    <ul class="allowlist" style="margin-top:12px">${myBridgeRequests.map((r) => `
      <li><span>${escapeHtml(r.bridgeId || '(sem id)')}</span> <span class="badge${r.status === 'approved' ? ' badge-success' : ''}">${bridgeStatusLabel(r.status)}</span></li>
    `).join('')}</ul>
  ` : '';
  ctx.type = 'html';
  ctx.body = layout('propylaia', `
    <h1>propylaia</h1>
    <p class="muted">Como ligar sua própria ponte (Slack, Discord, WhatsApp, Telegram, Signal...) ao stoa, usando <a href="${BRIDGE_REPO_URL}">bridgectl</a> — ela roda no <strong>seu computador</strong>, não neste servidor.</p>

    <div class="callout-warning">
      <p><strong>Antes de começar:</strong> essas pontes não são oficiais das plataformas que conectam — usar uma delas pode violar os termos de uso do Discord/WhatsApp/etc. e, em tese, gerar um banimento da sua conta lá. É o mesmo risco que qualquer cliente não-oficial (a maioria vem com avisos parecidos). Rodar a ponte no seu próprio computador (em vez de num servidor compartilhado) reduz esse risco — é o comportamento de acesso mais parecido com o de um app oficial — mas não o elimina. Use por sua conta e risco, com uma conta que você não se importaria de perder.</p>
    </div>

    ${syncError ? `<div class="callout-warning"><p><strong>Chave salva, mas não conseguimos aplicá-la no servidor agora:</strong> ${escapeHtml(syncError)}. Tente enviar de novo em instantes ou avise ${escapeHtml(ADMIN_EMAIL)}.</p></div>` : ''}

    <div class="card">
      <h2>Sua conexão VPN</h2>
      <p class="muted">O metroon já reservou um IP fixo pra você nesta VPN — <strong>${peer.ip}</strong>. Cole sua chave pública WireGuard abaixo (a que sai de <code>wg pubkey</code>) — assim que enviar, ela já é liberada no servidor automaticamente, sem precisar de um administrador no meio do caminho.</p>
      <form method="post" action="/propylaia/key">
        <label>Sua chave pública WireGuard
          <input type="text" name="public_key" value="${escapeHtml(peer.publicKey || '')}" placeholder="ex.: 4NnP...xyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234=" required>
        </label>
        <button type="submit" class="btn-primary">${peer.publicKey ? 'Atualizar chave' : 'Registrar chave'}</button>
      </form>
      ${peer.publicKey && !syncError ? '<p class="muted" style="margin-top:8px"><span class="badge badge-success">ativa</span> seu túnel já deve funcionar — teste com o passo de ping abaixo.</p>' : ''}
      <p class="muted" style="margin-top:8px">Seu token de API (separado da chave WireGuard acima) — <code>bridgectl vpn-init</code> vai pedir isso pra buscar sozinho as credenciais de Discord/Slack/WhatsApp: <code>${peer.apiToken}</code></p>
    </div>

    <div class="card">
      <h2>No seu computador</h2>
      <ol class="steps">
        <li><div>
          <p>Instale as dependências e o <a href="${BRIDGE_REPO_URL}">bridgectl</a> (precisa de sessão gráfica — ele guarda os segredos no chaveiro do GNOME/KDE):</p>
          <pre><code>sudo pacman -S python-keyring gnome-keyring wireguard-tools   # Arch; noutras distros: pip install --user keyring
./install.sh</code></pre>
        </div></li>
        <li><div>
          <p>Configure o peer deste servidor uma única vez (o <code>bridgectl</code> grava isso e não pergunta de novo):</p>
          <pre><code>bridgectl vpn-init</code></pre>
          <p>Responda com:</p>
          <pre><code>Chave pública do servidor: ${WIREGUARD_SERVER_PUBKEY}
Endereço do servidor: ${WIREGUARD_ENDPOINT}
IP do servidor na VPN: ${WIREGUARD_SERVER_VPN_IP}
Token de API (propylaia): ${peer.apiToken}</code></pre>
        </div></li>
        <li><div>
          <p>Gere sua chave e conecte — a privada nunca sai da sua máquina, nunca toca disco fora de um arquivo temporário que o próprio comando apaga, e é movida pro chaveiro do sistema (não fica em <code>/etc/wireguard</code>):</p>
          <pre><code>bridgectl vpn</code></pre>
          <p>Ele mostra sua chave pública e para, esperando você confirmar. Cole essa chave no campo acima, envie, e só então responda "s" no terminal — ele importa a conexão no NetworkManager e já sobe o túnel sozinho.</p>
          <p>Confirme com <code>ping ${WIREGUARD_SERVER_VPN_IP}</code> que o túnel está de pé. Isso é feito uma vez só, não por ponte — a conexão fica disponível no painel de rede do seu sistema igual uma VPN comum (aparece como "bridgectl-vpn"), e trocar de rede/Wi-Fi não a derruba.</p>
        </div></li>
        <li><p>Rode <code>bridgectl init</code> uma vez — ele pergunta o domínio do Synapse (<code>agorae.dedyn.io</code>), o endereço público HTTPS dele (<code>${SYNAPSE_URL}</code>), <strong>seu IP nesta VPN</strong> (o de cima, <code>${peer.ip}</code>) e seu Matrix ID.</p></li>
        <li><p>Para <strong>Discord, Slack ou WhatsApp</strong>, rode <code>bridgectl setup &lt;ponte&gt;</code> — já vêm pré-registrados no Synapse em lote, então isso busca sozinho suas credenciais reais (usando o token de API de cima) e não pede mais nada: sem "reveal", sem esperar aprovação. Pra qualquer outra ponte (ex.: Telegram, Signal, Teams), <code>setup</code> gera um registro novo do zero e o passo seguinte de registrar no servidor ainda se aplica.</p></li>
        <li><div>
          <p>Ligue o serviço e acompanhe o log:</p>
          <pre><code>systemctl --user enable --now mautrix-bridge@&lt;ponte&gt;
journalctl --user -u mautrix-bridge@&lt;ponte&gt; -f</code></pre>
        </div></li>
        <li><p>Configure o <em>double puppeting</em> (comando <code>login-matrix</code> na sala de gerenciamento da ponte, de propósito manual — não automático) para que suas próprias mensagens apareçam como você, não como um "fantasma" da ponte.</p></li>
      </ol>
      <p class="muted" style="margin-top:14px">Antes de ir com tudo pro stoa de verdade, o <code>docs/TESTING.md</code> do bridgectl tem um passo a passo pra validar cada peça isolada.</p>
    </div>

    <div class="card">
      <h2>Conectar sua conta (Discord/Slack/WhatsApp)</h2>
      <p class="muted">Depois do passo 6 acima (<code>systemctl --user enable --now</code>), conecte sua conta direto por aqui — sem precisar achar/abrir uma conversa com o bot da sua ponte no Element. Isso manda o comando de login por você (com a sua própria identidade) e mostra a resposta (QR code, ou os campos que o Slack pede) nesta página.</p>
      ${['discord', 'whatsapp', 'slack'].map((t) => `
        <div class="bridge-login" data-bridge="${t}" style="border-top:1px solid var(--border);padding-top:16px;margin-top:16px">
          <h3 style="margin:0 0 8px;font-size:14px;text-transform:capitalize">${t}</h3>
          <button type="button" class="btn-outline" data-action="start">Conectar</button>
          <div class="bridge-login-status muted" style="margin-top:10px">ainda não iniciado</div>
        </div>
      `).join('')}
    </div>
    <script>
    (function () {
      function escapeHtmlClient(s) {
        var div = document.createElement('div');
        div.textContent = s;
        return div.innerHTML;
      }
      document.querySelectorAll('.bridge-login').forEach(function (widget) {
        var bridgeType = widget.dataset.bridge;
        var statusEl = widget.querySelector('.bridge-login-status');
        var startBtn = widget.querySelector('[data-action="start"]');
        var polling = null;

        function stopPolling() {
          if (polling) { clearInterval(polling); polling = null; }
        }

        function render(data) {
          if (data.type === 'image') {
            statusEl.innerHTML = '<img src="' + data.media_url + '" alt="QR code" style="max-width:220px;display:block;margin-top:4px">' +
              '<p class="muted" style="margin-top:8px">Escaneie com o app. Se expirar, clique em "Conectar" de novo.</p>';
          } else if (data.type === 'text') {
            var isPrompt = /please enter/i.test(data.text);
            var isDone = /successfully|logged in/i.test(data.text);
            statusEl.innerHTML = '<p>' + escapeHtmlClient(data.text) + '</p>' + (isPrompt ? (
              '<form class="inline reply-form"><input type="text" name="text" placeholder="cole aqui" required>' +
              '<button type="submit" class="btn-primary">Enviar</button></form>'
            ) : '');
            var form = widget.querySelector('.reply-form');
            if (form) {
              form.addEventListener('submit', function (e) {
                e.preventDefault();
                var text = form.text.value;
                form.querySelector('button').disabled = true;
                fetch('/propylaia/bridge-login/' + bridgeType + '/reply', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                  body: 'text=' + encodeURIComponent(text),
                }).then(function () {
                  statusEl.innerHTML = '<p class="muted">enviado, aguardando…</p>';
                  poll();
                });
              });
            }
            if (isDone) stopPolling();
          } else {
            statusEl.innerHTML = '<p class="muted">aguardando resposta da ponte…</p>';
          }
        }

        function poll() {
          fetch('/propylaia/bridge-login/' + bridgeType + '/status')
            .then(function (r) { return r.json(); })
            .then(function (data) {
              if (data.error) { statusEl.innerHTML = '<p class="muted">' + escapeHtmlClient(data.error) + '</p>'; return; }
              render(data);
            })
            .catch(function () {});
        }

        startBtn.addEventListener('click', function () {
          startBtn.disabled = true;
          statusEl.innerHTML = '<p class="muted">iniciando…</p>';
          fetch('/propylaia/bridge-login/' + bridgeType + '/start', { method: 'POST' })
            .then(function (r) { return r.json(); })
            .then(function (data) {
              startBtn.disabled = false;
              if (data.error) { statusEl.innerHTML = '<p class="muted">' + escapeHtmlClient(data.error) + '</p>'; return; }
              stopPolling();
              poll();
              polling = setInterval(poll, 2000);
            })
            .catch(function () { startBtn.disabled = false; });
        });
      });
    })();
    </script>

    <div class="card">
      <h2>Registrar ponte no servidor (só fora do pool)</h2>
      <p class="muted">Discord, Slack e WhatsApp <strong>não precisam disso</strong> — já vêm pré-registrados, <code>bridgectl setup &lt;ponte&gt;</code> resolve sozinho. Isso aqui é só pra qualquer outra ponte (Telegram, Signal, Teams...): cole a saída de <code>bridgectl reveal &lt;ponte&gt;</code> — vira um pedido pendente para ${escapeHtml(ADMIN_EMAIL)} revisar e instalar (nada aqui registra a ponte sozinho: isso ainda exige uma mudança manual no servidor, ver docs/ADICIONAR-PONTE.md).</p>
      ${bridgeSubmitted ? '<p class="muted"><span class="badge badge-success">enviado</span> pedido recebido — acompanhe o status abaixo.</p>' : ''}
      <form method="post" action="/propylaia/register-bridge">
        <label>Saída de <code>bridgectl reveal</code>
          <textarea name="registration_yaml" rows="10" placeholder="id: discord&#10;url: http://${peer.ip}:29334&#10;as_token: ...&#10;hs_token: ...&#10;..." required></textarea>
        </label>
        <button type="submit" class="btn-primary">Enviar pedido</button>
      </form>
      ${myBridgeRows}
    </div>
    <a class="btn-outline" href="/">← voltar</a>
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

router.post('/propylaia/register-bridge', bodyParser(), (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }
  const yaml = (ctx.request.body.registration_yaml || '').trim();
  if (!looksLikeRegistrationYaml(yaml)) {
    ctx.status = 400;
    ctx.type = 'html';
    ctx.body = layout('propylaia', `
      <h1>Isso não parece um registration.yaml</h1>
      <p class="muted">Confira se colou a saída completa de <code>bridgectl reveal &lt;ponte&gt;</code> — precisa ter <code>id</code>, <code>url</code>, <code>as_token</code> e <code>hs_token</code>.</p>
      <a class="btn-outline" href="/propylaia">← voltar</a>
    `);
    return;
  }
  bridgeRequests.add({ email, bridgeId: extractBridgeId(yaml), registrationYaml: yaml });
  ctx.redirect('/propylaia?bridge_submitted=1');
});

// bridgectl's own client (not a browser) — auth is the per-person API
// token shown on /propylaia (see wireguard.js's ensure()), not the login
// cookie. Hands back a pre-registered appservice's real credentials for
// whichever bridge type was requested — nothing here touches Synapse or
// the allowlist, it only reads what bridge-pool.js already generated.
router.get('/api/bridge-pool/:bridgeType', async (ctx) => {
  const token = (ctx.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
  const email = token && wireguardPeers.findByApiToken(token);
  if (!email) { ctx.status = 401; ctx.type = 'json'; ctx.body = { error: 'invalid or missing token' }; return; }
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
    registration_yaml: bridgePool.formatRegistrationYaml(slot),
  };
});

// Drives a bridge bot's login command (login-qr, login qr, login app) on
// the student's own behalf, so /propylaia can show the QR/form directly
// instead of the student having to DM their own numbered bot in Element —
// see docs/PROPOSTA-LOGIN-WEB.md. All three routes below are browser-facing
// (session cookie auth, like the rest of /propylaia), unlike /api/bridge-pool.
async function resolveBridgeLoginSlot(ctx) {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return null; }
  const bridgeType = ctx.params.bridgeType;
  if (!LOGIN_COMMANDS[bridgeType]) {
    ctx.status = 404;
    ctx.type = 'json';
    ctx.body = { error: `sem login automatizado para essa ponte — uma de: ${Object.keys(LOGIN_COMMANDS).join(', ')}` };
    return null;
  }
  const peer = wireguardPeers.byEmail[email];
  const slot = peer && bridgePool.getSlot(bridgeType, peer.ip);
  if (!slot) {
    ctx.status = 409;
    ctx.type = 'json';
    ctx.body = { error: 'sem slot de pool pra essa ponte ainda — confirme seu IP WireGuard nesta página primeiro' };
    return null;
  }
  return { email, bridgeType, peer, slot, botMxid: `@${slot.botUsername}:${MATRIX_DOMAIN}` };
}

router.post('/propylaia/bridge-login/:bridgeType/start', bodyParser(), async (ctx) => {
  const found = await resolveBridgeLoginSlot(ctx);
  if (!found) return;
  const { email, bridgeType, peer, slot, botMxid } = found;
  let imp;
  try {
    const ownerMxid = await findUserId(email);
    if (!ownerMxid) {
      ctx.status = 409;
      ctx.type = 'json';
      ctx.body = { error: 'ainda não existe conta Matrix para o seu e-mail — entre no Element pelo menos uma vez e tente de novo' };
      return;
    }
    imp = await impersonate(ownerMxid);
    const roomId = await ensureLoginRoom({ token: imp.token, existingRoomId: slot.loginRoomId, botMxid, ownerMxid });
    const startedAt = Date.now() - 1000; // small buffer so the command we're about to send counts as "after"
    await sendMessage(imp.token, roomId, LOGIN_COMMANDS[bridgeType]);
    bridgePool.setLoginSession(bridgeType, peer.ip, { roomId, startedAt });
    ctx.type = 'json';
    ctx.body = { ok: true };
  } catch (err) {
    console.error('bridge-login start failed:', err);
    ctx.status = 502;
    ctx.type = 'json';
    ctx.body = { error: err.message || 'falha ao iniciar login' };
  } finally {
    if (imp) await imp.close();
  }
});

router.get('/propylaia/bridge-login/:bridgeType/status', async (ctx) => {
  const found = await resolveBridgeLoginSlot(ctx);
  if (!found) return;
  const { email, slot, botMxid } = found;
  if (!slot.loginRoomId) {
    ctx.status = 409;
    ctx.type = 'json';
    ctx.body = { error: 'login ainda não foi iniciado' };
    return;
  }
  let imp;
  try {
    const ownerMxid = await findUserId(email);
    imp = await impersonate(ownerMxid);
    const message = await latestBotMessage(imp.token, slot.loginRoomId, botMxid, slot.loginStartedAt || 0);
    ctx.type = 'json';
    ctx.body = message
      ? (message.type === 'image'
        ? { type: 'image', media_url: `/propylaia/bridge-login-media?mxc=${encodeURIComponent(message.mxc)}` }
        : { type: 'text', text: message.text })
      : { type: 'waiting' };
  } catch (err) {
    console.error('bridge-login status failed:', err);
    ctx.status = 502;
    ctx.type = 'json';
    ctx.body = { error: err.message || 'falha ao consultar status' };
  } finally {
    if (imp) await imp.close();
  }
});

router.post('/propylaia/bridge-login/:bridgeType/reply', bodyParser(), async (ctx) => {
  const found = await resolveBridgeLoginSlot(ctx);
  if (!found) return;
  const { email, slot } = found;
  const text = (ctx.request.body.text || '').trim();
  if (!text) { ctx.status = 400; ctx.type = 'json'; ctx.body = { error: 'texto vazio' }; return; }
  if (!slot.loginRoomId) {
    ctx.status = 409;
    ctx.type = 'json';
    ctx.body = { error: 'login ainda não foi iniciado' };
    return;
  }
  let imp;
  try {
    const ownerMxid = await findUserId(email);
    imp = await impersonate(ownerMxid);
    await sendMessage(imp.token, slot.loginRoomId, text);
    ctx.type = 'json';
    ctx.body = { ok: true };
  } catch (err) {
    console.error('bridge-login reply failed:', err);
    ctx.status = 502;
    ctx.type = 'json';
    ctx.body = { error: err.message || 'falha ao enviar resposta' };
  } finally {
    if (imp) await imp.close();
  }
});

// Proxies a QR code (or any bot-sent image) so the browser never needs its
// own Matrix access token — impersonation is per-request here too, same as
// the other three routes, rather than caching a token across calls.
router.get('/propylaia/bridge-login-media', async (ctx) => {
  const email = sessionEmail(ctx);
  if (!isAllowed(email)) { ctx.status = 403; return; }
  const mxc = ctx.query.mxc;
  if (typeof mxc !== 'string') { ctx.status = 400; return; }
  let imp;
  try {
    const ownerMxid = await findUserId(email);
    if (!ownerMxid) { ctx.status = 404; return; }
    imp = await impersonate(ownerMxid);
    const { contentType, buffer } = await downloadMedia(imp.token, mxc);
    ctx.type = contentType;
    ctx.body = buffer;
  } catch (err) {
    console.error('bridge-login media proxy failed:', err);
    ctx.status = 502;
  } finally {
    if (imp) await imp.close();
  }
});

// General login: sets a 30-day metroon session for any allowed email. Used
// directly (root/admin) and reused below for OIDC interactions — logging
// in once here is what makes every other agorae service "already logged
// in" (no repeated Google prompts per app).
router.get('/login', (ctx) => {
  const state = crypto.randomBytes(16).toString('hex');
  const next = typeof ctx.query.next === 'string' && ctx.query.next.startsWith('/') ? ctx.query.next : '/';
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
  await Promise.all([
    syncMatrixProfile({ email, name, avatar }),
    syncForgejoProfile({ email, name, avatar }),
    syncPraxisProfile({ email, name, avatar }),
  ]);

  ctx.redirect('/profile');
});

router.get('/avatar/:email', (ctx) => {
  const profile = profiles.get(ctx.params.email);
  const filePath = profile && profiles.avatarPath(ctx.params.email);
  if (!filePath || !existsSync(filePath)) { ctx.status = 404; return; }
  ctx.type = profile.avatarContentType || 'application/octet-stream';
  ctx.body = createReadStream(filePath);
});

// The full agorae directory (everyone allowed through metroon, name +
// email) — lets praxis.md offer an autocomplete when adding a project/kb
// member instead of asking an admin to type someone's email from memory
// (see praxis.md's app/main.py, GET /api/directory). Reuses the same
// shared secret as the profile-sync calls that go the other direction
// (metroon → praxis.md); it's the one trust boundary between the two, not
// specific to either direction.
router.get('/internal/directory', (ctx) => {
  const secret = process.env.PRAXIS_INTERNAL_SYNC_SECRET;
  if (!secret || ctx.get('x-internal-secret') !== secret) { ctx.status = 401; return; }
  const emails = new Set([adminEmailLower, ...allowlist.list()]);
  ctx.type = 'json';
  ctx.body = [...emails].map((email) => ({ email, name: profiles.get(email)?.name || null }));
});

router.get('/admin', (ctx) => {
  if (!isAdminSession(ctx)) {
    ctx.redirect(`/login?next=${encodeURIComponent('/admin')}`);
    return;
  }
  renderAdmin(ctx);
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
  ctx.body = layout('cadastro', `
    <h1>Complete seu cadastro</h1>
    <div class="card">
      <p class="muted">Identidade confirmada: <strong>${escapeHtml(verified.email)}</strong></p>
      <form method="post" action="/signup/${ctx.params.token}/submit">
        <label>Nome completo
          <input type="text" name="name" required>
        </label>
        <label>Nome de usuário desejado (para o stoa/Element)
          <input type="text" name="username" pattern="[a-z0-9._-]+" title="letras minúsculas, números, ponto, hífen ou underscore" required>
        </label>
        <button type="submit" class="btn-primary">Enviar para aprovação</button>
      </form>
      <p class="muted">Um administrador vai revisar seu pedido — você só tem acesso depois que ele(a) aprovar.</p>
    </div>
  `);
});

router.post('/signup/:token/submit', bodyParser(), (ctx) => {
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
  const username = (ctx.request.body.username || '').trim().toLowerCase();
  if (!name || !username) {
    ctx.status = 400;
    ctx.body = layout('cadastro', `<h1>Faltou algo</h1><p class="muted">Nome e nome de usuário são obrigatórios.</p>`);
    return;
  }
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

router.post('/admin/requests/:id/approve', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const req = signups.getRequest(ctx.params.id);
  if (req && req.status === 'pending') {
    allowlist.add(req.email);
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

router.get('/admin/bridge-requests/:id/raw', (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const req = bridgeRequests.get(ctx.params.id);
  if (!req) { ctx.status = 404; return; }
  const localpart = req.email.split('@')[0].replace(/[^a-z0-9._-]/gi, '_');
  ctx.type = 'text/plain';
  ctx.set('Content-Disposition', `attachment; filename="${localpart}-${req.bridgeId || 'bridge'}.yaml"`);
  ctx.body = req.registrationYaml;
});

router.post('/admin/bridge-requests/:id/approve', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  bridgeRequests.setStatus(ctx.params.id, 'approved');
  ctx.redirect('/admin');
});

router.post('/admin/bridge-requests/:id/reject', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  bridgeRequests.setStatus(ctx.params.id, 'rejected');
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

router.post('/admin/add', bodyParser(), (ctx) => {
  if (!isAdminSession(ctx)) { ctx.status = 403; return; }
  const email = (ctx.request.body.email || '').trim().toLowerCase();
  if (email) allowlist.add(email);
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
