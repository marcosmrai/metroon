# metroon

Registro de acesso e provedor de login único para os serviços do laboratório
`agorae` (Matrix, Forgejo, praxis.md). Um único app Node.js/Koa que junta:

- **Login com Google** + uma lista de permitidos (allowlist) administrada à
  mão, criptografada em repouso (AES-256-GCM) — só quem está na allowlist
  consegue entrar em qualquer serviço do laboratório.
- Um **provedor OIDC de verdade** (via [`oidc-provider`](https://github.com/panva/node-oidc-provider)),
  pra que Forgejo, praxis.md e o Matrix (via MAS) autentiquem contra o
  metroon em vez de falar com o Google diretamente — o Google só é
  configurado uma vez, aqui.
- Um **terminal de perfil único** (`/profile`): nome e foto editados aqui se
  propagam para Matrix, Forgejo e praxis.md (cada sincronização é opcional e
  não-bloqueante — se um serviço estiver fora do ar, os outros continuam
  funcionando).
- A página **`/propylaia`**: onde um aluno cria sua própria ponte (Discord/
  Slack/WhatsApp) — reivindica um slot pré-registrado do pool de pontes,
  conecta sua VPN WireGuard, e faz login direto na ponte (QR code do Discord/
  WhatsApp, token do Slack) sem precisar abrir o Element — tudo via
  impersonação Matrix de curta duração (ver `src/bridge-login.js` e
  `src/matrix-sync.js`).
- Provisionamento de peers **WireGuard** para as máquinas que rodam pontes de
  alunos, via um daemon local (`wireguard-helper`, fora deste repo — ver o
  projeto `agorae`) acessado por socket Unix.

Este projeto é deployado como parte do laboratório `agorae`
(`agorae/roles/metroon`, a partir de um checkout-irmão deste repositório —
ver `agorae/docs/METROON.md` para como isso funciona e quais variáveis de
ambiente configurar em produção).

## Rodando localmente

```bash
npm install
DATA_DIR=./data ISSUER=http://localhost:4000 PORT=4000 \
  COOKIE_SECRET=$(openssl rand -hex 32) \
  ALLOWLIST_KEY=$(openssl rand -hex 32) \
  ADMIN_EMAIL=voce@example.com \
  GOOGLE_CLIENT_ID=... GOOGLE_CLIENT_SECRET=... \
  node src/server.js
```

Só `COOKIE_SECRET`, `ALLOWLIST_KEY` (64 caracteres hex — `openssl rand -hex 32`),
`GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` são obrigatórios. Todo o resto
(Matrix, MAS, Forgejo, praxis.md, WireGuard) é opcional — cada integração
faz nada silenciosamente se sua variável não estiver definida.

## Variáveis de ambiente

| Variável | Obrigatória | Descrição |
|---|---|---|
| `ISSUER` | sim | URL pública deste serviço (usada como `issuer` do OIDC) |
| `PORT` | não (padrão 4000) | porta HTTP |
| `DATA_DIR` | não (padrão `/data`) | onde ficam `allowlist.enc`, `jwks.json`, perfis, peers etc. |
| `ADMIN_EMAIL` | sim | único e-mail sempre liberado, mesmo se não estiver na allowlist |
| `COOKIE_SECRET` | sim | assina os cookies de sessão |
| `ALLOWLIST_KEY` | sim | chave AES-256-GCM da allowlist (64 hex) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | sim | único cliente OAuth2 do Google usado no laboratório inteiro |
| `WIREGUARD_HELPER_SOCKET` | não | socket Unix do daemon que aplica peers no `wg0` do servidor |
| `MATRIX_HOMESERVER_URL` / `MATRIX_ADMIN_TOKEN` | não | sincronização de perfil com o Synapse |
| `MAS_URL` / `MAS_ADMIN_CLIENT_ID` / `MAS_ADMIN_CLIENT_SECRET` | não | impersonação via MAS (login de pontes em `/propylaia`) — ver `src/matrix-sync.js` |
| `FORGEJO_URL` / `FORGEJO_ADMIN_USERNAME` / `FORGEJO_ADMIN_PASSWORD` | não | sincronização de perfil com o Forgejo |
| `PRAXIS_URL` / `PRAXIS_INTERNAL_SYNC_SECRET` | não | sincronização de perfil com o praxis.md |

## Estrutura do código (`src/`)

- `server.js` — todas as rotas HTTP (Koa), monta as peças abaixo.
- `allowlist.js` — lista de e-mails permitidos, criptografada em disco.
- `google.js` — troca de código OAuth2 do Google.
- `jwks.js` — par de chaves de assinatura do provedor OIDC (gerado uma vez, persistido).
- `layout.js` — HTML compartilhado entre as páginas (sem framework de frontend).
- `profiles.js` — perfis (nome/foto) editados em `/profile`.
- `signup.js` — fluxo de convite/cadastro de novos e-mails na allowlist.
- `matrix-sync.js` — sincronização de perfil com Synapse + impersonação via MAS.
- `forgejo-sync.js` / `praxis-sync.js` — sincronização de perfil com cada serviço.
- `wireguard.js` — peers WireGuard e o cliente do socket do `wireguard-helper`.
- `bridge-pool.js` — pool de slots de appservice pré-registrados (Discord/Slack/WhatsApp) que `/propylaia` distribui aos alunos.
- `bridge-requests.js` — pedidos de registro de pontes fora do pool (ex.: Telegram), revisados manualmente pelo admin.
- `bridge-login.js` — dirige o login por chat da própria ponte (QR/token) em nome do aluno, via impersonação — o que faz `/propylaia` mostrar QR code sem precisar do Element.

## Testando mudanças

Não há suíte de testes automatizada. Mudanças em `src/*.js` são validadas
com `node --check src/arquivo.js` e, quando possível, um teste isolado via
`node -e` (mock de `fetch`/dependências) — ver o histórico de commits deste
repo e do `agorae` para exemplos do estilo usado.
