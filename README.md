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

## Por que um app próprio, em vez de algo pronto como authentik

Uma versão anterior rodava [authentik](https://goauthentik.io/), um IdP
completo e self-hosted. Funcionava, mas o custo do dia a dia era alto pro
que era realmente necessário aqui: o modelo de objetos dele (flows,
stages, policies, providers, applications, bindings) tem peças demais —
até configurar via API significava perseguir uma cadeia de bugs quase
certos (redirect URI duplicada, `grant_types` vazio, uma policy lendo a
chave errada do contexto) antes de um único login funcionar de ponta a
ponta.

O requisito real é bem menor: login com Google, uma lista de e-mails
editável por um admin, e um **provedor** OIDC/OAuth2 de verdade que outros
serviços possam autenticar contra (o que descarta um simples forward-auth
gate). A biblioteca [oidc-provider](https://github.com/panva/node-oidc-provider)
já implementa a metade correta-pro-protocolo disso
(authorization/token/userinfo/JWKS/discovery) — o mesmo motor usado por
outros sistemas de identidade em produção — então a parte custom é só as
duas peças específicas deste laboratório: uma tela de login que já manda
pro Google, e uma página de administração da allowlist. Sem banco de
dados, sem grafo de flow/policy pra montar.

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

## Como funciona

### Rotas principais

- `GET /` — página geral. Deslogado, é só um botão "entrar"; logado,
  mostra quem você é, links pros serviços, e (só pro admin) um link pra
  `/admin`.
- `GET /login` — ponto de entrada de login (usado por `/` e `/admin`):
  manda pro Google, e no sucesso grava um cookie de sessão assinado
  (`metroon.session`, **30 dias**) pra qualquer e-mail permitido.
- `GET /profile` (POST pra salvar) — o único lugar pra editar nome e foto,
  ver "O terminal de perfil" abaixo.
- `GET /interaction/:uid` — onde o oidc-provider manda o navegador quando
  qualquer client (ex.: Forgejo) começa um login. Com um
  `metroon.session` válido, a interação termina **na hora** — é isso que
  faz logar num segundo app parecer "já estou logado", sem novo prompt do
  Google. Sem sessão, manda pro Google igual `/login`.
- `GET /google/callback` — troca o código do Google, lê o e-mail do
  userinfo, confere na allowlist (o e-mail admin sempre entra), grava
  `metroon.session`, depois termina a interação OIDC ou volta pra onde
  pediu `/login`.
- `GET /admin` — travado só em `metroon.session` batendo com
  `ADMIN_EMAIL` (senão redireciona pra `/login`). Formulários HTML simples
  adicionam/removem e-mails da allowlist. Cada pessoa aparece com foto,
  nome (o do perfil, ou o do pedido de cadastro) e usuário Matrix.
- `GET /admin/people/:email` — a página de uma pessoa (mesma trava de
  `/admin`): desde quando está na allowlist, usuário Matrix, perfil,
  pedidos de cadastro, IP da VPN, pontes em uso e liberação do double
  puppeting. Só lê; o botão de remover é o mesmo de `/admin`.
- A allowlist em si fica em `allowlist.enc`, criptografada AES-256-GCM sob
  `ALLOWLIST_KEY` — nunca em texto puro. Além dos e-mails, guarda o usuário
  Matrix de cada um e a data em que entrou (e-mails anteriores a isso ficam
  sem data).

### O terminal de perfil

`/profile` é o único lugar pra definir nome e foto — guardados como um
registro JSON simples + um arquivo de imagem por e-mail (não criptografado
como a allowlist; nome e foto não são o segredo de controle de acesso que
ela é). Salvar ali faz duas coisas:

1. **Expõe como claims OIDC.** O escopo `profile` do metroon passa a
   devolver `name`/`picture` (uma URL de volta pra `/avatar/<email>`) junto
   de `email` — qualquer client que pedir `openid email profile` (todos
   pedem) consegue ler. É também assim que o MAS pega um nome de exibição
   pra uma conta Matrix nova.
2. **Empurra a edição pro Matrix, Forgejo e praxis.md, best-effort**, pra
   quem já tem conta em cada um (`matrix-sync.js`/`forgejo-sync.js`/
   `praxis-sync.js`). Sem conta ainda, ou serviço fora do ar: no-op
   silencioso (logado, não lançado) — salvar seu próprio perfil aqui nunca
   depende de nenhum dos três estar de pé. Nenhum cria segredo novo: o lado
   Matrix usa uma conta admin dedicada (`MATRIX_ADMIN_TOKEN`); o lado
   Forgejo reaproveita `FORGEJO_ADMIN_USERNAME`/`_PASSWORD`; o lado
   praxis.md chama seu próprio endpoint interno
   (`POST /api/internal/profile-sync`), autenticado por um segredo
   compartilhado (`PRAXIS_INTERNAL_SYNC_SECRET`).

   Este é, deliberadamente, o **único** lugar onde essa edição é possível —
   o deployment `agorae` bloqueia a edição local em cada um dos três (uma
   flag do Synapse pro Matrix, um redirect no Traefik pro Forgejo, e um
   guard no próprio código do praxis.md), já que nenhum dos três tem, por
   si só, uma trava de configuração pronta pra isso. Ver "Profile editing
   is locked to metroon" em `agorae/docs/METROON.md` pra como cada um
   funciona — não é código deste repo, é configuração de deployment.

Concretamente, o lado Matrix acha o user id do e-mail via threepid lookup
do Synapse (nunca adivinha o localpart), impersona essa conta só pelo
tempo de subir o avatar novo, e ajusta `displayname`/`avatar_url` via API
admin. O lado Forgejo chama `PATCH /api/v1/user/settings?sudo=<username>`
(não o endpoint admin de editar usuário — esse exige `login_name`/
`source_id` sem jeito confiável de ler os valores atuais de volta, então
errar um dos dois arrisca reatribuir a fonte de login sem querer) e
`POST /api/v1/user/avatar` do mesmo jeito.

### Signup links — deixar alguém entrar sem já saber o e-mail dele

Sem isso, a única forma de entrar na allowlist era um admin já sabendo o
e-mail de alguém e digitando em `/admin`. Signup links (também geridos por
`/admin`) invertem isso: o admin gera um link (com número máximo de usos e
validade — 1 uso/24h por padrão), passa pra pessoa, e ela mesma se
cadastra — mas nunca automaticamente:

1. O link (`/signup/<token>`) leva a "Continuar com Google" — mesmo OAuth
   do resto do metroon, mas pousando num cookie **separado e efêmero**
   (`metroon.signup-verified`), nunca `metroon.session`. Terminar o login
   do Google por um signup link só prova "essa conta Google é real" — não
   dá acesso sozinho, por construção.
2. Verificada, a pessoa preenche nome completo e o username Matrix
   desejado, e envia — vira um **pedido pendente** (visível em `/admin`),
   consumindo um uso do link. O username é conferido já aqui (formato,
   nomes reservados, duplicados) e de novo na aprovação.
3. Um admin revisa ali e clica **aprovar** (o único gatilho real de
   `allowlist.add`) ou **rejeitar**. Aprovar também semeia o nome de
   exibição do perfil metroon a partir do que a pessoa digitou e grava o
   username junto ao e-mail na allowlist.

### O username Matrix é decidido aqui

O metroon é quem decide o username, e o MAS é obrigado a usá-lo: o claim
`preferred_username` do OIDC sai da allowlist (`allowlist.usernameOf`), e o
`claims_imports.localpart` do MAS está em `action: force`, então a pessoa
não escolhe nada no primeiro login do Element (ver `docs/METROON.md` no
agorae). Isso vale só na **criação** da conta; contas que já existem não
mudam (`src/backfill-usernames.js` grava o nome real delas).

Regras (`src/usernames.js`): 2 a 32 caracteres, `[a-z0-9._-]`, começando por
letra ou número; nomes reservados (`admin`, `metroon`… e tudo que começa com
`<tipo>_` ou `<tipo>bot`, de cada tipo de ponte). Um nome é recusado se já
está na allowlist com outro e-mail, se outro pedido pendente/aprovado o
usa, ou se o MAS já tem uma conta com ele (inclusive desativada). Se o MAS
não responde, o pedido é recusado com "tente de novo" — nunca tratado como
"livre". Um username fica reservado mesmo depois de remover o e-mail, porque
a conta Matrix continua existindo.

`npm test` roda os testes (`node --test`).

### propylaia — três peças independentes

`/propylaia` (`renderPropylaia` em `server.js`) reúne três coisas, cada
uma usável sozinha, todas atrás de login (bounce pra
`/login?next=/propylaia` se deslogado):

1. **Registro de peer WireGuard** (`wireguard.js`, classe
   `WireguardPeers`) — dá a cada e-mail permitido um IP auto-atribuído do
   `10.10.0.0/24` na primeira vez que abre `/propylaia` (só `.1`, o
   servidor, é reservado), e deixa colar a própria chave pública WireGuard
   num formulário. `POST /propylaia/key` também chama `syncPeerToHost`,
   que fala com o daemon **wireguard-helper** (fora deste repo, ver
   `agorae/roles/wireguard`) por um socket Unix — esse daemon é quem
   realmente adiciona o bloco `[Peer]` no `wg0.conf` do servidor e roda
   `wg syncconf`, na hora, sem passo de admin no meio.
2. **Reivindicação de slot do pool de pontes** (Discord/Slack/WhatsApp,
   `bridge-pool.js`) — cada slot é permanentemente atrelado ao sufixo do
   IP WireGuard que a pessoa já tem (`getSlot`), sem etapa separada de
   "reservar"/"liberar" — por design, pra não dessincronizar do que
   `wireguard.js` já sabe. `bridgectl setup <ponte>` busca isso sozinho
   via `GET /api/bridge-pool/:bridgeType`, autenticado pelo token de API
   do propylaia. Qualquer ponte fora do pool (Telegram, Signal, ...) usa
   em vez disso o formulário "Registrar ponte no servidor"
   (`bridge-requests.js`) — vira um pedido pendente em `/admin`, revisado
   manualmente (ver `agorae/docs/ADICIONAR-PONTE.md` pro porquê).
3. **Login web das pontes** (Discord/Slack/WhatsApp, `bridge-login.js`) —
   conectar a própria conta do Discord/Slack/WhatsApp na ponte sem abrir o
   Element. Reaproveita a impersonação Matrix de curta duração que o
   terminal de perfil já usa:
   1. Acha (ou cria) a sala 1:1 privada entre a pessoa e o bot da própria
      ponte (resolvido via `bridgePool.getSlot`). `ensureLoginRoom` espera
      o evento `m.room.member` do bot antes de mandar qualquer comando
      (evita corrida com o join assíncrono do bot), e reconfirma que
      **os dois** (bot e pessoa) ainda estão numa sala já cacheada antes
      de reusá-la — alguém que saiu da sala não volta sozinho.
   2. Manda o comando de login da própria ponte como se a pessoa tivesse
      digitado (`login-qr` Discord, `login qr` WhatsApp, `login app`
      Slack) — confirmado no código-fonte de cada ponte: as três ainda
      respondem a essa interface de comando por chat mesmo onde existe uma
      API HTTP de provisionamento mais nova (WhatsApp/Slack, framework
      `bridgev2`) — um mecanismo só, cobrindo as três.
   3. Faz poll da sala pela resposta do bot — um evento `m.image` (o QR,
      baixado via `/propylaia/bridge-login-media`) ou texto simples (os
      dois tokens do Slack, respondidos via
      `POST /propylaia/bridge-login/:bridgeType/reply`).
   4. `GET /propylaia/bridge-login/:bridgeType/status` é o que a página
      faz poll a cada ~2s pra renderizar QR/prompt e detectar "logado".
   5. O token de impersonação é de curta duração e revogado logo depois
      de usado — nada aqui é uma credencial permanente.

   Como a mensagem é mandada **como a própria conta da pessoa**
   (impersonação, não uma terceira identidade), isso não precisa de
   nenhuma concessão extra em `bridge.permissions` além da que
   `apply_pool_config` (no `bridgectl`) já escreve pro dono do slot.

   **Limitações conhecidas**: não existe comando de chat pra reimportar
   guilds do Discord ou portais de DM que a pessoa já saiu no Matrix — o
   próprio código-fonte das pontes só reconvida na criação do portal,
   nunca numa reconexão — então alguém que sai de uma sala bridgeada
   precisa esperar uma mensagem nova chegar (o que ainda não reconvida pra
   um portal de DM já existente) ou pedir pra um admin forçar o rejoin
   pela API admin do homeserver. Também: o space "geral" do Discord
   ("Discord", que agrupa tudo) não tem opção de configuração pra
   desativar — é fixo no binário da própria ponte; só Slack/WhatsApp
   suportam isso (`bridge.personal_filtering_spaces: false`, aplicado
   automaticamente pelo `bridgectl setup` — ver o README do
   [mautrix-bridge](https://github.com/recod-ai/mautrix-bridge)).

### Adicionando uma rota nova ao app

Rotas customizadas vivem em `provider.app` (`server.js`), não num
segundo app Koa envolvendo `provider.callback()` — isso é um handler
Node-padrão `(req, res)`, não middleware Koa, então montar via `app.use()`
dentro de um segundo app Koa quebra silenciosamente.

Se uma rota nova precisa de corpo de requisição parseado, escope o
`bodyParser()` só a essa rota (`router.post('/algo', bodyParser(), handler)`),
nunca `app.use(bodyParser())` global. `@koa/bodyparser` trata
`ctx.req.closed` como "cliente já desconectou, não parseia" — mas isso é
`true` pra praticamente qualquer POST pequeno que já chegou por completo
quando o middleware roda, não só requisições realmente abortadas. Montado
globalmente, isso já deu 499 silencioso no próprio `POST /token` do
oidc-provider (bug real, já corrigido) — escopar por rota evita isso de
vez.

### Integrando um novo client OIDC com login de um clique

A maioria dos apps com fonte de login OIDC ainda mostra a própria tela de
login com um botão "Entrar com metroon", em vez de já pular direto pro
metroon — isso é UI do próprio app, não algo que o metroon controla. Onde
uma experiência de um clique importa (ícones de serviço numa página
inicial, a própria lista de serviços do metroon), aponte direto pra rota
de início do OAuth2 do app em vez da homepage dele (a mesma URL que o
próprio botão "Entrar com metroon" do app usa) — isso pula a página
intermediária inteira: com sessão do metroon já ativa, entra direto; sem
sessão, já manda pro Google.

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
