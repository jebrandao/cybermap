# CyberMap

Mapa de ataques cibernéticos, inspirado no [Kaspersky Cyberthreat Map](https://cybermap.kaspersky.com/).

## Como funciona

- **Fonte de dados**: [DShield / SANS Internet Storm Center](https://isc.sans.edu/api/) — API pública, sem chave, com dados agregados de scans/ataques reportados por uma rede voluntária de sensores.
- **Coleta**: `scripts/fetch-dshield.mjs` roda via GitHub Actions (`.github/workflows/update-data.yml`), busca as top portas e IPs atacantes, resolve o país de cada IP e grava tudo em `data/attacks.json`.
- **Disparo**: o `schedule` (cron) nativo do GitHub Actions é "melhor esforço" — em repositórios com pouco tráfego costuma atrasar bastante. É uma limitação conhecida do GitHub, sem solução gratuita que não dependa de um serviço externo. Existe uma opção de disparo externo mais preciso documentada abaixo, caso queiram uma cadência mais confiável no futuro.
- **Visualização**: `src/app.js` usa D3.js para desenhar um mapa-múndi (`data/world-110m.json`) e animar arcos entre o país de origem e pontos de destino estilizados.

## Limitações importantes (leia antes de divulgar como "tempo real")

- O DShield não expõe a localização real dos sensores/alvos por privacidade. Os pontos de **destino** no mapa são ilustrativos (42 hubs fixos, definidos em `TARGET_HUBS` e gravados em `hubs` no JSON), não geografia real.
- Os IPs de **origem** vêm de duas fontes: os 100 mais ativos do DShield (`topips`; os 20 primeiros também ganham tags de threat feed via `api/ip`) e uma amostra aleatória das listas por serviço do [blocklist.de](https://www.blocklist.de/) (ssh, ftp, mail, apache, sip, bots; 15 IPs por lista, ajustável com `BLOCKLIST_SAMPLE_PER_LIST`). O blocklist.de acrescenta variedade de países, e nesses eventos (`origin: "blocklist.de"`) o tipo de ataque é real, mas não há contagem de registros nem porta. Para os eventos do DShield o tipo continua sendo sorteado pela distribuição de portas do dia.
- O painel **Países mais atacados** é ilustrativo por padrão. Com um token do Cloudflare Radar (veja abaixo), a **ordem e as proporções** passam a seguir o ranking real de países-alvo de ataques DDoS de camada 7 das últimas 24 h (`targetRanking` no JSON), e o destino de cada disparo é sorteado com peso por esse ranking. É dado real, mas de outro universo que o DShield: o país é o de cobrança da zona atacada, sobre tráfego mitigado pela Cloudflare. Os valores absolutos mostrados são esses percentuais aplicados à base de volume do contador, só para ficarem na mesma escala.
- O contador parte do total do **dia anterior** (completo) do DShield, soma das 50 portas mais reportadas, e sobe a cada ataque exibido pela taxa média daquele dia. O acumulado "de hoje" do DShield enche devagar no começo do dia UTC, por isso não é usado como base.
- O país de cada IP vem do geo-IP em lote do [country.is](https://country.is/); se ele falhar, usa-se o país do ASN informado pelo DShield.
- Os dados da API já vêm com cache de 10 minutos no servidor deles; por isso a atualização é a cada 15 min, não por segundo. A animação no front-end reproduz os eventos coletados em loop para dar sensação de continuidade.
- A localização de **origem** é o país do IP, não a cidade exata: a posição dentro do país é sorteada ao redor do centroide (com raio maior em países grandes).
- Respeite a política de uso da API: identifique-se com um `User-Agent` contendo um contato válido (veja abaixo).

## Configuração antes de publicar

1. Defina o contato exigido pelo DShield. Duas opções:
   - Crie uma variável de repositório `DSHIELD_CONTACT` (Settings → Secrets and variables → Actions → Variables) com algo como `github.com/seu-usuario/seu-repo`.
   - Ou deixe o padrão, que usa `${{ github.repository }}` automaticamente (já configurado no workflow).
2. Habilite permissão de escrita para o workflow: Settings → Actions → General → Workflow permissions → **Read and write permissions**.
3. Ative o GitHub Pages: Settings → Pages → Source → `Deploy from a branch` → branch `main`, pasta `/ (root)`.

4. (Opcional) Ranking real de países-alvo via Cloudflare Radar: crie um token em https://dash.cloudflare.com/profile/api-tokens (Custom token, permissão **Account → Radar → Read**) e guarde como segredo do repositório `CLOUDFLARE_API_TOKEN` (Settings → Secrets and variables → Actions → Secrets). O token nunca vai para o código. Para conferir um token: `node scripts/check-cloudflare.mjs` (pede o token com digitação oculta). Sem o segredo, a coleta segue normalmente e o painel fica ilustrativo.

Com isso o projeto já funciona: o cron nativo do GitHub atualiza os dados periodicamente (de forma "melhor esforço", ver limitação acima), e dá pra disparar manualmente a qualquer momento em Actions → "Atualizar dados de ataques (DShield)" → Run workflow.

## Opcional: disparo externo mais preciso a cada 15 min (cron-job.org)

Se no futuro quiser uma cadência mais próxima de 15 min de verdade (em vez do "melhor esforço" do GitHub), dá pra usar um serviço externo gratuito que chama a API do GitHub (`workflow_dispatch`) num horário real, disparando o mesmo workflow (já habilitado em `update-data.yml`).

**1. Crie um token de acesso restrito a este repositório** (faça você mesmo — nunca compartilhe esse token com ninguém, nem cole em outro lugar):
   - Acesse [github.com/settings/personal-access-tokens/new](https://github.com/settings/personal-access-tokens/new)
   - Nome: `cybermap-cron-trigger`
   - Expiração: 90 dias (ou o prazo que preferir — lembre de renovar depois)
   - Repository access: **Only select repositories** → escolha `cybermap`
   - Permissions → Repository permissions → **Actions: Read and write**
   - Gere e copie o token (só aparece uma vez)

**2. Cadastre-se em [cron-job.org](https://cron-job.org)** (gratuito) e crie um novo cronjob:
   - **URL**: `https://api.github.com/repos/jebrandao/cybermap/actions/workflows/update-data.yml/dispatches`
   - **Método**: `POST`
   - **Schedule**: a cada 15 minutos
   - **Headers**:
     - `Authorization: Bearer SEU_TOKEN_AQUI`
     - `Accept: application/vnd.github+json`
     - `Content-Type: application/json`
     - `X-GitHub-Api-Version: 2022-11-28`
   - **Body**: `{"ref":"main"}`
   - O GitHub responde `204 No Content` quando o disparo funciona (`401`/`403` = token ou permissão errados; `404` = URL ou nome do workflow errados).

Pronto — a partir daí o cron-job.org bate na API do GitHub no horário certo, e o workflow roda de forma confiável a cada 15 minutos.

**Observações de operação**
- O workflow usa `concurrency` (uma coleta por vez, sem cancelar a em andamento): se o disparo externo e o agendamento nativo do GitHub coincidirem, a segunda execução espera a primeira.
- O DShield não tem limite estrito, mas pede para parar 5 minutos ao receber `429` ([regras de uso da API](https://isc.sans.edu/api/)). Ao receber um `429`, o script **não espera** dentro da execução (esperas de 5 minutos empilhavam execuções, estouravam o teto do job e faziam o `concurrency` cancelar as seguintes, deixando o site horas sem atualizar): ele para de consultar, **não grava nada** (o último conjunto completo continua valendo) e termina sem erro, com um aviso `::warning` no log. A próxima execução, 15 minutos depois, já cumpre o "pare por 5 minutos". Se o dado publicado tiver mais de `STALE_ALERT_H` horas (padrão 3), a execução falha de propósito para o aviso aparecer. Se os logs mostrarem `429` com frequência, aumente o intervalo do cron-job.org para 30 minutos.
- Para pedir pouco ao DShield, os detalhes que mudam devagar (proporção TCP/UDP das portas, tags de ameaça dos 20 IPs, amostra do total do dia) só são refeitos a cada `DETAILS_REFRESH_MIN` minutos (padrão 180); nas demais execuções são reaproveitados do `attacks.json` anterior (campo `detailsRefreshedAt`). Os conjuntos "7 dias atrás" e "dia anterior" só mudam uma vez por dia. Resultado: a maioria das execuções faz ~2 chamadas ao DShield (`topports` e `topips`), em vez de ~35; o log mostra "Requisições ao DShield nesta execução". O job tem teto de 10 minutos.
- Às vezes o DShield devolve a lista de portas de "hoje" vazia (desde 19/12/2026, por horas). Nesse caso a coleta usa o último dia fechado (`portsFallback: true` e `portsDate` em `data/attacks.json`) e a tela rotula o botão como "Ontem" em vez de "Hoje". A proporção TCP/UDP some nesses períodos, porque a API também não a devolve.
- Cada requisição da coleta tem tempo limite de 30 s (`FETCH_TIMEOUT_S`) e erros transitórios (queda de conexão, tempo esgotado, HTTP 5xx, resposta truncada) são repetidos até 3 vezes, com espera de 5 s e 15 s (`RETRY_WAIT_S`). Erros 4xx não são repetidos. Se todas as tentativas falharem, a execução falha de propósito, para aparecer nos avisos do GitHub; os dados anteriores são preservados.
- O token do GitHub expira (a data foi escolhida ao criá-lo). Ao vencer, o cron-job.org passa a receber `401`: gere outro e atualize o header `Authorization` do cronjob.
- Licença dos dados do DShield: CC BY-NC-SA 4.0 (uso não comercial, com atribuição; a fonte já aparece no cabeçalho do site).

## Rodando localmente

```bash
npm run fetch-data          # gera data/attacks.json com dados atuais
npx serve .                 # ou: python -m http.server 8080
```

Depois abra `http://localhost:8080` (ou a porta usada pelo servidor escolhido).

## Estrutura

```
index.html              página principal
style.css                tema escuro
src/app.js                lógica do mapa (D3)
data/world-110m.json      topologia do mapa-múndi (world-atlas, 110m)
data/country-centroids.json  país -> [lon, lat] para posicionar os pontos
data/attacks.json         gerado pelo workflow (dados do DShield)
scripts/fetch-dshield.mjs  coleta e transforma os dados do DShield
.github/workflows/update-data.yml  cron do GitHub Actions
```
