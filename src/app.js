(function () {
  const svg = d3.select("#map");
  const tooltip = d3.select("#tooltip");
  const updatedAtEl = document.getElementById("updated-at");
  const eventListEl = document.getElementById("event-list");
  const portListEl = document.getElementById("port-list");
  const cveListEl = document.getElementById("cve-list");
  const legendEl = document.getElementById("map-legend");
  const countryRankingEl = document.getElementById("country-ranking");

  let countryNames = {};
  function countryName(code) {
    if (!code) return "?";
    return countryNames[code] || code;
  }

  // Estado da visualizacao 3D (globe.gl), carregada e inicializada so
  // quando o usuario troca pra 3D pela primeira vez.
  let viewMode = "2d";
  let worldFeatures = null;
  let liveData = null;
  let globeInstance = null;
  let globeLibsLoaded = false;
  let globeArcs = [];
  let globeRings = [];

  // Tempo que os pontos de origem (azuis) e de impacto (vermelhos) levam
  // para esmaecer ate sumir depois de acesos.
  const FADE_MS = 5000;
  // Tempo que o arco 3D leva da origem ao destino (o impacto acontece nesse
  // instante); o arco some por completo depois de mais um ARC_TRAVEL_MS.
  const ARC_TRAVEL_MS = 1100;
  const GLOBE_GL_URL = "https://cdn.jsdelivr.net/npm/globe.gl@2.46.2";
  const SOURCE_COLOR = "#33e0ff";
  const IMPACT_COLOR = "#ff2d2d";

  const WIDTH = 960;
  const HEIGHT = 520;
  svg.attr("viewBox", `0 0 ${WIDTH} ${HEIGHT}`);

  const projection = d3.geoNaturalEarth1().fitSize([WIDTH, HEIGHT], { type: "Sphere" });
  const path = d3.geoPath(projection);

  const landLayer = svg.append("g").attr("class", "land-layer");
  const arcLayer = svg.append("g").attr("class", "arc-layer");
  const dotLayer = svg.append("g").attr("class", "dot-layer");

  function arcPath(sourceCoord, targetCoord) {
    const [x1, y1] = projection(sourceCoord);
    const [x2, y2] = projection(targetCoord);
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2 - Math.min(120, Math.hypot(x2 - x1, y2 - y1) * 0.35);
    return `M${x1},${y1} Q${mx},${my} ${x2},${y2}`;
  }

  function flagSpan(countryCode) {
    if (!countryCode) return '<span class="flag flag-empty"></span>';
    return `<span class="flag fi fi-${countryCode.toLowerCase()}" title="${countryCode}"></span>`;
  }

  function showTooltip(html, [x, y]) {
    tooltip
      .html(html)
      .style("left", `${x}px`)
      .style("top", `${y}px`)
      .classed("hidden", false);
  }
  function hideTooltip() {
    tooltip.classed("hidden", true);
  }

  function impactPulse(coord, color) {
    const [x, y] = projection(coord);
    dotLayer
      .append("circle")
      .attr("class", "pulse")
      .attr("cx", x)
      .attr("cy", y)
      .attr("r", 2)
      .attr("fill", color)
      .transition()
      .duration(150)
      .attr("opacity", 0.9)
      .transition()
      .duration(700)
      .attr("r", 16)
      .attr("opacity", 0)
      .remove();
  }

  // Sorteia um hub de destino a cada disparo (evitando o proprio pais da
  // origem, pra o arco sempre atravessar o mapa). Sem isso cada IP atacaria
  // sempre o mesmo hub e 19 eventos virariam 19 rotas fixas se repetindo.
  // Os hubs ja sao ilustrativos, entao isso nao altera nenhum dado real.
  function pickWeighted(pool) {
    const total = pool.reduce((sum, h) => sum + h.weight, 0);
    let r = Math.random() * total;
    for (const h of pool) {
      r -= h.weight;
      if (r <= 0) return h;
    }
    return pool[pool.length - 1];
  }

  function withRandomDestination(ev) {
    if (!hubList.length) return ev;
    // Com o ranking do Cloudflare Radar, cada hub tem um peso (a fatia do pais
    // dividida pelos hubs do pais) e o sorteio e ponderado; sem ele, uniforme.
    const source = hubWeights.length ? hubWeights : hubList.map((h) => ({ ...h, weight: 1 }));
    const candidates = source.filter((h) => h.country !== ev.country);
    const pool = candidates.length ? candidates : source;
    const hub = pickWeighted(pool);
    return {
      ...ev,
      targetHub: hub.name,
      targetCountry: hub.country,
      targetCoord: [
        hub.coord[0] + (Math.random() - 0.5) * 3,
        hub.coord[1] + (Math.random() - 0.5) * 3,
      ],
    };
  }

  // Ponto de entrada unico chamado pelo loop de animacao: atualiza os
  // paineis (sempre) e delega o efeito visual no mapa para o modo ativo.
  function fireEvent(baseEvent) {
    const ev = withRandomDestination(baseEvent);
    prependEventToList(ev);
    bumpCountryRanking(ev.targetCountry);
    updateAttackCounter();
    if (viewMode === "3d") {
      fire3D(ev);
    } else {
      fire2D(ev);
    }
  }

  // Desenha o caminho do ataque: a linha "revela" do zero ate o comprimento
  // total (dash-offset) enquanto um ponto percorre o mesmo trajeto, saindo
  // da origem e chegando ao destino, como no cybermap da Kaspersky.
  function fire2D(ev) {
    const color = ev.color || "#33e0ff";
    const d = arcPath(ev.sourceCoord, ev.targetCoord);

    const arc = arcLayer
      .append("path")
      .attr("class", "arc")
      .attr("d", d)
      .attr("stroke", color)
      .attr("opacity", 0.9);

    const totalLength = arc.node().getTotalLength();
    arc
      .attr("stroke-dasharray", `${totalLength} ${totalLength}`)
      .attr("stroke-dashoffset", totalLength)
      .transition()
      .duration(1100)
      .ease(d3.easeCubicOut)
      .attr("stroke-dashoffset", 0)
      .transition()
      .duration(500)
      .attr("opacity", 0)
      .remove();

    const travelDot = dotLayer
      .append("circle")
      .attr("class", "travel-dot")
      .attr("r", 2.6)
      .attr("fill", color);

    travelDot
      .transition()
      .duration(1100)
      .ease(d3.easeCubicOut)
      .attrTween("transform", () => (t) => {
        const p = arc.node().getPointAtLength(t * totalLength);
        return `translate(${p.x},${p.y})`;
      })
      .on("end", () => {
        impactPulse(ev.targetCoord, color);
        lightImpactDot(ev);
        travelDot.remove();
      });

    impactPulse(ev.sourceCoord, color);
    lightSourceDot(ev);
  }

  // Incremento proporcional ao valor atual (0.5%-2%, minimo 1) em vez de
  // sempre +1 -- com os valores iniciais agora na casa dos milhares, um +1
  // fixo seria imperceptivel.
  // Com o ranking real (Cloudflare Radar) o incremento e um bloco fixo por
  // disparo -- a fatia de volume correspondente a um ataque na taxa do contador
  // --, e o que muda a frequencia de cada pais e o sorteio ponderado do destino.
  // Assim os paises crescem na proporcao dos shares reais e a ordem se mantem
  // (trocando so entre paises quase empatados). Sem ele, vale o bump
  // proporcional ao valor atual do comportamento antigo.
  const AVG_SHOT_INTERVAL_S = 0.45;

  function bumpCountryRanking(country) {
    if (!country) return;
    const current = countryTotals.get(country) || 0;
    const bump = hubWeights.length && counterModel
      ? Math.max(1, Math.round(counterModel.ratePerSec * AVG_SHOT_INTERVAL_S * (0.5 + Math.random())))
      : Math.max(1, Math.round(current * (0.005 + Math.random() * 0.015)));
    countryTotals.set(country, current + bump);
    renderCountryRanking(countryRankingArray(), country);
  }

  // As tags (quando existem) vem do campo threatfeeds do DShield: listas de
  // reputacao de terceiros que ja flagraram aquele IP -- dado real, nao
  // inferido. A maioria dos IPs nao tem nenhuma.
  function threatTagsHtml(tags) {
    if (!tags || !tags.length) return "";
    return `<div class="threat-tags">${tags
      .map((t) => {
        const title = t.lastSeen ? ` title="Visto pela ultima vez em ${t.lastSeen}"` : "";
        return `<span class="threat-tag"${title}>${t.label}</span>`;
      })
      .join("")}</div>`;
  }

  // Eventos vindos do blocklist.de nao trazem contagem de registros.
  function reportsHtml(ev) {
    return ev.reports ? `<br/>${ev.reports.toLocaleString("pt-BR")} registros` : "";
  }

  function prependEventToList(ev) {
    const li = document.createElement("li");
    li.innerHTML = `
      <div class="event-row">
        <div class="attack-line">
          ${flagSpan(ev.country)}
          <span class="attack-type" style="color:${ev.color || "#33e0ff"}">${ev.attackType || "Atividade suspeita"}</span>
          ${flagSpan(ev.targetCountry)}
        </div>
        <span class="event-meta"><span class="country">${countryName(ev.country)}</span> &middot; ${ev.ip}</span>
        ${threatTagsHtml(ev.threatTags)}
      </div>`;
    eventListEl.prepend(li);
    while (eventListEl.children.length > 14) {
      eventListEl.removeChild(eventListEl.lastChild);
    }
  }

  // tcpPct/udpPct vem de api/port/{porta} do DShield -- proporcao real do
  // trafego daquela porta, nao uma contagem (por isso nao somam sempre 100).
  function protocolSplitHtml(p) {
    const tcp = p.tcpPct;
    const udp = p.udpPct;
    if (tcp === undefined || udp === undefined) return "";
    const tcpW = Math.max(0, Math.min(100, tcp));
    const udpW = Math.max(0, Math.min(100, udp));
    return `
      <div class="proto-split" title="TCP ${tcp}% · UDP ${udp}%">
        <div class="proto-bar">
          <span class="proto-tcp" style="width:${tcpW}%"></span>
          <span class="proto-udp" style="width:${udpW}%"></span>
        </div>
        <span class="proto-label">TCP ${tcp}% · UDP ${udp}%</span>
      </div>`;
  }

  // O acumulado "de hoje" do DShield enche devagar no comeco do dia UTC (de
  // madrugada e uma fracao do total do dia), entao a base do contador e o total
  // do DIA ANTERIOR, que ja esta completo. A taxa e esse total dividido pelos
  // 86400 s do dia, e a cada ataque exibido o contador soma a taxa vezes o
  // tempo real desde a abertura da pagina. Se o JSON nao trouxer o dia
  // anterior, cai para o parcial de hoje (taxa = total / tempo decorrido na
  // coleta). Nao e uma medicao ao vivo: a partida e dado real, o resto e estimativa.
  const COUNTER_MIN_ELAPSED_S = 600;
  const DAY_S = 86400;
  let counterModel = null;

  // Base unica de volume: tambem escala o ranking inicial de paises, para que
  // os dois paineis falem da mesma ordem de grandeza.
  function volumeBase(data) {
    if (data.totalRecordsYesterday) return data.totalRecordsYesterday;
    return data.totalRecordsToday || 0;
  }

  function initAttackCounter(data) {
    const usingYesterday = Boolean(data.totalRecordsYesterday);
    const base = volumeBase(data);
    if (!base) return;

    let elapsedS = DAY_S;
    if (!usingYesterday) {
      const generatedMs = Date.parse(data.generatedAt) || Date.now();
      const dayStartMs = data.portsDate
        ? Date.parse(`${data.portsDate}T00:00:00Z`)
        : Math.floor(generatedMs / (DAY_S * 1000)) * DAY_S * 1000;
      elapsedS = Math.min(DAY_S, Math.max(COUNTER_MIN_ELAPSED_S, (generatedMs - dayStartMs) / 1000));
    }
    counterModel = { base, ratePerSec: base / elapsedS, startMs: Date.now() };

    const el = document.getElementById("attack-counter");
    // Rotulo curto; a origem do numero fica na dica (title) ao passar o mouse.
    el.querySelector(".attack-counter-label").textContent = "registros de ataques";
    el.title = usingYesterday
      ? `Total do dia anterior (${data.yesterdayDate || "?"}) no DShield, soma das portas mais ` +
        "reportadas, somado a taxa media daquele dia enquanto os ataques sao exibidos."
      : "Total parcial do dia no DShield (soma das portas mais reportadas) na hora da " +
        "coleta, somado a taxa media do dia enquanto os ataques sao exibidos.";
    updateAttackCounter();
    el.classList.remove("hidden");
  }

  function updateAttackCounter() {
    if (!counterModel) return;
    const { base, ratePerSec, startMs } = counterModel;
    const sinceOpenS = (Date.now() - startMs) / 1000;
    document.getElementById("attack-counter-value").textContent = Math.floor(
      base + ratePerSec * sinceOpenS
    ).toLocaleString("pt-BR");
  }

  function renderUpdateTime(generatedAt) {
    if (!generatedAt) return;
    const date = new Date(generatedAt);
    if (Number.isNaN(date.getTime())) return;
    const el = document.getElementById("update-time");
    el.textContent = `Atualizado às ${date.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" })}`;
    el.classList.remove("hidden");
    positionUpdateTime();
  }

  // Fica ao lado da legenda, na mesma altura, quando ha espaco; sobe pra
  // cima dela (fica empilhado) quando a largura da tela nao da pra caber
  // os dois lado a lado sem sobrepor.
  function positionUpdateTime() {
    const el = document.getElementById("update-time");
    const items = document.querySelectorAll("#map-legend li");
    if (el.classList.contains("hidden") || !items.length) return;
    el.classList.remove("stacked");
    const elBox = el.getBoundingClientRect();
    // Compara com o item mais a direita de fato (o <ul> em si ocupa 100% da
    // largura por causa do left:0/right:0, mesmo com o conteudo centralizado).
    const rightmost = [...items].reduce(
      (max, li) => Math.max(max, li.getBoundingClientRect().right),
      0
    );
    const lastItemBox = items[items.length - 1].getBoundingClientRect();
    const overlapsVertically = elBox.bottom > lastItemBox.top;
    const overlapsHorizontally = elBox.left < rightmost + 12;
    if (overlapsVertically && overlapsHorizontally) {
      el.classList.add("stacked");
    }
  }

  window.addEventListener("resize", () => positionUpdateTime());

  let portsHistory = null;

  function initPortsPeriodToggle() {
    document.querySelectorAll(".period-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!portsHistory) return;
        document.querySelectorAll(".period-btn").forEach((b) => b.classList.toggle("active", b === btn));
        const snapshot = portsHistory[btn.dataset.period];
        renderPortList((snapshot && snapshot.ports) || []);
      });
    });
  }

  // Quando o DShield devolve "hoje" vazio, o coletor publica o ultimo dia
  // fechado (today.fallback). O botao passa a dizer "Ontem" para nao rotular
  // dado de ontem como "Hoje".
  function labelPortsToday(today) {
    const btn = document.querySelector('.period-btn[data-period="today"]');
    if (!btn || !today || !today.fallback) return;
    btn.textContent = "Ontem";
    if (today.date) btn.title = `Dados de ${today.date} (o DShield ainda não publicou os de hoje)`;
  }

  function renderPortList(ports) {
    portListEl.innerHTML = "";
    ports
      .slice()
      .sort((a, b) => b.records - a.records)
      .slice(0, 8)
      .forEach((p) => {
        const li = document.createElement("li");
        li.innerHTML = `
          <div class="port-row">
            <span>porta ${p.port}</span><span class="count">${p.records.toLocaleString("pt-BR")}</span>
          </div>
          ${protocolSplitHtml(p)}`;
        portListEl.appendChild(li);
      });
  }

  // Tally ao vivo: quantas vezes cada pais-alvo apareceu nos ataques
  // exibidos em "Eventos recentes" desde que a pagina foi carregada.
  let countryTotals = new Map();

  // Comeca com valores aleatorios (em vez da contagem literal, quase empatada)
  // para que o ranking ja nasca embaralhado e as posicoes tenham de onde variar.
  // Os paises dos hubs de destino ilustrativos sao uma fatia pequena perto dos
  // 200+ paises do mundo real -- a soma deles nao deveria bater no contador
  // principal (isso exigiria numeros irreais por pais). Em vez disso, mira
  // numa fracao plausivel do total (os paises mais atacados concentrando uma parcela
  // desproporcional do volume, como costuma acontecer na pratica), com
  // pesos aleatorios e desiguais entre os paises em vez de uma faixa fixa
  // desconectada do contador.
  const COUNTRY_SHARE_OF_TOTAL = 0.12;

  function buildInitialCountryTally(hubs, totalRecordsToday) {
    const countries = [...new Set(hubs.map((h) => h.country).filter(Boolean))];
    const map = new Map();
    if (!countries.length) return map;

    const targetSum = (totalRecordsToday || 0) * COUNTRY_SHARE_OF_TOTAL;
    if (!targetSum) {
      // Sem contador disponivel: mantem numeros pequenos e embaralhados.
      countries.forEach((c) => map.set(c, 5 + Math.floor(Math.random() * 40)));
      return map;
    }

    // Pesos com variancia realista (alguns paises concentram bem mais que
    // outros) em vez de distribuir o total igualmente entre todos.
    const weights = countries.map(() => Math.pow(Math.random(), 2) + 0.05);
    const weightSum = weights.reduce((a, b) => a + b, 0);
    countries.forEach((country, i) => {
      const share = Math.round((weights[i] / weightSum) * targetSum);
      map.set(country, Math.max(1, share));
    });
    return map;
  }

  // Ranking real (Cloudflare Radar): a ordem e as proporcoes iniciais seguem os
  // shares da API. Os valores absolutos sao esses shares aplicados a base de
  // volume (mesma do contador), so para ficarem na mesma escala; o que e dado
  // real aqui e a ordem e a proporcao entre os paises.
  function buildHubWeights(hubs, items) {
    const shares = new Map(items.map((item) => [item.country, item.share]));
    const hubsPerCountry = new Map();
    hubs.forEach((h) => {
      if (shares.has(h.country)) hubsPerCountry.set(h.country, (hubsPerCountry.get(h.country) || 0) + 1);
    });
    return hubs
      .filter((h) => shares.has(h.country))
      .map((h) => ({ ...h, weight: shares.get(h.country) / hubsPerCountry.get(h.country) }));
  }

  function buildTallyFromRanking(items, hubs, base) {
    const withHub = new Set(hubs.map((h) => h.country));
    const map = new Map();
    items
      .filter((item) => withHub.has(item.country))
      .forEach((item) => map.set(item.country, Math.max(1, Math.round((item.share / 100) * base))));
    return map;
  }

  function initRankingSource(data) {
    const hint = document.getElementById("ranking-source");
    const items = data.targetRanking && data.targetRanking.items;
    hubWeights = items && items.length ? buildHubWeights(hubList, items) : [];
    if (hubWeights.length) {
      countryTotals = buildTallyFromRanking(items, hubWeights, volumeBase(data));
      // Sem texto visivel; a explicacao fica so na dica do titulo do painel.
      hint.textContent = "";
      hint.parentElement.querySelector("h2").title =
        "Ranking real de paises-alvo de ataques DDoS (camada 7) mitigados pela Cloudflare nas " +
        "ultimas 24 h (Cloudflare Radar). E outro universo que o DShield. Os numeros sao esses " +
        "percentuais aplicados a base de volume do contador e crescem a cada ataque exibido.";
    } else {
      countryTotals = buildInitialCountryTally(hubList, volumeBase(data));
      hint.textContent = "ordem ilustrativa";
      hint.title = "Sem ranking real disponivel: destinos e valores sao ilustrativos.";
    }
  }

  function countryRankingArray() {
    return [...countryTotals.entries()]
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count);
  }

  function renderCountryRanking(ranking, bumpedCountry) {
    countryRankingEl.innerHTML = "";
    if (!ranking.length) {
      countryRankingEl.innerHTML = '<li class="event-meta">sem dados</li>';
      return;
    }
    ranking.forEach((r) => {
      const li = document.createElement("li");
      if (r.country === bumpedCountry) li.classList.add("rank-bump");
      li.innerHTML = `
        <span class="rank-flag">${flagSpan(r.country)}<span class="rank-country">${countryName(r.country)}</span></span>
        <span class="count">${r.count.toLocaleString("pt-BR")}</span>`;
      countryRankingEl.appendChild(li);
    });
  }

  function renderCveList(cves) {
    cveListEl.innerHTML = "";
    if (!cves.length) {
      cveListEl.innerHTML = '<li class="event-meta">nenhum CVE recente encontrado</li>';
      return;
    }
    cves.forEach((c) => {
      const li = document.createElement("li");
      const dateStr = new Date(c.published).toLocaleDateString("pt-BR");
      li.innerHTML = `
        <div class="cve-row">
          <div class="cve-head">
            <span class="cve-id"><a href="${c.url}" target="_blank" rel="noopener">${c.id}</a></span>
            <span class="cve-severity" style="background:${c.color}22;color:${c.color}">${c.severity}${c.score !== null ? " " + c.score : ""}</span>
          </div>
          <div class="cve-summary">${dateStr} &middot; ${c.summary || "sem descricao"}</div>
        </div>`;
      cveListEl.appendChild(li);
    });
  }

  function renderLegend(categories) {
    legendEl.innerHTML = "";
    categories.forEach((c) => {
      const li = document.createElement("li");
      li.innerHTML = `<span class="legend-swatch" style="background:${c.color}"></span>${c.label}`;
      legendEl.appendChild(li);
    });
  }

  // Fonte unica dos hubs de destino: o primeiro evento visto de cada hub
  // define a posicao do marcador. Os hubs sao ilustrativos, entao o destino
  // de cada disparo e sorteado entre eles em tempo de execucao (ver
  // withRandomDestination) em vez de ficar preso ao hub gravado no JSON.
  let hubList = [];
  // Hubs com peso (so quando ha ranking real); vazio = sorteio uniforme.
  let hubWeights = [];

  function buildHubList(data) {
    // Lista completa gravada pelo script de coleta; o fallback por eventos
    // cobre um attacks.json antigo, sem o campo "hubs".
    if (Array.isArray(data.hubs) && data.hubs.length) return data.hubs;
    const hubs = new Map();
    for (const ev of data.events || []) {
      if (ev.targetHub && !hubs.has(ev.targetHub)) {
        hubs.set(ev.targetHub, { name: ev.targetHub, coord: ev.targetCoord, country: ev.targetCountry });
      }
    }
    return [...hubs.values()];
  }

  function eventTooltipHtml(ev) {
    return (
      `<div class="attack-line">${flagSpan(ev.country)}<strong style="color:${ev.color || "#33e0ff"}">${ev.attackType || "?"}</strong></div>` +
      `${countryName(ev.country)} &middot; ${ev.ip}${reportsHtml(ev)}${threatTagsHtml(ev.threatTags)}`
    );
  }

  // Pontos temporarios: nascem acesos e esmaecem linearmente ate sumir.
  // A origem acende quando o ataque parte; o ponto vermelho aparece no
  // instante em que ele atinge o destino (substitui os hubs fixos).
  function fadingDot(coord, className) {
    const [x, y] = projection(coord);
    return dotLayer
      .append("circle")
      .attr("class", className)
      .attr("cx", x)
      .attr("cy", y)
      .attr("r", 3)
      .attr("opacity", 1)
      .transition()
      .duration(FADE_MS)
      .ease(d3.easeLinear)
      .attr("opacity", 0)
      .remove();
  }

  function lightSourceDot(ev) {
    fadingDot(ev.sourceCoord, "source-dot")
      .selection()
      .on("mousemove", (event) => {
        showTooltip(eventTooltipHtml(ev), [event.offsetX, event.offsetY]);
      })
      .on("mouseleave", hideTooltip);
  }

  function lightImpactDot(ev) {
    fadingDot(ev.targetCoord, "impact-dot")
      .selection()
      .on("mousemove", (event) => {
        showTooltip(countryName(ev.targetCountry), [event.offsetX, event.offsetY]);
      })
      .on("mouseleave", hideTooltip);
  }

  // ---------------------------------------------------------------------
  // Visualizacao 3D (globe.gl / Three.js) -- carregada sob demanda, so
  // quando o usuario troca pra "3D" pela primeira vez, para nao pesar o
  // carregamento inicial de quem nunca usa esse modo.
  // ---------------------------------------------------------------------

  function loadScript(src) {
    return new Promise((resolve, reject) => {
      if (document.querySelector(`script[src="${src}"]`)) return resolve();
      const s = document.createElement("script");
      s.src = src;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error(`Falha ao carregar ${src}`));
      document.head.appendChild(s);
    });
  }

  // O bundle do globe.gl ja embute sua propria copia do Three.js -- carregar
  // um Three.js separado causa conflito de instancias multiplas e quebra a lib.
  async function ensureGlobeLibs() {
    if (globeLibsLoaded) return;
    // Versao fixa de proposito: o ponto na ponta do arco (buildArcTrack) replica
    // a formula de curva do three-globe desta versao; uma atualizacao
    // automatica poderia descolar o ponto da linha. Ao subir de versao, revalide.
    await loadScript(GLOBE_GL_URL);
    globeLibsLoaded = true;
  }

  // Pontos temporarios do globo (origem azul / impacto vermelho). O globe.gl
  // nao anima opacidade sozinho, entao um timer curto recalcula o alfa de cada
  // ponto a partir da idade e descarta os que ja esmaeceram por completo.
  let globePoints = [];
  let globeFadeTimer = null;

  function hexToRgba(hex, alpha) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha.toFixed(3)})`;
  }

  function fadedPointColor(p) {
    const alpha = Math.max(0, 1 - (Date.now() - p.born) / FADE_MS);
    return hexToRgba(p.baseColor, alpha);
  }

  function addGlobePoint(coord, baseColor, label) {
    globePoints.push({
      lat: coord[1],
      lng: coord[0],
      baseColor,
      radius: 0.9,
      altitude: 0.012,
      label,
      born: Date.now(),
    });
    globeInstance.pointsData([...globePoints]);
  }

  function tickGlobePoints() {
    if (!globeInstance || !globePoints.length) return;
    const now = Date.now();
    globePoints = globePoints.filter((p) => now - p.born < FADE_MS);
    globeInstance.pointsData([...globePoints]);
  }

  function resizeGlobe() {
    if (!globeInstance) return;
    const el = document.getElementById("globe");
    globeInstance.width(el.clientWidth).height(el.clientHeight);
  }

  function initGlobe() {
    const el = document.getElementById("globe");
    globeInstance = new Globe(el)
      .backgroundColor("rgba(0,0,0,0)")
      .showGlobe(true)
      .showAtmosphere(true)
      .atmosphereColor("#33e0ff")
      .atmosphereAltitude(0.18)
      .polygonsData(worldFeatures || [])
      .polygonCapColor(() => "#131a30")
      .polygonSideColor(() => "rgba(35,45,79,0.5)")
      .polygonStrokeColor(() => "#232d4f")
      .polygonAltitude(0.005)
      .polygonsTransitionDuration(0)
      .pointsData(globePoints)
      .pointLat("lat")
      .pointLng("lng")
      .pointColor(fadedPointColor)
      .pointRadius("radius")
      .pointAltitude("altitude")
      .pointLabel("label")
      .arcsData(globeArcs)
      .arcStartLat((d) => d.startLat)
      .arcStartLng((d) => d.startLng)
      .arcEndLat((d) => d.endLat)
      .arcEndLng((d) => d.endLng)
      .arcColor((d) => d.color)
      // Linha continua (sem tracejado): o "traco" ocupa o arco inteiro e o vao
      // inicial o esconde, entao a linha cresce da origem ate o destino em
      // ARC_TRAVEL_MS e depois a cauda a apaga (ciclo total = 2 x ARC_TRAVEL_MS;
      // o arco e removido ao fim dele, antes de repetir). Sem transicao de
      // entrada/saida do globe.gl, que deformava o arco recem-criado.
      .arcDashLength(1)
      .arcDashGap(1)
      .arcDashInitialGap(1)
      .arcDashAnimateTime(ARC_TRAVEL_MS)
      .arcsTransitionDuration(0)
      .arcStroke(0.9)
      // Ponto na ponta do arco durante a viagem (como o circulo do mapa 2D):
      // elemento HTML flutuante, reposicionado a cada quadro (ver addArcHead).
      .htmlElementsData(globeHeads)
      .htmlLat((d) => d.lat)
      .htmlLng((d) => d.lng)
      .htmlAltitude((d) => d.altitude)
      .htmlElement((d) => d.el)
      .htmlTransitionDuration(0)
      // O teste de "atras do globo" da propria biblioteca nao escondia estes
      // elementos (marcas do lado oculto ficavam acesas); a ocultacao e feita
      // em updateGlobeHtmlOcclusion(), a cada quadro. Modificador vazio so
      // impede que a biblioteca mexa na visibilidade.
      .htmlElementVisibilityModifier(() => {})
      .ringsData(globeRings)
      .ringLat((d) => d.lat)
      .ringLng((d) => d.lng)
      .ringColor((d) => () => d.color)
      .ringMaxRadius(3)
      .ringPropagationSpeed(2.5)
      .ringRepeatPeriod(1200);

    // Sem globeImageUrl (sem textura de foto da Terra) -- pinta o material
    // ja criado pela lib na cor de fundo do nosso tema, mantendo consistencia
    // visual com o mapa 2D (oceano escuro, paises em --land).
    const material = globeInstance.globeMaterial();
    material.color.set("#05070d");

    resizeGlobe();
    window.addEventListener("resize", resizeGlobe);

    globeFadeTimer = setInterval(tickGlobePoints, 100);    globeInstance.pointOfView({ lat: 20, lng: 0, altitude: 2.2 }, 0);
    const controls = globeInstance.controls();
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.4;
    controls.enableZoom = true;
  }

  // --- Ponto na ponta do arco 3D -------------------------------------------
  // O globe.gl nao expoe a ponta do arco que cresce, entao a curva e recalculada
  // aqui com a mesma receita da biblioteca (three-globe, camada de arcos):
  // Bezier cubica da origem ao destino, pontos de controle a 25% e 75% do
  // grande circulo com altitude 1,5x, onde altitude = distancia angular / 2 x
  // arcAltitudeAutoScale (0,5 por padrao). A linha e amostrada por comprimento
  // de arco (TubeGeometry), entao o ponto tambem avanca por comprimento.
  const GLOBE_ARC_AUTO_SCALE = 0.5;
  const ARC_TRACK_STEPS = 200;
  // Itens HTML flutuantes do globo: "cabecas" de arco (tem `at`, se movem a cada
  // quadro) e marcas de impacto (fixas, somem sozinhas por CSS/timeout).
  let globeHeads = [];
  let globeHeadRaf = null;

  function buildArcTrack(arc) {
    const start = [arc.startLng, arc.startLat];
    const end = [arc.endLng, arc.endLat];
    const altitude = (d3.geoDistance(start, end) / 2) * GLOBE_ARC_AUTO_SCALE;
    const interpolate = d3.geoInterpolate(start, end);
    const controlAt = (t) => {
      const [lng, lat] = interpolate(t);
      return globeInstance.getCoords(lat, lng, altitude * 1.5);
    };
    const p0 = globeInstance.getCoords(start[1], start[0], 0);
    const p1 = controlAt(0.25);
    const p2 = controlAt(0.75);
    const p3 = globeInstance.getCoords(end[1], end[0], 0);

    const bezier = (t) => {
      const u = 1 - t;
      const w = [u * u * u, 3 * u * u * t, 3 * u * t * t, t * t * t];
      return {
        x: w[0] * p0.x + w[1] * p1.x + w[2] * p2.x + w[3] * p3.x,
        y: w[0] * p0.y + w[1] * p1.y + w[2] * p2.y + w[3] * p3.y,
        z: w[0] * p0.z + w[1] * p1.z + w[2] * p2.z + w[3] * p3.z,
      };
    };
    const points = [];
    const lengths = [0];
    for (let i = 0; i <= ARC_TRACK_STEPS; i++) {
      points.push(bezier(i / ARC_TRACK_STEPS));
      if (i > 0) {
        const a = points[i - 1];
        const b = points[i];
        lengths.push(lengths[i - 1] + Math.hypot(b.x - a.x, b.y - a.y, b.z - a.z));
      }
    }
    const total = lengths[ARC_TRACK_STEPS];

    // Posicao (lat, lng, altitude) a uma fracao 0..1 do comprimento do arco.
    return (fraction) => {
      const target = Math.min(Math.max(fraction, 0), 1) * total;
      let i = 1;
      while (i < ARC_TRACK_STEPS && lengths[i] < target) i++;
      const seg = lengths[i] - lengths[i - 1] || 1;
      const k = (target - lengths[i - 1]) / seg;
      const a = points[i - 1];
      const b = points[i];
      return globeInstance.toGeoCoords({
        x: a.x + (b.x - a.x) * k,
        y: a.y + (b.y - a.y) * k,
        z: a.z + (b.z - a.z) * k,
      });
    };
  }

  // Esconde os itens HTML cujo ponto esta atras do globo, vistos da camera:
  // o segmento camera -> ponto passa por dentro da esfera? Usa `visibility` (e
  // nao `display`) para nao alterar o layout nem competir com a biblioteca.
  function updateGlobeHtmlOcclusion() {
    const cam = globeInstance.camera().position;
    const radius = globeInstance.getGlobeRadius();
    globeHeads.forEach((item) => {
      // Marcas fixas guardam o vetor; as cabecas mudam de lugar a cada quadro.
      const p = item.at || !item.vec
        ? globeInstance.getCoords(item.lat, item.lng, item.altitude)
        : item.vec;
      if (!item.at) item.vec = p;

      const dx = p.x - cam.x;
      const dy = p.y - cam.y;
      const dz = p.z - cam.z;
      const segLen2 = dx * dx + dy * dy + dz * dz || 1;
      const t = Math.min(1, Math.max(0, -(cam.x * dx + cam.y * dy + cam.z * dz) / segLen2));
      const closest = Math.hypot(cam.x + t * dx, cam.y + t * dy, cam.z + t * dz);
      item.el.style.visibility = closest < radius * 0.999 ? "hidden" : "";
    });
  }

  function stepGlobeHeads() {
    globeHeadRaf = null;
    const now = performance.now();
    globeHeads = globeHeads.filter((head) => {
      if (!head.at) return true; // marca de impacto: nao se move
      const fraction = (now - head.startedAt) / ARC_TRAVEL_MS;
      if (fraction >= 1) {
        head.el.remove();
        return false;
      }
      const pos = head.at(fraction);
      head.lat = pos.lat;
      head.lng = pos.lng;
      head.altitude = pos.altitude;
      return true;
    });
    globeInstance.htmlElementsData([...globeHeads]);
    updateGlobeHtmlOcclusion();
    // O laco roda enquanto houver itens HTML: a camera gira e a oclusao muda.
    if (globeHeads.length) globeHeadRaf = requestAnimationFrame(stepGlobeHeads);
  }

  function addArcHead(arc, color) {
    const el = document.createElement("div");
    el.className = "globe-travel-dot";
    el.style.background = color;
    el.style.color = color;
    const at = buildArcTrack(arc);
    const start = at(0);
    globeHeads.push({
      el,
      at,
      startedAt: performance.now(),
      lat: start.lat,
      lng: start.lng,
      altitude: start.altitude,
    });
    if (!globeHeadRaf) globeHeadRaf = requestAnimationFrame(stepGlobeHeads);
  }

  // Marca no ponto de partida (azul) ou de chegada (vermelha): circulo HTML
  // com brilho (como os pontos do mapa 2D), que esmaece em FADE_MS. O ponto
  // nativo do globo (addGlobePoint) fica so para a dica ao passar o mouse --
  // sozinho ele tinha 1-2 px e na chegada era coberto pela ponta grossa do arco.
  function addGlobeMarker(coord, variantClass) {
    const el = document.createElement("div");
    el.className = `globe-marker ${variantClass}`;
    el.style.animationDuration = `${FADE_MS}ms`;
    globeHeads.push({
      el,
      lat: coord[1],
      lng: coord[0],
      altitude: 0.012,
    });
    globeInstance.htmlElementsData([...globeHeads]);
    updateGlobeHtmlOcclusion();
    if (!globeHeadRaf) globeHeadRaf = requestAnimationFrame(stepGlobeHeads);
    setTimeout(() => {
      el.remove();
      globeHeads = globeHeads.filter((h) => h.el !== el);
      globeInstance.htmlElementsData([...globeHeads]);
    }, FADE_MS);
  }

  // Mesma ideia do fire2D (arco saindo da origem, pulso no impacto), so que
  // usando as propriedades reativas do globe.gl em vez de manipular SVG.
  function fire3D(ev) {
    const color = ev.color || "#33e0ff";
    const arc = {
      startLat: ev.sourceCoord[1],
      startLng: ev.sourceCoord[0],
      endLat: ev.targetCoord[1],
      endLng: ev.targetCoord[0],
      color,
    };
    globeArcs.push(arc);
    globeInstance.arcsData(globeArcs);
    addArcHead(arc, color);

    const sourceRing = { lat: ev.sourceCoord[1], lng: ev.sourceCoord[0], color };
    globeRings.push(sourceRing);
    globeInstance.ringsData(globeRings);
    addGlobePoint(ev.sourceCoord, SOURCE_COLOR, eventTooltipHtml(ev));
    addGlobeMarker(ev.sourceCoord, "globe-source-dot");

    setTimeout(() => {
      const targetRing = { lat: ev.targetCoord[1], lng: ev.targetCoord[0], color: IMPACT_COLOR };
      globeRings.push(targetRing);
      globeInstance.ringsData(globeRings);
      addGlobePoint(ev.targetCoord, IMPACT_COLOR, countryName(ev.targetCountry));
      addGlobeMarker(ev.targetCoord, "globe-impact-dot");

      setTimeout(() => {
        globeRings = globeRings.filter((r) => r !== targetRing);
        globeInstance.ringsData(globeRings);
      }, 1200);
    }, ARC_TRAVEL_MS);

    setTimeout(() => {
      globeArcs = globeArcs.filter((a) => a !== arc);
      globeInstance.arcsData(globeArcs);
    }, ARC_TRAVEL_MS * 2);

    setTimeout(() => {
      globeRings = globeRings.filter((r) => r !== sourceRing);
      globeInstance.ringsData(globeRings);
    }, 1200);
  }

  function syncViewButtons() {
    document.querySelectorAll(".view-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === viewMode);
    });
  }

  function applyRotationSpeed(speed) {
    if (!globeInstance) return;
    const controls = globeInstance.controls();
    controls.autoRotate = speed > 0;
    controls.autoRotateSpeed = speed;
  }

  // opts.rotationSpeed: se informado, ajusta o globo (e o slider) ao entrar no 3D.
  async function switchView(mode, opts = {}) {
    if (mode === viewMode) return;
    document.querySelectorAll(".view-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === mode);
    });

    if (mode === "3d") {
      const loadingEl = document.getElementById("globe-loading");
      if (!globeLibsLoaded) loadingEl.classList.remove("hidden");
      try {
        await ensureGlobeLibs();
        if (!globeInstance) initGlobe();
      } finally {
        loadingEl.classList.add("hidden");
      }
      document.getElementById("map").classList.add("hidden");
      document.getElementById("globe").classList.remove("hidden");
      document.getElementById("rotation-control").classList.remove("hidden");
      if (opts.rotationSpeed !== undefined) {
        document.getElementById("rotation-speed").value = opts.rotationSpeed;
        applyRotationSpeed(opts.rotationSpeed);
      }
      resizeGlobe();
    } else {
      document.getElementById("globe").classList.add("hidden");
      document.getElementById("map").classList.remove("hidden");
      document.getElementById("rotation-control").classList.add("hidden");
    }
    viewMode = mode;
  }

  // Rodizio automatico: 10 min no mapa 2D, 3 min no globo 3D girando a 80% da
  // velocidade maxima do slider, e volta ao 2D, em ciclo. Qualquer troca (do
  // rodizio ou manual pelos botoes) reinicia a contagem do modo em que cair,
  // entao quem escolhe um modo na mao nao e arrancado dele de imediato.
  // Para testar sem esperar minutos: ?ciclo2d=<segundos>&ciclo3d=<segundos>.
  const urlParams = new URLSearchParams(location.search);
  const CYCLE_2D_MS = (Number(urlParams.get("ciclo2d")) || 10 * 60) * 1000;
  const CYCLE_3D_MS = (Number(urlParams.get("ciclo3d")) || 3 * 60) * 1000;
  const CYCLE_3D_SPEED_FRACTION = 0.8;
  let cycleTimer = null;

  function scheduleViewCycle() {
    clearTimeout(cycleTimer);
    const wait = viewMode === "2d" ? CYCLE_2D_MS : CYCLE_3D_MS;
    cycleTimer = setTimeout(async () => {
      const next = viewMode === "2d" ? "3d" : "2d";
      const maxSpeed = parseFloat(document.getElementById("rotation-speed").max) || 2;
      try {
        await switchView(next, next === "3d" ? { rotationSpeed: maxSpeed * CYCLE_3D_SPEED_FRACTION } : {});
      } catch (err) {
        // Ex.: falha ao baixar a biblioteca do globo -- fica no modo atual e tenta de novo no proximo ciclo.
        console.error(err);
        syncViewButtons();
      } finally {
        scheduleViewCycle();
      }
    }, wait);
  }

  function initViewToggle() {
    document.querySelectorAll(".view-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await switchView(btn.dataset.mode);
        } catch (err) {
          console.error(err);
          syncViewButtons();
        } finally {
          scheduleViewCycle();
        }
      });
    });

    const speedInput = document.getElementById("rotation-speed");
    speedInput.addEventListener("input", () => applyRotationSpeed(parseFloat(speedInput.value)));

    scheduleViewCycle();
  }

  // Reproduz os eventos coletados em loop, ja que os dados brutos do DShield
  // so mudam a cada execucao do workflow. Cada "tick" dispara uma rajada de
  // 1 a 3 ataques (50% / 30% / 20%) escalonados em poucas centenas de ms, e
  // o intervalo entre ticks e curto -- ~2 eventos/s em media, o dobro do
  // ritmo anterior. Os eventos sao sorteados (e distintos dentro da rajada,
  // sem repetir os da rajada anterior) para a frequencia de cada pais-alvo
  // variar com o tempo e o ranking realmente embaralhar.
  const BURST_SIZES = [1, 1, 1, 1, 1, 2, 2, 2, 3, 3];
  const TICK_MIN_MS = 450;
  const TICK_MAX_MS = 1250;

  function startAnimationLoop(events) {
    if (!events.length) return;
    let lastBurst = [];

    function pickBurst() {
      const size = Math.min(
        BURST_SIZES[Math.floor(Math.random() * BURST_SIZES.length)],
        events.length
      );
      const avoidRecent = events.length > size + lastBurst.length;
      const picked = [];
      while (picked.length < size) {
        const idx = Math.floor(Math.random() * events.length);
        if (picked.includes(idx)) continue;
        if (avoidRecent && lastBurst.includes(idx)) continue;
        picked.push(idx);
      }
      return picked;
    }

    function tick() {
      const burst = pickBurst();
      burst.forEach((idx, i) => {
        setTimeout(() => fireEvent(events[idx]), i * (140 + Math.random() * 260));
      });
      lastBurst = burst;
      setTimeout(tick, TICK_MIN_MS + Math.random() * (TICK_MAX_MS - TICK_MIN_MS));
    }
    tick();
  }

  async function loadWorld() {
    const world = await d3.json("data/world-110m.json");
    const countries = topojson.feature(world, world.objects.countries);
    worldFeatures = countries.features;
    landLayer
      .selectAll("path")
      .data(countries.features)
      .join("path")
      .attr("class", "land")
      .attr("d", path);
  }

  async function loadAttacks() {
    const res = await fetch("data/attacks.json", { cache: "no-store" });
    if (!res.ok) throw new Error(`Falha ao carregar attacks.json: ${res.status}`);
    return res.json();
  }

  async function loadCountryNames() {
    const res = await fetch("data/country-names-pt.json", { cache: "no-store" });
    if (!res.ok) throw new Error(`Falha ao carregar country-names-pt.json: ${res.status}`);
    return res.json();
  }

  async function init() {
    initViewToggle();
    initPortsPeriodToggle();
    await loadWorld();
    try {
      const [data] = await Promise.all([
        loadAttacks(),
        loadCountryNames().then((names) => {
          countryNames = names;
        }),
      ]);
      liveData = data;
      hubList = buildHubList(data);
      portsHistory = data.portsHistory || null;
      labelPortsToday(portsHistory && portsHistory.today);
      updatedAtEl.textContent = `Fonte: ${data.source}`;
      initAttackCounter(data);
      renderPortList(data.ports || []);
      renderCveList(data.cves || []);
      initRankingSource(data);
      renderCountryRanking(countryRankingArray());
      renderLegend(data.categories || []);
      renderUpdateTime(data.generatedAt);
      startAnimationLoop(data.events || []);
    } catch (err) {
      updatedAtEl.textContent = "nao foi possivel carregar data/attacks.json";
      console.error(err);
    }
  }

  init();
})();
