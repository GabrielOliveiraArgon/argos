// S02
import { h, mount, helm, laurel, icon, tag, panel, bars, load, empty, skeleton, failed, seg, note, selecting } from "../ui.js";
import { api } from "../api.js";
import { S, on, seesClients, ifName, gwName, now } from "../state.js";
import { bps, compact, duration, ms, num, pct, plural, stamp } from "../format.js";
import { pauseButton } from "../pause.js";
import { lineChart, metric, vigil } from "../charts.js";

const LEVEL = { info: ["info", "muted"], warn: ["warn", "warn"], error: ["warn", "bad"], critical: ["warn", "bad"] };
export const eventLine = (e) => h("li", h("span." + LEVEL[e.level]?.[1], icon(LEVEL[e.level]?.[0] || "info"), e.level !== "info" && h("span.sr", { warn: "Atenção:", error: "Erro:", critical: "Crítico:" }[e.level])), h("span.break", e.message), h("time.muted.small.nowrap", stamp(e.ts)));

/** Everything worth attention, worst first. */
export function problems(s) {
  const out = [];
  for (const [id, g] of Object.entries(s.gateways || {})) if (!g.up) out.push(["bad", `${gwName(id, S.base)} está fora do ar há ${duration(now() - g.since)}`]);
  if (s.ha_role === "fault") out.push(["bad", "Este firewall está em falha e não atende a rede"]);
  if (s.peer && !s.peer.reachable) out.push(["bad", `${s.peer.name || "O outro firewall"} não responde`]);
  else if (s.peer && !s.peer.in_sync && !S.pending) out.push(["warn", "Os dois firewalls estão com configurações diferentes"]);
  for (const [u, st] of Object.entries(s.services || {})) if (st === "failed") out.push(["bad", `O serviço ${u} parou`]);
  if (s.dns_paused_until > now()) out.push(["warn", "O filtro de sites está pausado"]);
  // The server repeats in its own words what the lines above already say.
  for (const w of s.warnings || []) if (!/^(O link .+ está fora do ar|O serviço .+ falhou|O outro firewall não responde|A configuração dos dois firewalls está diferente)$/.test(w)) out.push(["warn", w]);
  return out;
}
const title = () => h("h1.sr", "Painel");   // until the verdict takes its place
const meter = (name, v, text) => h(`div.meter${v >= 90 ? ".bad" : v >= 75 ? ".warn" : ""}`, h("span", name), h("span.tn", text ?? pct(Math.round(v))), h("span.track", h("i", { style: { width: `${Math.min(100, v || 0)}%` } })));

export default function (root, ctx) {
  const top = h("section.panel", { "aria-label": "Situação geral" }, title(), skeleton(3)), links = h("div"), health = h("div"), traffic = h("div"), feed = h("div"), pickBox = h("div");
  const list = (kind, opts, none) => { const el = h("div"); load(el, () => api(`top/${kind}?hours=24&limit=6`), (r) => (r.length ? bars(r, opts) : empty(none)), ctx.signal); return el; };
  mount(root, h("div.stack", top,
    h("div.cols.wide-l.even", panel("Tráfego na última hora", traffic, { actions: [pickBox] }), panel("Links de internet", links, { sub: "Cada coluna é um minuto. Baixa e vermelha quer dizer sem conexão." })),
    h(seesClients() ? "div.cols.three.even" : "div.cols.even",
      panel("Sites mais bloqueados", list("blocked", { blocked: true, link: (k) => `#/registros/dns/${encodeURIComponent(k)}/blocked` }, "Nada bloqueado nas últimas 24 horas"), { sub: "Últimas 24 horas", actions: [pauseButton(ctx.signal)] }),
      seesClients() && panel("Quem mais consulta", list("clients", { link: (k) => `#/registros/dns/${encodeURIComponent(k)}` }, "Nenhuma consulta nas últimas 24 horas"), { sub: "Últimas 24 horas" }),
      panel("Portas mais atacadas", list("fw_ports", { blocked: true }, "Nenhuma tentativa bloqueada"), { sub: "Conexões recusadas em 24 horas" })),
    h("div.cols.wide-l.even", panel("Acontecimentos recentes", feed, { actions: [h("a", { href: "#/registros/eventos" }, "Ver todos")] }), panel("Saúde do equipamento", health))));

  const paint = () => {
    if (selecting(root)) return;
    const s = S.status;
    if (!s) { if (S.statusError) { mount(top, title(), failed(S.statusError)); mount(links, failed(S.statusError)); mount(health, failed(S.statusError)); } return; }
    const bad = problems(s), worst = bad.some((p) => p[0] === "bad") ? "bad" : bad.length ? "warn" : "good";
    const role = { master: "Principal", backup: "Reserva", standalone: "Firewall único", fault: "Em falha" }[s.ha_role] || "–", d = s.dns;
    mount(top, h("div.verdict", worst === "good" ? laurel() : helm(worst), h("div", h("h1", worst === "good" ? "Tudo em ordem" : bad.length === 1 ? bad[0][1] : `${bad.length} pontos pedem atenção`),
      bad.length > 1 ? h("ul", bad.map((p) => h("li", p[1]))) : h("p.muted", worst === "good" ? "Links, filtro de sites e serviços funcionando." : "O restante está funcionando."), worst !== "good" && h("a", { href: "#/diagnostico" }, "Ver a causa e como resolver")),
      h("div.row", tag(`${s.name}: ${role.toLowerCase()}`, s.ha_role === "fault" ? "bad" : "info", "shield"), S.live ? tag("Ao vivo", "good", "play") : tag("Reconectando", "warn"))),
    h("dl.facts", [
      ["Par de firewalls", s.peer ? (!s.peer.reachable ? "Sem contato" : s.peer.in_sync ? "Sincronizado" : "Sincronizando") : "Não usado", s.peer ? `${s.peer.name}, revisão ${s.peer.revision}` : "firewall único"],
      ["Sites bloqueados em 24 h", compact(d.blocked_24h), d.queries_24h ? `${pct((d.blocked_24h / d.queries_24h) * 100)} de ${compact(d.queries_24h)} consultas` : "sem consultas ainda"],
      ["Conexões barradas em 24 h", compact(s.fw.drops_24h), "pelo firewall"], ["Conexões abertas", num(s.conntrack.count), `limite de ${compact(s.conntrack.max)}`], ["No ar há", duration(s.uptime_s), `ARGOS ${s.version}`],
    ].map(([k, v, sub]) => h("div", h("dt", k), h("dd", v, h("small", sub))))));
    const down = Object.entries(s.services || {}).filter(([, v]) => v !== "active");
    mount(health, h("div.stack.tight", meter("Processador", s.cpu_pct), meter("Memória", s.mem_pct), meter("Disco", s.disk_pct), meter("Tabela de conexões", (s.conntrack.count / s.conntrack.max) * 100),
      down.length ? down.map(([u, v]) => note(v === "failed" ? "bad" : "warn", `${u}: ${v === "failed" ? "parou" : "desligado"}`)) : tag("Todos os serviços ativos", "good")));
    paintLinks();
  };
  let watch = {};
  function paintLinks() {
    const s = S.status, gws = S.base.gateways.filter((g) => g.enabled);
    if (!gws.length) return mount(links, empty("Nenhum link cadastrado", "Cadastre os links para acompanhar a internet e trocar sozinho quando um cair.", h("a.btn", { href: "#/links" }, "Cadastrar link")));
    mount(links, gws.map((g) => { const x = s.gateways[g.id]; return h("div.link-row", h("div.row.between", h("strong", gwName(g.id, S.base)), !x ? tag("Medindo", "") : !x.up ? tag("Fora do ar", "bad") : x.active ? tag("Em uso", "good") : tag("De prontidão", "info", "clock")),
      vigil(watch[g.id] || [], g.loss_down_pct, gwName(g.id, S.base)), h("div.row.between.small.muted", h("span", x?.up ? `${ms(x.latency_ms)}, ${pct(x.loss_pct)} de perda` : "sem resposta"), h("span", s.interfaces.find((i) => i.id === g.interface)?.device))); }));
  }
  const loadWatch = async () => { for (const g of S.base.gateways) watch[g.id] = await metric("gw_loss_pct", { label: g.id, points: 60 }).catch(() => []); if (!ctx.signal.aborted && S.status) paintLinks(); };
  paint(); on("status", paint, ctx.signal); on("live", paint, ctx.signal); loadWatch(); ctx.every(60000, loadWatch);

  // Traffic: history from the server, then the live figures appended.
  const ifs = S.base.interfaces.filter((i) => i.enabled && i.role !== "sync"); let cur = ifs.find((i) => i.role === "wan")?.id || ifs[0]?.id, series = null;
  const drawTraffic = () => series && !traffic.contains(document.activeElement) && !traffic.matches(":hover") && mount(traffic, lineChart([{ name: "Recebendo", points: series[0] }, { name: "Enviando", points: series[1] }], { fmt: bps, height: 230, label: `Tráfego de ${ifName(cur, S.base)}` }));
  const loadTraffic = () => { series = null; load(traffic, () => Promise.all([metric("if_rx_bps", { label: cur }), metric("if_tx_bps", { label: cur })]), (r) => { series = r; return lineChart([{ name: "Recebendo", points: r[0] }, { name: "Enviando", points: r[1] }], { fmt: bps, height: 230, label: `Tráfego de ${ifName(cur, S.base)}` }); }, ctx.signal); };
  if (!ifs.length) mount(traffic, empty("Nenhuma interface cadastrada", "Cadastre as portas de rede para ver o tráfego.", h("a.btn", { href: "#/rede" }, "Abrir Rede")));
  else {
    mount(pickBox, seg(ifs.map((i) => [i.id, ifName(i.id, S.base)]), cur, (v) => { cur = v; loadTraffic(); }, "Interface")); loadTraffic();
    let last = 0;
    on("status", (s) => { const i = s?.interfaces.find((x) => x.id === cur); if (!series || !i || s.time - last < 10) return; last = s.time; [i.rx_bps, i.tx_bps].forEach((v, k) => { series[k].push([s.time, v]); while (series[k][0][0] < s.time - 3600) series[k].shift(); }); drawTraffic(); }, ctx.signal);
  }
  let events = [];
  const drawFeed = () => mount(feed, events.length ? h("ul.feed", events.map(eventLine)) : empty("Nada aconteceu ainda", "Quedas de link, trocas de firewall e alterações aparecem aqui."));
  load(feed, () => api("logs/events?limit=7"), (r) => { events = r; return events.length ? h("ul.feed", events.map(eventLine)) : empty("Nada aconteceu ainda", "Quedas de link, trocas de firewall e alterações aparecem aqui."); }, ctx.signal);
  on("log:event", (e) => { events = [e, ...events].slice(0, 7); drawFeed(); }, ctx.signal);
}
