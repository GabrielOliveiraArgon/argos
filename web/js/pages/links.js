// S07
import { h, mount, head, tag, sheet, empty, panel, note, kv, icon, skeleton } from "../ui.js";
import { S, on, edit, newId, saveItem, ifOpts, gwName, now } from "../state.js";
import { actions, addBtn, onOff } from "../crud.js";
import { V, ms, pct, duration } from "../format.js";
import { metric, metricChart, vigil } from "../charts.js";

const gws = (c) => c.gateways;
const TIER = ["", "Principal", "Reserva", "Segunda reserva", "Terceira reserva", "Quarta reserva"];
export const v6 = (g) => g.monitor.includes(":"), auto6 = (id) => S.draft.interfaces.some((i) => i.id === id && i.ipv6 === "auto");
const open = (x) => sheet(x ? "Editar link" : "Novo link", [
  { k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Fibra da operadora" }, { k: "interface", label: "Porta de rede", type: "select", req: true, opts: ifOpts(["wan"]) },
  { k: "auto", label: "Gateway da operadora", type: "seg", opts: [["dhcp", "Automático"], ...(x?.address === "ra" || S.draft.interfaces.some((i) => i.ipv6 === "auto") ? [["ra", "IPv6 automático"]] : []), ["", "Informar"]], check: (v, o) => (v === "ra" && !auto6(o.interface) ? "Ligue antes o IPv6 automático desta porta, em Rede e DHCP." : null) }, { k: "address", label: "IP do gateway", req: true, check: V.ip, if: (v) => !v.auto },
  { k: "ppp6", type: "note", if: (o) => o.auto === "ra" && S.draft.interfaces.some((i) => i.id === o.interface && i.mode === "pppoe"), label: note("warn", "O IPv6 por PPPoE ainda está em teste. Não conte com ele para a troca de links.") },
  { k: "monitor", label: "IP usado para testar o link", req: true, check: (v, o) => V.ip(v) || (o.auto === "ra" && !v.includes(":") ? "Use um endereço IPv6, como 2606:4700:4700::1111." : null), ph: "1.1.1.1", help: "Escolha um IP estável fora da operadora, diferente para cada link." },
  { k: "tier", label: "Prioridade", type: "select", opts: [1, 2, 3, 4, 5].map((n) => [n, TIER[n]]), help: "A menor prioridade no ar leva o tráfego. Links iguais dividem a carga." },
  { k: "weight", label: "Peso na divisão", type: "number", min: 1, max: 100, req: true, more: true, help: "Entre links da mesma prioridade: peso 2 recebe o dobro de peso 1." },
  { k: "take_back", label: "Quando este link voltar, trazer também as conexões abertas", type: "switch", help: "O que foi para o reserva é encerrado e recomeça por este link. Útil para telefonia, que pode ficar horas no reserva. Downloads e chamadas em andamento são interrompidos." },
  { k: "loss_down_pct", label: "Considerar fora do ar com perda de (%)", type: "number", min: 5, max: 100, req: true, more: true }, { k: "latency_down_ms", label: "Ou com atraso acima de (ms)", type: "number", min: 10, max: 10000, req: true, more: true },
  { k: "interval_s", label: "Testar a cada (segundos)", type: "number", min: 0.5, max: 60, step: "any", req: true, more: true },
], x ? { ...x, auto: ["dhcp", "ra"].includes(x.address) ? x.address : "" } : { interface: ifOpts(["wan"])[0]?.[0], auto: "dhcp", tier: Math.min(5, S.draft.gateways.length + 1), weight: 1, loss_down_pct: 40, latency_down_ms: 800, interval_s: 1 },
({ auto, ...v }) => edit((c) => saveItem(gws(c), { enabled: true, ...x, ...v, address: auto || v.address, id: x?.id || newId("gw") })));

export default function (root, ctx) {
  const top = h("div"), box = h("div.stack"), watch = {}, live = {}, charts = {}; mount(root, top, box);
  const paint = () => {
    for (const g of S.draft.gateways) {
      if (!live[g.id]) continue; const x = S.status?.gateways[g.id];
      mount(live[g.id], h("div.stack.tight", h("div.row", !g.enabled ? tag("Desligado", "", "pause") : !S.status ? tag("Consultando", "", "clock") : !x ? tag("Ainda não aplicado", "", "clock") : !x.up ? tag("Fora do ar", "bad") : x.active ? tag("Levando o tráfego", "good") : tag("De prontidão", "info", "clock")),
        x && kv([["Atraso", x.up ? ms(x.latency_ms) : "sem resposta"], ["Perda", pct(x.loss_pct)], [x.up ? "No ar há" : "Fora há", duration(now() - x.since)]]), h("div", vigil(watch[g.id] || [], g.loss_down_pct, gwName(g.id)), h("p.small.muted", "Última hora, um olho por minuto"))));
    }
  };
  ctx.draw(() => {
    const all = [...S.draft.gateways].sort((a, b) => a.tier - b.tier);
    mount(top, head("Links de internet", "O ARGOS testa cada link o tempo todo e troca sozinho quando um cai. Quando o principal se recupera, as conexões novas voltam a ele.", addBtn("Novo link", () => open())));
    if (!all.length) return mount(box, panel(null, empty("Nenhum link cadastrado", "Cadastre cada conexão com a internet. Com dois ou mais, um cobre o outro.", ifOpts(["wan"]).length ? addBtn("Novo link", () => open()) : h("a.btn", { href: "#/rede" }, "Cadastrar uma porta de internet primeiro"))));
    mount(box, all.map((g) => {
      live[g.id] = h("div", skeleton(2)); const same = all.filter((x) => x.tier === g.tier && x.enabled && v6(x) === v6(g)), share = same.reduce((n, x) => n + x.weight, 0);
      if (!charts[g.id]) { charts[g.id] = h("div"); metricChart(charts[g.id], [{ metric: "gw_latency_ms", label: g.id, name: "Atraso" }], { fmt: ms, height: 170, label: `Atraso de ${gwName(g.id)} na última hora` }, ctx.signal); }
      return panel(gwName(g.id), h("div.cols.wide-l", h("div", h("h3", "Atraso na última hora"), charts[g.id]), live[g.id]), {
        sub: `${TIER[g.tier]}${same.length > 1 && g.enabled ? `, com ${Math.round((g.weight / share) * 100)}% da carga` : ""} · porta ${S.draft.interfaces.find((i) => i.id === g.interface)?.device} · gateway ${g.address === "dhcp" ? "automático" : g.address === "ra" ? "IPv6 automático" : g.address} · testa ${g.monitor}`, actions: [onOff(gwName(g.id), gws, g), actions(gwName(g.id), gws, g, open)] });
    }), new Set(all.map((g) => g.interface)).size === 1 && h("p.muted.row", icon("info"), "Com um segundo link cadastrado, a internet continua quando este cair."));
    paint();
  });
  const loadWatch = async () => { for (const g of S.draft.gateways) watch[g.id] = await metric("gw_loss_pct", { label: g.id, points: 60 }).catch(() => []); if (!ctx.signal.aborted) paint(); };
  loadWatch(); ctx.every(60000, loadWatch); on("status", paint, ctx.signal);
}
