// S11
import { h, mount, head, panel, seg } from "../ui.js";
import { S, ifName, gwName } from "../state.js";
import { bps, ms, num, pct, compact } from "../format.js";
import { metricChart } from "../charts.js";

const RANGES = [[1, "1 hora"], [6, "6 horas"], [24, "1 dia"], [168, "7 dias"], [720, "30 dias"]];
export default function (root, ctx) {
  const box = h("div.stack");
  const draw = () => {
    const hours = Number(sessionStorage.getItem("argos-range")) || 6, points = 160;
    const chart = (title, defs, o) => { const el = h("div"); metricChart(el, defs, { hours, points, label: title, ...o }, ctx.signal); return panel(title, el, { sub: o.sub }); };
    const pair = (id) => [{ metric: "if_rx_bps", label: id, name: "Recebendo" }, { metric: "if_tx_bps", label: id, name: "Enviando" }];
    mount(box,
      h("div.cols", S.base.interfaces.filter((i) => i.enabled).map((i) => chart(`Tráfego: ${ifName(i.id, S.base)}`, pair(i.id), { fmt: bps }))),
      h("div.cols", S.base.gateways.filter((g) => g.enabled).flatMap((g) => [chart(`Atraso: ${gwName(g.id, S.base)}`, [{ metric: "gw_latency_ms", label: g.id, name: "Atraso" }], { fmt: ms }), chart(`Perda: ${gwName(g.id, S.base)}`, [{ metric: "gw_loss_pct", label: g.id, name: "Perda" }], { fmt: pct, max: 100 })])),
      h("div.cols", chart("Consultas de sites", [{ metric: "dns_qps", name: "Consultas por segundo" }], { fmt: num, sub: "Por segundo" }), chart("Consultas bloqueadas", [{ metric: "dns_blocked_pct", name: "Bloqueadas" }], { fmt: pct, max: 100 }),
        chart("Conexões barradas", [{ metric: "fw_drops_ps", name: "Barradas por segundo" }], { fmt: num, sub: "Por segundo" }), chart("Conexões abertas", [{ metric: "conntrack", name: "Conexões" }], { fmt: compact }),
        chart("Processador", [{ metric: "cpu_pct", name: "Uso" }], { fmt: pct, max: 100 }), chart("Memória", [{ metric: "mem_pct", name: "Uso" }], { fmt: pct, max: 100 }), chart("Disco", [{ metric: "disk_pct", name: "Uso" }], { fmt: pct, max: 100 }), chart("Temperatura", [{ metric: "temp_c", name: "Temperatura" }], { fmt: (v) => `${num(v)} °C` })));
  };
  mount(root, head("Métricas", `Histórico guardado por ${S.base.system.metrics_retention_days} dias.`, seg(RANGES, Number(sessionStorage.getItem("argos-range")) || 6, (v) => { sessionStorage.setItem("argos-range", v); draw(); }, "Período")), box);
  draw();
}
