import { h, mount, btn, load } from "./ui.js";
import { api, qs } from "./api.js";
import { now } from "./state.js";
import { time, stamp } from "./format.js";

function ticks(max, binary) {
  const raw = (max || 1) / 4, p = 10 ** Math.floor(Math.log10(raw)), step = [1, 2, 2.5, 5, 10].find((s) => s * p >= raw) * p;
  return Array.from({ length: Math.ceil((max || 1) / step - 1e-9) + 1 }, (_, i) => i * step);
}

/**
 * Time series with crosshair, arrow keys and a table view. One axis, one unit.
 * series: [{name, points: [[ts, value]]}], at most three.
 */
export function lineChart(series, { fmt, height = 190, max: cap, label, area = series.length === 1 }) {
  const box = h("div.chart"), tip = h("div.tip", { hidden: true });
  const all = series.flatMap((s) => s.points.filter((p) => p[1] != null));
  if (!all.length) return h("div.empty", h("h3", "Ainda não há medições"), h("p", "Os dados aparecem aqui alguns segundos depois da primeira coleta."));
  const t0 = Math.min(...all.map((p) => p[0])), t1 = Math.max(...all.map((p) => p[0])), ys = ticks(cap ?? Math.max(...all.map((p) => p[1])) * 1.05), top = ys.at(-1);
  const times = series.reduce((a, s) => (s.points.length > a.length ? s.points : a), []).map((p) => p[0]);
  let cur = -1, W = 0;
  const draw = () => {
    W = box.clientWidth; if (!W) return;
    const L = 66, R = 8, B = 24, T = 8, X = (t) => L + ((t - t0) / (t1 - t0 || 1)) * (W - L - R), Y = (v) => T + (1 - Math.min(v, top) / top) * (height - T - B);
    // A break in the data stays a break in the line.
    const path = (pts) => { let d = "", pen = false; for (const [t, v] of pts) { if (v == null) { pen = false; continue; } d += `${pen ? "L" : "M"}${X(t).toFixed(1)} ${Y(v).toFixed(1)}`; pen = true; } return d; };
    const nx = Math.max(2, Math.min(6, Math.floor((W - L) / 110))), cross = h("g", { visibility: "hidden" }), step = (t1 - t0) / (nx - 1);
    const long = t1 - t0 > 86400 * 1.5;
    const xl = (t) => new Date(t * 1000).toLocaleString("pt-BR", long ? { day: "2-digit", month: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
    const svg = h("svg", { viewBox: `0 0 ${W} ${height}`, height, tabindex: 0, role: "img", "aria-label": `${label}. Use as setas para ler os valores.` },
      ys.map((v) => [h("line.g", { x1: L, x2: W - R, y1: Y(v), y2: Y(v) }), h("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, fmt(v))]),
      Array.from({ length: nx }, (_, i) => h("text", { x: X(t0 + i * step), y: height - 4, "text-anchor": i === 0 ? "start" : i === nx - 1 ? "end" : "middle" }, xl(t0 + i * step))),
      series.map((s, i) => { const d = path(s.points); return h(`g.k${i + 1}`, area && !s.points.some((p) => p[1] == null) && h("path", { d: `${d}L${X(s.points.at(-1)[0])} ${Y(0)}L${X(s.points[0][0])} ${Y(0)}Z`, fill: "var(--k)", opacity: .1 }), h("path", { d, fill: "none", stroke: "var(--k)", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" })); }), cross);
    const show = (i) => {
      cur = Math.max(0, Math.min(times.length - 1, i)); const t = times[cur], x = X(t);
      const at = series.map((s) => s.points.find((p) => p[0] >= t));
      mount(cross, h("line.cross", { x1: x, x2: x, y1: T, y2: height - B }), at.map((p, k) => p && p[1] != null && h(`circle.k${k + 1}`, { cx: X(p[0]), cy: Y(p[1]), r: 4.5, fill: "var(--k)", stroke: "var(--surface)", "stroke-width": 2 })));
      cross.setAttribute("visibility", "visible"); tip.hidden = false;
      mount(tip, h("div.muted", stamp(t)), series.map((s, k) => h("div", h(`span.key.k${k + 1}`, s.name), " ", h("strong", at[k]?.[1] == null ? "sem dado" : fmt(at[k][1])))));
      tip.style.left = `${Math.max(0, Math.min(W - tip.offsetWidth, x > W / 2 ? x - tip.offsetWidth - 12 : x + 12))}px`;
    };
    const hide = () => { tip.hidden = true; cross.setAttribute("visibility", "hidden"); };
    svg.addEventListener("pointermove", (e) => { const t = t0 + ((e.clientX - svg.getBoundingClientRect().left - L) / (W - L - R)) * (t1 - t0); let b = 0; times.forEach((x, i) => { if (Math.abs(x - t) < Math.abs(times[b] - t)) b = i; }); show(b); });
    svg.addEventListener("pointerleave", hide); svg.addEventListener("blur", hide);
    svg.addEventListener("focus", () => svg.matches(":focus-visible") && show(times.length - 1));
    svg.addEventListener("keydown", (e) => { const m = { ArrowLeft: cur - 1, ArrowRight: cur + 1, Home: 0, End: times.length - 1 }[e.key]; if (m != null) { e.preventDefault(); show(m); } });
    box.replaceChildren(svg, tip);
  };
  new ResizeObserver(() => box.clientWidth !== W && draw()).observe(box);
  const rows = () => h("div.tablewrap", { style: { maxHeight: "260px", overflow: "auto" } }, h("table", h("thead", h("tr", h("th", { scope: "col" }, "Horário"), series.map((s) => h("th.r", { scope: "col" }, s.name)))),
    h("tbody", times.map((t, i) => h("tr", h("td", stamp(t)), series.map((s) => h("td.r", s.points[i]?.[1] == null ? "–" : fmt(s.points[i][1]))))).reverse())));
  const holder = h("div", box); let table = false;
  const flip = btn("Ver tabela", () => { table = !table; flip.textContent = table ? "Ver gráfico" : "Ver tabela"; mount(holder, table ? rows() : box); if (!table) draw(); }, { kind: "ghost sm" });
  return h("div", holder, h("div.row.between", h("div.legend", series.length > 1 && series.map((s, i) => h(`span.key.k${i + 1}`, s.name))), flip));
}

export const metric = (name, { label, hours = 1, points = 120 } = {}) => {
  const until = Math.floor(now());
  return api(`metrics/${name}${qs({ label, since: until - hours * 3600, until, points })}`).then((r) => r.points);
};
export const metricChart = (el, defs, opts, signal) =>
  load(el, () => Promise.all(defs.map((d) => metric(d.metric, { ...d, hours: opts.hours, points: opts.points }))), (all) => lineChart(defs.map((d, i) => ({ name: d.name, points: all[i] })), opts), signal);

/** The watch of one link: one column per minute of the last hour. Full height: fine. Half: losing packets. Stub: down. */
export function vigil(points, limit, name) {
  const n = 60, end = Math.floor(now() / 60) * 60 + 60, slot = Array(n).fill(null);
  for (const [t, v] of points) { const i = n - Math.ceil((end - t) / 60); if (v != null && i >= 0 && i < n) slot[i] = Math.max(slot[i] ?? 0, v); }
  const kind = (v) => (v == null ? "none" : v >= limit ? "down" : v >= 5 ? "part" : "ok");
  const H = { ok: 20, part: 11, down: 5, none: 2 }, c = { down: 0, part: 0 };
  slot.forEach((v) => { if (kind(v) in c) c[kind(v)]++; });
  const text = c.down ? `${c.down} min fora do ar na última hora` : c.part ? `${c.part} min com perda na última hora` : "sem falhas na última hora";
  return h("svg.vigil", { viewBox: "0 0 600 22", preserveAspectRatio: "none", role: "img", "aria-label": `${name}: ${text}` },
    slot.map((v, i) => h(`rect.${kind(v)}`, { x: i * 10 + 2, y: 21 - H[kind(v)], width: 6, height: H[kind(v)], rx: 1 }, h("title", `${time(end - (n - i) * 60)}: ${v == null ? "sem dado" : v >= limit ? "fora do ar" : `${Math.round(v)}% de perda`}`))));
}
