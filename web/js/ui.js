// Small DOM toolkit. Text always goes in as text nodes: log lines and domains are attacker-controlled.
const SVG = "http://www.w3.org/2000/svg";
const SVG_TAGS = new Set(["svg", "path", "circle", "ellipse", "rect", "line", "g", "text", "title"]);
let uid = 0;

export function h(spec, props, ...kids) {
  if (props instanceof Node || Array.isArray(props) || typeof props !== "object") { kids.unshift(props); props = null; }
  const [tag, ...cls] = spec.split(".");
  const el = SVG_TAGS.has(tag) ? document.createElementNS(SVG, tag) : document.createElement(tag || "div");
  if (cls.length) el.setAttribute("class", cls.join(" "));
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "style") Object.assign(el.style, v);      // CSSOM, allowed by the strict CSP
    else if (k === "value" || k === "checked") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  add(el, kids);
  return el;
}
function add(el, kids) { for (const k of kids.flat(Infinity)) if (k != null && k !== false && k !== "") el.append(k); }

/** Replace the content of `el`, keeping keyboard focus on the control with the same data-k. */
export function mount(el, ...kids) {
  const a = document.activeElement, key = el.contains(a) ? a.dataset?.k : null;
  const sel = key && a.selectionStart != null ? [a.selectionStart, a.selectionEnd] : null;
  el.replaceChildren(); add(el, kids);
  if (key) {
    const n = el.querySelector(`[data-k="${CSS.escape(key)}"]`);
    n?.focus({ preventScroll: true });
    if (sel && n?.setSelectionRange) n.setSelectionRange(...sel);
  }
  return el;
}

const ICONS = {
  pulse: "M3 12h4l2.500-7 5 14 2.500-7h4",
  device: "M4 5h12v9H4zM2 18h12M18 9h4v10h-4z",
  radar: "M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12l7-7", bell: "M6 17V11a6 6 0 0 1 12 0v6l2 2H4zM10 21h4", gauge: "M4 18a9 9 0 1 1 16 0M12 14l4-5M12 14h.01", box: "M4 8l8-4 8 4v9l-8 4-8-4zM4 8l8 4 8-4M12 12v9", key: "M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 12l8-8M16 7l3 3", wifi: "M3 9c5-5 13-5 18 0M6 13c3-3 9-3 12 0M9.500 16.500c1.500-1.300 3.500-1.300 5 0M12 20h.01",
  home: "M4 11l8-7 8 7M6 9.500V20h12V9.500M10 20v-6h4v6", shield: "M12 3l7 2.500v6c0 4.500-2.800 7.700-7 9.500-4.200-1.800-7-5-7-9.500v-6zM9 12l2 2 4-4",
  swap: "M4 8h14l-3.500-3.500M20 16H6l3.500 3.500", tag: "M4 4h7l9 9-7 7-9-9zM8 8h.01", globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c5 5.500 5 12.500 0 18-5-5.500-5-12.500 0-18",
  links: "M4 18h.01M4 18c0-6 3-9 9-9h6M4 18c4 0 6-1 9-1h6M16 6l3 3-3 3M16 14l3 3-3 3", pair: "M4 4h7v16H4zM13 4h7v16h-7zM7 8h1M16 8h1M7 12h1M16 12h1",
  net: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01", chart: "M4 4v16h16M8 15l3-4 3 2 5-6",
  gear: "M5 7h8M17 7h2M5 17h2M11 17h8M15 5v4M9 15v4", plus: "M12 5v14M5 12h14", trash: "M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13M10.500 11v5M13.500 11v5",
  edit: "M4 20l1-4L16 5l3 3L8 19zM14 7l3 3", up: "M12 19V5M6 11l6-6 6 6", down: "M12 5v14M6 13l6 6 6-6", grip: "M9 6h.01M9 12h.01M9 18h.01M15 6h.01M15 12h.01M15 18h.01",
  check: "M5 12.500l4.500 4.500L19 7", x: "M6 6l12 12M18 6L6 18", warn: "M12 4l9 16H3zM12 10v4M12 17h.01", info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8h.01",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.400 1.400M17.600 17.600L19 19M5 19l1.400-1.400M17.600 6.400L19 5", moon: "M20 14A8.500 8.500 0 0 1 10 4a8.500 8.500 0 1 0 10 10z",
  auto: "M4 5h16v11H4zM9 20h6M12 16v4", menu: "M4 7h16M4 12h16M4 17h16", exit: "M10 4H5v16h5M14 8l4 4-4 4M18 12H9", search: "M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM15.500 15.500L20 20",
  refresh: "M20 5v5h-5M4 19v-5h5M19.500 10A8 8 0 0 0 6 7M4.500 14A8 8 0 0 0 18 17", play: "M8 5l11 7-11 7z", pause: "M8 5v14M16 5v14", block: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.700 5.700l12.600 12.600",
  copy: "M8 8h12v12H8zM16 8V4H4v12h4", save: "M12 4v11M7 10l5 5 5-5M5 20h14", undo: "M9 14L4 9l5-5M4 9h10a6 6 0 0 1 0 12h-3", reject: "M9 14L4 9l5-5M4 9h9a6 6 0 0 1 6 6v4", clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
};
export const icon = (name) => h("svg.i", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: ICONS[name] }));

const HELM = () => [h("path.crest", { d: "M47 6C34-1 5 2 3 32c0 5 0 9-1 13l6-1c1-4 1-8 1-12C10 17 20 9 33 9c5 0 9 1 12 3z" }), h("path", { d: "M51 28C50 18 43 12 33 12c-13 0-21 8-21 21 0 8-1 14-4 20h15c2-2 4-3 6-3l9 12 9-2c1-7 0-13-3-18l-12-4c3-5 9-6 14-4l2 12 5-1z", fill: "currentColor" })];
/** The guard of ARGOS: a Corinthian helmet. tone colours it: good | warn | bad. */
export const helm = (tone = "") => h(`svg.helm${tone && "." + tone}`, { viewBox: "0 0 56 64", "aria-hidden": "true" }, HELM());
/** The helmet inside a laurel wreath: only when all is well. */
export const laurel = () => h("svg.helm.wreath", { viewBox: "0 0 120 104", "aria-hidden": "true" }, h("g", { transform: "translate(36 20) scale(.92)" }, HELM()),
  [1, -1].map((side) => h("g.leaves", { transform: `translate(60 52) scale(${side} 1)` }, h("path", { d: "M4 47A47 47 0 0 0 33-33", fill: "none", stroke: "currentColor", "stroke-width": 1.6 }),
    Array.from({ length: 8 }, (_, i) => { const a = 78 - i * 17; return [-6, 6].map((r) => h("path", { d: "M0 0q5-5 13 0q-8 5-13 0z", fill: "currentColor", transform: `rotate(${a}) translate(47 0) rotate(${-90 + r * 6})` })); }))));

export const btn = (label, onclick, { kind = "", ic, k, ...rest } = {}) =>
  h(`button.btn${kind && "." + kind.replace(/ /g, ".")}`, { type: "button", onclick, "data-k": k, ...rest }, ic && icon(ic), label);
export const iconBtn = (ic, label, onclick, rest = {}) =>
  h("button.btn.icon.ghost", { type: "button", "aria-label": label, title: label, onclick, "data-k": rest.k ?? label, ...rest }, icon(ic));
export const tag = (text, tone = "", ic) => h(`span.tag${tone && "." + tone}`, icon(ic || { good: "check", warn: "warn", bad: "x", info: "info" }[tone] || "info"), text);
export const note = (tone, ...kids) => h(`div.note${tone && "." + tone}`, { role: tone === "bad" ? "alert" : null }, icon(tone ? "warn" : "info"), h("div", kids));
export const panel = (title, body, { sub, actions, foot, flush } = {}) =>
  h("section.panel", (title || actions) && h("header", h("div", title && h("h2", title), sub && h("p", sub)), actions && h("div.row", actions)), flush ? body : h("div.body", body), foot && h("footer", foot));
export const kv = (pairs) => h("dl.kv", pairs.filter(Boolean).map(([k, v]) => [h("dt", k), h("dd", v ?? "–")]));
export const head = (title, sub, ...actions) => h("div.head", h("div", h("h1", title), sub && h("p", sub)), h("div.row", actions));
export const skeleton = (n = 5) => h("div.skel", { role: "status", "aria-label": "Carregando" }, Array.from({ length: n }, () => h("i")));
export const empty = (title, text, ...actions) => h("div.empty", helm(), h("h3", title), text && h("p", text), actions.length > 0 && h("div.row", actions));
/** Without contact it tries again by itself, for as long as it is on the screen. */
export function failed(err, retry) {
  const auto = retry && err.code === "offline";
  const el = h("div.empty", { role: "alert" }, helm("warn"), h("h3", "Não foi possível carregar"), h("p", err.message), auto && h("p.muted", "O painel tenta de novo sozinho a cada 5 segundos."), retry && h("div.row", btn("Tentar de novo", retry, { ic: "refresh" })));
  if (auto) { const t = setInterval(() => { if (!el.isConnected) clearInterval(t); else if (!document.hidden) { clearInterval(t); retry(); } }, 5000); }
  return el;
}

/** Is somebody marking text in here to copy it? A live screen waits with its redraw. */
export const selecting = (el) => { const s = getSelection(); return !s.isCollapsed && el.contains(s.anchorNode); };

/** Skeleton while loading, then content, empty state or an error with a retry. */
export async function load(el, get, draw, signal) {
  mount(el, skeleton());
  try { const data = await get(); if (!signal?.aborted) mount(el, draw(data)); }
  catch (e) { if (!signal?.aborted) mount(el, failed(e, () => load(el, get, draw, signal))); }
}

/** cols: [{label, cell(row), cls, full}] */
export function table(cols, rows, { empty: none, rowProps, caption } = {}) {
  if (!rows.length && none) return none;
  return h("div.tablewrap", h("table.fold", caption && h("caption.sr", caption),
    h("thead", h("tr", cols.map((c) => h("th" + (c.cls === "r" ? ".r" : ""), { scope: "col" }, c.label || h("span.sr", "Ações"))))),
    h("tbody", rows.map((r) => h("tr", rowProps?.(r) || {}, cols.map((c) => h("td" + (c.cls ? "." + c.cls : "") + (c.full ? ".full" : ""), { "data-label": c.label || null }, c.cell(r))))))));
}

export const tabs = (items, current, label) => h("nav.tabs", { "aria-label": label }, items.map(([href, text]) => h("a", { href, "aria-current": href === current ? "page" : null }, text)));
export function search(value, oninput, label = "Filtrar") {
  return h("div.searchbox", icon("search"), h("input.input", { type: "search", value, placeholder: label, "aria-label": label, "data-k": "search:" + label, oninput: (e) => oninput(e.target.value) }));
}
export function seg(options, value, onchange, label) {
  const name = "s" + ++uid;
  return h("div.seg", { role: "radiogroup", "aria-label": label }, options.map(([v, text]) =>
    h("label", h("input", { type: "radio", name, checked: v === value, "data-k": `${label}:${v}`, onchange: () => onchange(v) }), text)));
}
export const toggle = (label, checked, onchange, rest = {}) =>
  h("input.switch", { type: "checkbox", role: "switch", "aria-label": label, checked, "data-k": "sw:" + label, onchange: (e) => onchange(e.target.checked, e.target), ...rest });
export const bars = (rows, { blocked, link } = {}) => {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return h("ol.bars" + (blocked ? ".blocked" : ""), rows.map((r) => h("li", h("span", { title: r.key }, link ? h("a", { href: link(r.key) }, r.key) : r.key), h("span.tn", r.count.toLocaleString("pt-BR")), h("span.track", h("i", { style: { width: `${(r.count / max) * 100}%` } })))));
};

export function toast(text, tone = "good") {
  const t = h("div.toast", h("span." + tone, icon(tone === "good" ? "check" : "warn")), h("span", text));
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), tone === "good" ? 4000 : 9000);
}

/** Native <dialog>: focus trap, Esc and focus return come from the browser. */
export function dialog(kind, title, body, foot = []) {
  const id = "d" + ++uid;
  const d = h("dialog." + kind, { "aria-labelledby": id, onclose: () => d.remove() });
  d.append(h("div.dlg", h("header", h("h2", { id }, title), iconBtn("x", "Fechar", () => d.dispatchEvent(new Event("cancel", { cancelable: true })) && d.close())), h("div.body", body), foot.length > 0 && h("footer", foot)));
  document.body.append(d); d.showModal();
  return d;
}
export const ask = (title, text, label, { danger = true } = {}) => new Promise((done) => {
  let yes = false;
  const d = dialog("box", title, h("p", text), [btn("Cancelar", () => d.close()), btn(label, () => { yes = true; d.close(); }, { kind: danger ? "danger" : "primary" })]);
  d.addEventListener("close", () => done(yes));
});
/** Disable a button while its promise runs; errors become a toast. */
export async function busy(button, fn) {
  button.setAttribute("aria-busy", "true"); button.disabled = true;
  try { return await fn(); } catch (e) { toast(e.message, "bad"); }
  finally { button.removeAttribute("aria-busy"); button.disabled = false; }
}

// ---------- forms ----------
const at = (o, path) => path.split(".").reduce((x, k) => x?.[k], o);
export function put(o, path, v) {
  const ks = path.split("."), last = ks.pop();
  let t = o; for (const k of ks) t = t[k] ??= {};
  t[last] = v; return o;
}
const words = (s) => [...new Set(s.split(/[\s,;]+/).filter(Boolean))];

/**
 * fields: {k, label, type, opts, help, ph, check, req, nul, if(values), off, more}
 * type: longtext text number select switch list checks seg password note. `nul`: empty means null.
 * A select option may carry a third value, the name of its group.
 * `off`: value to store when the field is hidden. `more`: goes under "Mais opções".
 */
export function form(fields, value) {
  const ctl = {}, shown = {};
  const make = (f) => {
    const id = "f" + ++uid, v = at(value, f.k), desc = `${id}-e ${id}-h`;
    const err = h("p.err", { id: `${id}-e`, hidden: true }), help = f.help && h("p.help", { id: `${id}-h` }, f.help);
    let input, read, wrap;
    if (f.type === "note") { wrap = h("div", f.label); ctl[f.k] = { f, wrap, skip: true }; return wrap; }
    if (f.type === "switch") {
      input = h("input.switch", { id, type: "checkbox", role: "switch", checked: !!v, "aria-describedby": desc }); read = () => input.checked;
      wrap = h("div.switchline", h("div", h("label", { for: id }, f.label), help, err), input); wrap.classList.add("field"); wrap.style.display = "";
    } else if (f.type === "checks" || f.type === "seg") {
      const multi = f.type === "checks";
      input = h(multi ? "div.checks" : "div.seg", f.opts.map(([o, text]) => h("label", h("input", { type: multi ? "checkbox" : "radio", name: id, value: String(o), checked: multi ? (v || []).includes(o) : v === o }), text)));
      const boxes = [...input.querySelectorAll("input")];
      read = () => { const on = f.opts.filter((_, i) => boxes[i].checked).map(([o]) => o); return multi ? on : on[0]; };
      wrap = h("fieldset.field", h("legend", f.label), input, help, err);
      if (!f.opts.length) input.append(h("span.muted", f.none || "Nada cadastrado ainda."));
    } else {
      if (f.type === "select") {
        input = h("select", { id, "aria-describedby": desc }, [...new Set(f.opts.map((o) => o[2]))].map((g) => { const list = f.opts.filter((o) => o[2] === g).map(([o, text]) => h("option", { value: o ?? "" }, text)); return g ? h("optgroup", { label: g }, list) : list; })); input.value = v ?? "";
        read = () => { const o = f.opts.find(([o]) => String(o ?? "") === input.value); return o ? o[0] : null; };
      } else if (f.type === "list") {
        input = h("textarea", { id, rows: f.rows || 3, placeholder: f.ph, spellcheck: "false", "aria-describedby": desc, value: (v || []).join("\n") });
        read = () => words(input.value).map(f.map || ((x) => x));
      } else if (f.type === "longtext") {
        input = h("textarea", { id, rows: f.rows || 5, maxlength: f.len, placeholder: f.ph, "aria-describedby": desc, value: v ?? "" }); read = () => input.value.trim();
      } else {
        const t = f.type === "number" ? "number" : f.type || "text";
        input = h("input.input", { id, type: t, value: v ?? "", placeholder: f.ph, step: f.step, min: f.min, max: f.max, maxlength: f.len, autocomplete: f.auto || "off", spellcheck: "false", "aria-describedby": desc });
        read = () => { const s = f.type === "password" ? input.value : input.value.trim(); return s === "" && (f.nul || t === "number") ? null : t === "number" ? Number(s) : f.map ? f.map(s) : s; };
      }
      wrap = h("div.field", h("label", { for: id }, f.label), input, help, err);
    }
    ctl[f.k] = { f, wrap, read, err, input: input.matches("input,select,textarea") ? input : input.querySelector("input") };
    return wrap;
  };
  const main = fields.filter((f) => !f.more).map(make), more = fields.filter((f) => f.more).map(make);
  const top = h("div", { hidden: true });
  const el = h("form", { novalidate: true, style: { display: "contents" } }, top, main, more.length > 0 && h("details.more", h("summary", "Mais opções"), h("div", more)), h("button", { type: "submit", hidden: true }));
  const raw = () => { const o = {}; for (const [k, c] of Object.entries(ctl)) if (!c.skip) put(o, k, c.read()); return o; };
  const refresh = () => { const v = raw(); for (const [k, c] of Object.entries(ctl)) { shown[k] = !c.f.if || !!c.f.if(v); c.wrap.hidden = !shown[k]; } };
  el.addEventListener("input", refresh); el.addEventListener("change", refresh); refresh();
  const flag = (c, msg) => { c.err.textContent = msg || ""; c.err.hidden = !msg; if (c.input) msg ? c.input.setAttribute("aria-invalid", "true") : c.input.removeAttribute("aria-invalid"); };
  return {
    el, ctl, raw,
    /** Values with dotted keys nested, or null when something is wrong (focus goes there). */
    read() {
      const out = {}; let first; top.hidden = true;
      for (const [k, c] of Object.entries(ctl)) {
        if (c.skip) continue;
        if (!shown[k]) { if ("off" in c.f) put(out, k, structuredClone(c.f.off)); flag(c); continue; }
        const v = c.read(), blank = v == null || v === "" || (Array.isArray(v) && !v.length);
        const range = c.f.type === "number" && !blank && (!Number.isFinite(v) || (c.f.min != null && v < c.f.min) || (c.f.max != null && v > c.f.max)) ? `Use um valor de ${c.f.min} a ${c.f.max}.` : null;
        const msg = blank ? (c.f.req ? "Preencha este campo." : null) : range || c.f.check?.(v, out) || null;
        flag(c, msg); if (msg) first ||= c; put(out, k, v);
      }
      if (first) { first.wrap.closest("details")?.setAttribute("open", ""); first.input?.focus(); return null; }
      return out;
    },
    /** Show a server refusal: next to the field its path names, and in the summary on top. */
    fail(e) {
      for (const x of e.errors || []) { const last = String(x.path || "").split(".").filter((s) => !/^\d+$/.test(s)).pop(), c = last && Object.entries(ctl).find(([k, c]) => !c.skip && shown[k] && k.split(".").pop() === last)?.[1]; if (c) flag(c, x.message); }
      top.hidden = false; mount(top, note("bad", h("strong", e.message), e.errors?.length > 0 && h("ul", e.errors.map((x) => h("li", x.message))))); top.scrollIntoView({ block: "nearest" });
    },
  };
}

/** Side sheet with a form. save(values) may throw, and the message is shown in the sheet, or return false to stay open. waiting: what to say while a slow save runs. */
export function sheet(title, fields, value, save, { label = "Salvar", intro, danger, waiting } = {}) {
  const f = form(fields, value), wait = h("p.muted", { role: "status" });
  const ok = btn(label, () => f.el.requestSubmit(), { kind: "primary" });
  const d = dialog("sheet", title, [intro, f.el, wait], [danger && btn(danger.label, () => { d.close(); danger.run(); }, { kind: "ghost", ic: "trash", style: { marginRight: "auto" } }), btn("Cancelar", () => d.close()), ok]);
  f.el.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (ok.disabled) return;
    const v = f.read(); if (!v) return;
    ok.disabled = true; ok.setAttribute("aria-busy", "true"); mount(wait, waiting);
    try { if ((await save(v)) !== false) d.close(); } catch (err) { f.fail(err); } finally { mount(wait); ok.disabled = false; ok.removeAttribute("aria-busy"); }
  });
  const start = JSON.stringify(f.raw());               // Esc or the X by mistake: what was filled in is not thrown away without asking
  d.addEventListener("cancel", async (e) => { if (e.target !== d || JSON.stringify(f.raw()) === start) return; e.preventDefault(); if (await ask("Fechar sem salvar", "O que você preencheu aqui será perdido.", "Fechar sem salvar")) d.close(); });
  (f.el.querySelector(".field:not([hidden]) :is(input,select,textarea)"))?.focus();
  return d;
}
