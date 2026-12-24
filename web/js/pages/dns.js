// S06
import { h, mount, head, table, tag, tabs, sheet, empty, panel, form, btn, iconBtn, search, toggle, note, load, busy, toast, ask } from "../ui.js";
import { api, qs } from "../api.js";
import { S, edit, canEdit, newId, saveItem } from "../state.js";
import { actions, addBtn, onOff, tryEdit } from "../crud.js";
import { V, domainOf, isDomain, dateTime, plural, num } from "../format.js";

const lists = (c) => c.dns.blocklists, recs = (c) => c.dns.records, zones = (c) => c.dns.forward_zones, pols = (c) => c.dns.policies;
const DAYS = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"];
const TABS = [["#/sites", "Bloquear e liberar"], ["#/sites/politicas", "Políticas por grupo"], ["#/sites/listas", "Listas de bloqueio"], ["#/sites/nomes", "Nomes locais"], ["#/sites/servidor", "Servidor DNS"]];
const toDomain = (v) => domainOf(v).replace(/^\*\./, "");
const setPol = (id, fn) => tryEdit((c) => fn(pols(c).find((p) => p.id === id))).catch(() => {});

export default function (root, ctx) {
  const tab = ctx.params[0] || "", body = h("div.stack"), acts = h("div.row");
  mount(root, head("Sites e DNS", "O ARGOS responde às consultas de nomes da rede e decide quais sites abrem.", acts), tabs(TABS, "#/sites" + (tab && "/" + tab), "Partes desta tela"), body);
  ({ "": sites, politicas: policies, listas: blocklists, nomes: names, servidor: server }[tab] || sites)(body, ctx, acts);
}

// ---------- block and allow ----------
let policy = "default";
function domainPanel(title, key, tone) {
  let q = "", all = false; const list = h("div"), box = h("div.stack.tight");
  const input = h("input.input", { placeholder: "exemplo.com.br", "aria-label": `${title}: domínio`, spellcheck: "false", autocapitalize: "off" }), err = h("p.err.small.bad", { hidden: true, role: "alert" });
  const add = h("form.inline", { onsubmit: async (e) => {
    e.preventDefault(); const ds = [...new Set(input.value.split(/[\s,;]+/).filter(Boolean).map(toDomain))], bad = ds.find((d) => !isDomain(d) || !d.includes("."));
    err.hidden = !bad; err.textContent = bad ? `“${bad}” não é um domínio válido. Use algo como exemplo.com.br.` : "";
    if (bad || !ds.length) return input.focus();
    await setPol(policy, (p) => { const other = key === "blocked_domains" ? "allowed_domains" : "blocked_domains"; p[key] = [...new Set([...ds, ...p[key]])]; p[other] = p[other].filter((d) => !ds.includes(d)); });
    input.value = ""; input.focus();
  } }, input, h("button.btn" + (tone === "bad" ? ".danger" : ".primary"), { type: "submit" }, tone === "bad" ? "Bloquear" : "Liberar"));
  const filter = search("", (v) => { q = v.toLowerCase(); draw(); }, `Procurar em ${title.toLowerCase()}`);
  const draw = () => {
    const p = pols(S.draft).find((x) => x.id === policy), hit = p[key].filter((d) => d.includes(q)), show = all ? hit : hit.slice(0, 60);
    add.hidden = !canEdit(); filter.hidden = p[key].length < 12;
    mount(list, show.length ? h("ul.chips", show.map((d) => h("li.chip", h("span", d), canEdit() ? iconBtn("x", `Tirar ${d}`, () => setPol(policy, (x) => { x[key] = x[key].filter((y) => y !== d); }), { k: key + d }) : " "))) : h("p.muted", q ? "Nenhum domínio combina." : tone === "bad" ? "Nenhum site bloqueado por nome nesta política." : "Nenhuma exceção nesta política."),
      hit.length > show.length && btn(`Mostrar todos os ${num(hit.length)}`, () => { all = true; draw(); }, { kind: "ghost sm" }));
  };
  mount(box, add, err, filter, list);
  return { el: panel(title, box, { sub: tone === "bad" ? "Vale para o domínio e todos os subdomínios." : "Vence qualquer bloqueio, inclusive o das listas.", actions: [btn("Editar como texto", () => bulk(title, key), { kind: "ghost sm" })] }), draw };
}
const bulk = (title, key) => canEdit() ? sheet(title, [{ k: "v", label: "Domínios", type: "list", rows: 18, map: toDomain, check: V.domain, help: "Um por linha. Endereços completos são reduzidos ao domínio." }], { v: pols(S.draft).find((p) => p.id === policy)[key] }, ({ v }) => edit((c) => { pols(c).find((p) => p.id === policy)[key] = v; })) : toast("Seu usuário só pode consultar.", "warn");

function sites(body, ctx, acts) {
  if (ctx.params[1] && pols(S.draft).some((p) => p.id === ctx.params[1])) policy = ctx.params[1];
  if (!pols(S.draft).some((p) => p.id === policy)) policy = "default";
  const block = domainPanel("Sites bloqueados", "blocked_domains", "bad"), allow = domainPanel("Sites sempre liberados", "allowed_domains", "good"), svc = h("div"), warn = h("div"), result = h("div", { "aria-live": "polite" });
  let services = null;
  const check = h("form.stack.tight", { onsubmit: async (e) => {
    e.preventDefault(); const [d, c] = check.querySelectorAll("input"), name = toDomain(d.value);
    if (!isDomain(name) || !name) return mount(result, note("bad", "Informe um domínio, como exemplo.com.br."));
    if (c.value.trim() && V.ip(c.value.trim())) return mount(result, note("bad", V.ip(c.value.trim())));
    await load(result, () => api("dns/check" + qs({ domain: name, client: c.value.trim() })), (r) => note(r.status === "blocked" ? "warn" : "", h("strong", `${name} está ${r.status === "blocked" ? "bloqueado" : "liberado"}`), h("p", `${r.reason}. Política: ${pols(S.base).find((p) => p.id === r.policy)?.name || r.policy}.`)), ctx.signal);
  } }, h("div.inline", h("input.input", { placeholder: "exemplo.com.br", "aria-label": "Domínio para testar" }), h("input.input", { placeholder: "IP (opcional)", "aria-label": "IP do computador, opcional" })), h("div", btn("Testar", () => check.requestSubmit(), { ic: "search" })), result);
  const draw = () => {
    const p = pols(S.draft).find((x) => x.id === policy), ro = !canEdit();
    mount(acts, h("label.row", "Política", h("select", { "data-k": "pol", style: { width: "auto" }, onchange: (e) => { policy = e.target.value; draw(); } }, pols(S.draft).map((x) => h("option", { value: x.id, selected: x.id === policy }, x.name)))));
    mount(warn, !S.draft.dns.enabled ? note("warn", "O servidor DNS está desligado, então nada desta tela tem efeito. ", h("a", { href: "#/sites/servidor" }, "Ligar o DNS")) : !p.filtering && note("warn", `O filtro está desligado na política ${p.name}. `, h("a", { href: "#/sites/politicas" }, "Ver políticas")));
    block.draw(); allow.draw();
    if (services) mount(svc, services.length ? Object.entries(Object.groupBy(services, (s) => s.category)).map(([cat, items]) => h("fieldset.field", { style: { marginBottom: "14px" }, disabled: ro }, h("legend", cat), h("div.checks", items.map((s) => h("label", h("input", { type: "checkbox", "data-k": "svc" + s.id, checked: p.blocked_services.includes(s.id), onchange: (e) => setPol(policy, (x) => { x.blocked_services = e.target.checked ? [...x.blocked_services, s.id] : x.blocked_services.filter((y) => y !== s.id); }) }), s.name))))) : empty("Nenhum serviço no catálogo"),
      h("div.switchline", h("div", h("strong", "Busca segura"), h("span.help.muted.small", "Esconde resultados adultos no Google, Bing, DuckDuckGo e YouTube.")), toggle("Busca segura", p.safe_search, (on) => setPol(policy, (x) => { x.safe_search = on; }), { disabled: ro })));
  };
  mount(body, warn, h("div.cols", h("div.stack", block.el, allow.el), h("div.stack", panel("Bloquear serviços inteiros", svc, { sub: "Marque para bloquear todos os domínios do serviço." }), panel("Testar um site", check, { sub: "Mostra o que acontece hoje, sem as alterações pendentes." }))));
  ctx.draw(draw);
  load(svc, () => api("dns/services"), (r) => { services = r; queueMicrotask(draw); return ""; }, ctx.signal);
}

// ---------- policies ----------
function policyForm(x) {
  const v = structuredClone(x || { name: "", clients: [], filtering: true, blocklists: lists(S.draft).map((l) => l.id), safe_search: false }), def = x?.id === "default";
  v.sched = !!v.schedule; v.schedule ??= { days: [0, 1, 2, 3, 4], start: "08:00", end: "18:00" };
  sheet(x ? `Política ${x.name}` : "Nova política", [
    { k: "name", label: "Nome", req: true, len: 60, ph: "Ex.: Recepção" },
    ...(def ? [] : [{ k: "clients", label: "Computadores", type: "list", req: true, check: V.net, ph: "192.168.0.20\n192.168.0.64/27", help: "IPs ou redes. O mais específico vence." }]),
    { k: "filtering", label: "Filtrar sites", type: "switch", help: "Desligado, este grupo acessa tudo." },
    { k: "blocklists", label: "Listas de bloqueio", type: "checks", opts: lists(S.draft).map((l) => [l.id, l.name]), if: (o) => o.filtering }, { k: "safe_search", label: "Busca segura", type: "switch", if: (o) => o.filtering },
    { k: "sched", label: "Filtrar só em certos horários", type: "switch", if: (o) => o.filtering, off: false }, { k: "schedule.days", label: "Dias", type: "checks", req: true, opts: DAYS.map((d, i) => [i, d]), if: (o) => o.filtering && o.sched },
    { k: "schedule.start", label: "Das", type: "time", req: true, if: (o) => o.filtering && o.sched }, { k: "schedule.end", label: "Até", type: "time", req: true, if: (o) => o.filtering && o.sched },
  ], v, (o) => edit((c) => { const { sched, ...p } = o; if (!sched) p.schedule = null; saveItem(pols(c), { enabled: true, ...x, ...p, id: x?.id || newId("p") }); }));
}
function policies(body, ctx) {
  ctx.draw(() => mount(body, panel("Políticas", table([
    { label: "Política", full: true, cell: (p) => [h("a", { href: `#/sites//${p.id}` }, h("strong", p.name)), h("span.sub", p.id === "default" ? "Vale para quem não está em outro grupo" : p.clients.join(", "))] },
    { label: "Filtro", cell: (p) => [p.filtering ? tag("Ligado", "good") : tag("Desligado", "warn"), p.schedule && h("span.sub", `${p.schedule.start} às ${p.schedule.end}`)] }, { label: "Listas", cell: (p) => p.blocklists.map((id) => lists(S.draft).find((l) => l.id === id)?.name).join(", ") || "Nenhuma" },
    { label: "Sites próprios", cell: (p) => [`${num(p.blocked_domains.length)} bloqueados`, h("span.sub", plural(p.allowed_domains.length, "liberado", "liberados"))] }, { label: "Serviços", cell: (p) => (p.blocked_services.length ? plural(p.blocked_services.length, "bloqueado", "bloqueados") : "Nenhum") },
    { label: "", cls: "act", cell: (p) => (p.id === "default" ? canEdit() && iconBtn("edit", "Editar a política Todos", () => policyForm(p), { k: "e" + p.id }) : actions(p.name, pols, p, policyForm)) },
  ], pols(S.draft)), { flush: true, sub: "Regras diferentes para a diretoria, a recepção ou os visitantes.", actions: [addBtn("Nova política", () => policyForm())] })));
}

// ---------- lists ----------
const listForm = (x) => sheet(x ? "Editar lista" : "Adicionar lista", [{ k: "name", label: "Nome", req: true, len: 80 }, { k: "url", label: "Endereço da lista", req: true, len: 500, ph: "https://exemplo.org/lista.txt", check: (v) => (/^https?:\/\/[^\s'"\\]+$/.test(v) ? null : "Use um endereço que comece com https://.") },
  ...(x ? [] : [{ k: "use", label: "Usar em", type: "checks", opts: pols(S.draft).map((p) => [p.id, p.name]) }])], x || { use: ["default"] }, ({ use, ...v }) => edit((c) => { const id = x?.id || newId("l"); saveItem(lists(c), { enabled: true, description: "", ...x, ...v, id }); for (const p of pols(c)) if (use?.includes(p.id)) p.blocklists.push(id); }));
async function removeList(l) {
  if (await ask("Remover lista", `“${l.name}” deixa de ser usada em todas as políticas.`, "Remover")) tryEdit((c) => { c.dns.blocklists = lists(c).filter((x) => x.id !== l.id); for (const p of pols(c)) p.blocklists = p.blocklists.filter((x) => x !== l.id); }).catch(() => {});
}
function blocklists(body, ctx) {
  let info = null, error = null;
  const get = async () => { try { info = Object.fromEntries((await api("dns/lists")).map((l) => [l.id, l])); error = null; } catch (e) { error = e; } if (!ctx.signal.aborted) draw(); };
  const draw = () => mount(body, error && note("bad", `Não foi possível ver a situação das listas. ${error.message} `, btn("Tentar de novo", get, { kind: "sm" })), panel("Listas de bloqueio", table([
    { label: "", cls: "keep", cell: (l) => onOff(l.name, lists, l) }, { label: "Lista", full: true, cell: (l) => [h("strong", l.name), h("span.sub.break", l.url)] },
    { label: "Domínios", cls: "r", cell: (l) => (info?.[l.id] ? num(info[l.id].entries) : info || error ? "–" : "…") }, { label: "Atualizada", cell: (l) => { const i = info?.[l.id]; return !i ? h("span.muted", "após aplicar") : i.error ? [tag("Falhou", "bad"), h("span.sub", i.error)] : dateTime(i.updated); } },
    { label: "", cls: "act", cell: (l) => canEdit() && [iconBtn("edit", `Editar ${l.name}`, () => listForm(l), { k: "e" + l.id }), iconBtn("trash", `Remover ${l.name}`, () => removeList(l), { k: "x" + l.id })] },
  ], lists(S.draft), { rowProps: (l) => ({ class: l.enabled ? null : "off" }), empty: empty("Nenhuma lista cadastrada", "Listas trazem milhares de domínios de golpes, vírus e anúncios, mantidas por terceiros e atualizadas sozinhas.", addBtn("Adicionar lista", () => listForm())) }),
  { flush: true, sub: `Atualizadas a cada ${S.draft.dns.list_update_hours} horas. Se um download falhar, a última cópia boa continua valendo.`, actions: [S.session.role === "admin" && lists(S.draft).length > 0 && btn("Atualizar agora", (e) => busy(e.currentTarget, async () => { await api("dns/lists/update", {}); toast("Atualização iniciada."); setTimeout(get, 3000); }), { ic: "refresh", kind: "sm", k: "upd" }), addBtn("Adicionar lista", () => listForm(), "primary sm")] }));
  ctx.draw(draw); get();
}

// ---------- local names ----------
const recForm = (x) => sheet(x ? "Editar nome" : "Novo nome local", [{ k: "name", label: "Nome", req: true, map: domainOf, check: V.domain, ph: "servidor.lan" }, { k: "type", label: "Aponta para", type: "seg", opts: [["A", "IPv4"], ["AAAA", "IPv6"], ["CNAME", "Outro nome"]] },
  { k: "value", label: "Destino", req: true, check: (v, o) => (o.type === "CNAME" ? V.domain(v) : o.type === "A" ? V.ip4(v) : V.ip(v)), ph: "192.168.0.10" }, { k: "wildcard", label: "Valer também para todos os subdomínios", type: "switch" }], x || { type: "A" }, (v) => edit((c) => saveItem(recs(c), { enabled: true, ...x, ...v, id: x?.id || newId("n") })));
const zoneForm = (x) => sheet(x ? "Editar encaminhamento" : "Encaminhar um domínio", [{ k: "domain", label: "Domínio", req: true, map: domainOf, check: V.domain, ph: "empresa.local" }, { k: "servers", label: "Servidores que respondem por ele", type: "list", rows: 2, req: true, check: V.ip, ph: "10.20.0.5" }], x || {}, (v) => edit((c) => saveItem(zones(c), { enabled: true, ...x, ...v, id: x?.id || newId("z") })));
function names(body, ctx) {
  const off = (x) => ({ class: x.enabled ? null : "off" });
  ctx.draw(() => mount(body, panel("Nomes locais", table([{ label: "", cls: "keep", cell: (r) => onOff(r.name, recs, r) }, { label: "Nome", cell: (r) => h("strong.break", r.wildcard ? `*.${r.name}` : r.name) }, { label: "Destino", cell: (r) => r.value }, { label: "Tipo", cell: (r) => r.type }, { label: "", cls: "act", cell: (r) => actions(r.name, recs, r, recForm) }], recs(S.draft),
    { rowProps: off, empty: empty("Nenhum nome local", "Dê nomes aos servidores e impressoras, para ninguém precisar decorar IPs.", addBtn("Novo nome", () => recForm())) }), { flush: true, sub: "Só existem dentro da rede.", actions: [addBtn("Novo nome", () => recForm(), "primary sm")] }),
  panel("Domínios encaminhados", table([{ label: "", cls: "keep", cell: (r) => onOff(r.domain, zones, r) }, { label: "Domínio", cell: (r) => h("strong", r.domain) }, { label: "Servidores", cell: (r) => r.servers.join(", ") }, { label: "", cls: "act", cell: (r) => actions(r.domain, zones, r, zoneForm) }], zones(S.draft),
    { rowProps: off, empty: h("p.muted", { style: { padding: "0 18px 18px" } }, "Nenhum. Use quando um domínio interno é respondido por outro servidor, como o Active Directory.") }), { flush: true, sub: "Perguntas sobre estes domínios vão para servidores específicos.", actions: [addBtn("Encaminhar", () => zoneForm(), "sm")] })));
}

// ---------- server ----------
export function settings(title, sub, fields, get, put) {
  const f = form(fields, get());
  const ok = h("button.btn.primary", { type: "submit" }, "Guardar alteração"); f.el.style.display = ""; f.el.classList.add("stack", "settings");
  if (canEdit()) f.el.append(h("div", ok)); else f.el.querySelectorAll("input,select,textarea").forEach((i) => (i.disabled = true));
  f.el.addEventListener("submit", async (e) => { e.preventDefault(); const v = f.read(); if (!v || ok.disabled) return; ok.disabled = true; try { await edit((c) => put(c, v)); } catch (x) { f.fail(x); } finally { ok.disabled = false; } });
  return panel(title, f.el, { sub });
}
function server(body, ctx) {
  const keys = ["enabled", "upstream_mode", "upstreams", "dnssec", "force_dns", "block_encrypted_dns", "block_mode", "log_queries", "anonymize_clients", "list_update_hours", "extra_clients", "serve_dot", "serve_doh"];
  ctx.draw(() => mount(body, settings("Servidor DNS", null, [
    { k: "enabled", label: "Responder às consultas da rede", type: "switch" },
    { k: "upstream_mode", label: "Como descobrir os endereços", type: "seg", opts: [["forward_tls", "Servidores com criptografia"], ["forward", "Servidores comuns"], ["recursive", "Direto na raiz"]] },
    { k: "upstreams", label: "Servidores", type: "list", rows: 3, if: (v) => v.upstream_mode !== "recursive", ph: "1.1.1.1@853#cloudflare-dns.com", help: "Com criptografia: ip@853#nome. Comuns: apenas o IP.", check: (a) => { const b = a.find((u) => V.ip(u.split(/[@#]/)[0])); return b ? `“${b}” precisa começar com um IP.` : null; } },
    { k: "force_dns", label: "Impedir o uso de outro DNS", type: "switch", help: "Computadores configurados com outro servidor são respondidos pelo ARGOS mesmo assim." },
    { k: "block_encrypted_dns", label: "Bloquear DNS criptografado de terceiros", type: "switch", help: "Navegadores usam isso para escapar do filtro." },
    { k: "dnssec", label: "Conferir assinaturas (DNSSEC)", type: "switch", help: "Recusa respostas falsificadas." }, { k: "log_queries", label: "Registrar as consultas", type: "switch", help: "Necessário para ver em Registros quem acessou o quê." },
    { k: "anonymize_clients", label: "Não guardar qual computador consultou", type: "switch", if: (v) => v.log_queries },
    { k: "block_mode", label: "Resposta para site bloqueado", type: "seg", opts: [["nxdomain", "Site não existe"], ["zero", "Endereço vazio"]], more: true }, { k: "list_update_hours", label: "Atualizar as listas a cada (horas)", type: "number", min: 1, max: 720, req: true, more: true },
    { k: "extra_clients", label: "Outras redes que podem consultar", type: "list", rows: 2, check: V.net, more: true }, { k: "serve_dot", label: "Aceitar consultas por DNS sobre TLS", type: "switch", more: true }, { k: "serve_doh", label: "Aceitar consultas por DNS sobre HTTPS", type: "switch", more: true },
  ], () => S.draft.dns, (c, v) => { for (const k of keys) if (k in v) c.dns[k] = v[k]; })));
}
