// S06
import { h, mount, head, table, tag, tabs, sheet, empty, panel, form, btn, iconBtn, search, seg, toggle, note, load, busy, toast, ask } from "../ui.js";
import { api, qs } from "../api.js";
import { S, edit, typed, canEdit, newId, saveItem } from "../state.js";
import { actions, addBtn, onOff, tryEdit } from "../crud.js";
import { pauseButton } from "../pause.js";
import { V, hours, domainOf, isDomain, dateTime, plural, num } from "../format.js";

const lists = (c) => c.dns.blocklists, recs = (c) => c.dns.records, zones = (c) => c.dns.forward_zones, pols = (c) => c.dns.policies;
const DAYS = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"];
const TABS = [["#/sites", "Bloquear e liberar"], ["#/sites/cartorio", "Perfil de cartório"], ["#/sites/politicas", "Políticas por grupo"], ["#/sites/listas", "Listas"], ["#/sites/nomes", "Nomes locais"], ["#/sites/servidor", "Servidor DNS"]];
const toDomain = (v) => domainOf(v).replace(/^\*\./, "");
const names = (g) => Object.keys(g.domains);
/** Broad groups are safe only while everything else is closed: leaving "deny" takes them out. Throws when the catalogue cannot be read. */
const broad = async (p) => (p.allowed_domains.length ? (await api("dns/profile")).allow.filter((g) => g.strict_only).flatMap(names) : []);
const leaving = (old, mode) => old?.default_action === "deny" && mode === "allow";
/** Why a query was answered like that, for people. */
const REASON = { rebind: "Endereço interno em nome de fora", record: "Nome local", allowed: "Liberado na política", safe_search: "Busca segura", rule: "Bloqueado por nome na política", pattern: "Bloqueado por expressão na política", danger: "Domínio de perigo", encrypted_dns: "DNS criptografado de terceiros", not_allowed: "Fora dos sites liberados", servfail: "O servidor de fora não conseguiu responder", refused: "O servidor de fora recusou a consulta" };
export function dnsReason({ reason = "" }) {
  const [kind, id] = reason.split(":");
  return kind === "list" ? `Lista: ${lists(S.base).find((l) => l.id === id)?.name || id}` : kind === "service" ? `Serviço bloqueado: ${id}` : REASON[reason] || reason;
}
const setPol = (id, fn) => tryEdit((c) => fn(pols(c).find((p) => p.id === id))).catch(() => {});

export default function (root, ctx) {
  const tab = ctx.params[0] || "", body = h("div.stack"), acts = h("div.row");
  mount(root, head("Sites e DNS", "O ARGOS responde às consultas de nomes da rede e decide quais sites abrem.", pauseButton(ctx.signal), acts), tabs(TABS, "#/sites" + (tab && "/" + tab), "Partes desta tela"), body);
  ({ "": sites, cartorio: profile, politicas: policies, listas: blocklists, nomes: localNames, servidor: server }[tab] || sites)(body, ctx, acts);
}

// ---------- block and allow ----------
let policy = "default";
const pickPolicy = (draw) => h("label.row", "Política", h("select", { "data-k": "pol", style: { width: "auto" }, onchange: (e) => { policy = e.target.value; draw(); } }, pols(S.draft).map((x) => h("option", { value: x.id, selected: x.id === policy }, x.name))));
function domainPanel(title, key, tone, sub) {
  const at = (c) => (key === "danger_domains" ? c.dns : pols(c).find((x) => x.id === policy)), change = (fn) => tryEdit((c) => fn(at(c))).catch(() => {});
  let q = "", all = false; const list = h("div"), box = h("div.stack.tight");
  const input = h("input.input", { placeholder: "exemplo.com.br", "aria-label": `${title}: domínio`, spellcheck: "false", autocapitalize: "off" }), err = h("p.err.small.bad", { hidden: true, role: "alert" });
  const add = h("form.inline", { onsubmit: async (e) => {
    e.preventDefault(); const ds = [...new Set(input.value.split(/[\s,;]+/).filter(Boolean).map(toDomain))], bad = ds.find((d) => !isDomain(d) || !d.includes("."));
    err.hidden = !bad; err.textContent = bad ? `“${bad}” não é um domínio válido. Use algo como exemplo.com.br.` : "";
    if (bad || !ds.length) return input.focus();
    await change((p) => { const other = { blocked_domains: "allowed_domains", allowed_domains: "blocked_domains" }[key]; p[key] = [...new Set([...ds, ...p[key]])]; if (other) p[other] = p[other].filter((d) => !ds.includes(d)); });
    input.value = ""; input.focus();
  } }, input, h("button.btn" + (tone === "bad" ? ".danger" : ".primary"), { type: "submit" }, tone === "bad" ? "Bloquear" : "Liberar"));
  const filter = search("", (v) => { q = v.toLowerCase(); draw(); }, `Procurar em ${title.toLowerCase()}`);
  const draw = () => {
    const p = at(S.draft), hit = p[key].filter((d) => d.includes(q)), show = all ? hit : hit.slice(0, 60);
    add.hidden = !canEdit(); filter.hidden = p[key].length < 12;
    mount(list, show.length ? h("ul.chips", show.map((d) => h("li.chip", h("span", d), canEdit() ? iconBtn("x", `Tirar ${d}`, () => change((x) => { x[key] = x[key].filter((y) => y !== d); }), { k: key + d }) : " "))) : h("p.muted", q ? "Nenhum domínio combina." : key === "allowed_domains" ? "Nenhum site liberado nesta política." : key === "danger_domains" ? "Nenhum domínio de perigo cadastrado." : "Nenhum site bloqueado por nome nesta política."),
      hit.length > show.length && btn(`Mostrar todos os ${num(hit.length)}`, () => { all = true; draw(); }, { kind: "ghost sm" }));
  };
  mount(box, add, err, filter, list);
  return { el: panel(title, box, { sub, actions: [canEdit() && btn("Editar como texto", () => bulk(title, key, at), { kind: "ghost sm" })] }), draw };
}
const bulk = (title, key, at) => canEdit() ? sheet(title, [{ k: "v", label: "Domínios", type: "list", rows: 18, map: toDomain, check: V.domain, help: "Um por linha. Endereços completos são reduzidos ao domínio." }], { v: at(S.draft)[key] }, ({ v }) => edit((c) => { at(c)[key] = v; })) : toast("Seu usuário só pode consultar.", "warn");

function sites(body, ctx, acts) {
  if (ctx.params[1] && pols(S.draft).some((p) => p.id === ctx.params[1])) policy = ctx.params[1];
  if (!pols(S.draft).some((p) => p.id === policy)) policy = "default";
  const block = domainPanel("Sites bloqueados", "blocked_domains", "bad", "Vale para o domínio e todos os subdomínios."), allow = domainPanel("Sites liberados", "allowed_domains", "good", "Vencem os bloqueios e as listas comuns. Só os domínios de perigo passam na frente."), danger = domainPanel("Domínios de perigo", "danger_domains", "bad", "Golpes e vírus. Ficam bloqueados em todas as políticas com filtro, mesmo dentro de um site liberado."), mode = h("div"), svc = h("div"), warn = h("div"), result = h("div", { "aria-live": "polite" });
  let services = null;
  const check = h("form.stack.tight", { onsubmit: async (e) => {
    e.preventDefault(); const [d, c] = check.querySelectorAll("input"), name = toDomain(d.value);
    if (!isDomain(name) || !name) return mount(result, note("bad", "Informe um domínio, como exemplo.com.br."));
    if (c.value.trim() && V.ip(c.value.trim())) return mount(result, note("bad", V.ip(c.value.trim())));
    await load(result, () => api("dns/check" + qs({ domain: name, client: c.value.trim() })), (r) => note(r.status === "blocked" ? "warn" : "", h("strong", `${name} está ${r.status === "blocked" ? "bloqueado" : "liberado"}`), h("p", `${dnsReason(r) || "Nenhum bloqueio se aplica"}. Política: ${pols(S.base).find((p) => p.id === r.policy)?.name || r.policy}.`)), ctx.signal);
  } }, h("div.inline", h("input.input", { placeholder: "exemplo.com.br", "aria-label": "Domínio para testar" }), h("input.input", { placeholder: "IP (opcional)", "aria-label": "IP do computador, opcional" })), h("div.row", btn("Testar", () => check.requestSubmit(), { ic: "search" }), S.session.role === "admin" && btn("Limpar da memória", (e) => forget(e.currentTarget), { kind: "ghost", k: "forget" })), result);
  const forget = (el) => { const name = toDomain(check.querySelector("input").value); if (!isDomain(name) || !name) return mount(result, note("bad", "Informe um domínio, como exemplo.com.br.")); return busy(el, async () => { await api("dns/forget", { domain: name }); mount(result, note("", `O ARGOS esqueceu as respostas de ${name} e dos subdomínios. A próxima consulta busca de novo.`)); }); };
  const setMode = async (to) => {
    const p = pols(S.draft).find((x) => x.id === policy); let off = [];
    const ok = await ask(to === "deny" ? "Bloquear tudo, menos o liberado" : "Liberar tudo, menos o bloqueado", to === "deny" ? `Em ${p.name}, só vão abrir os sites liberados, que hoje são ${num(p.allowed_domains.length)}. Depois da troca, confira o Perfil de cartório: ele libera de uma vez o que o trabalho precisa.` : `Em ${p.name}, vai abrir todo site que não estiver bloqueado. As liberações amplas do perfil, como Google e Microsoft, saem da lista porque neste modo não são necessárias.`, "Trocar o modo", { danger: false });
    try { if (ok) { if (leaving(p, to)) off = await broad(p); await tryEdit((c) => { const x = pols(c).find((y) => y.id === p.id); x.default_action = to; x.allowed_domains = x.allowed_domains.filter((d) => !off.includes(d)); }); return; } } catch (e) { if (!e.errors) toast(e.message, "bad"); }
    draw();
  };
  const draw = () => {
    const p = pols(S.draft).find((x) => x.id === policy), ro = !canEdit();
    mount(acts, pickPolicy(draw));
    mount(warn, !S.draft.dns.enabled ? note("warn", "O servidor DNS está desligado, então nada desta tela tem efeito. ", h("a", { href: "#/sites/servidor" }, "Ligar o DNS")) : null);
    const deny = p.default_action === "deny";
    mount(mode, panel(`Como o grupo ${p.name} navega`, p.filtering ? h("div.stack", h("fieldset.field", { disabled: ro }, seg([["deny", "Bloquear tudo, menos o liberado"], ["allow", "Liberar tudo, menos o bloqueado"]], p.default_action, setMode, "Modo da política")),
      h("ol.order", [["Perigo", "sempre bloqueado"], ["Liberados", "abrem"], ...(deny ? [] : [["Bloqueios", "sites, serviços e listas"]]), ["Todo o resto", deny ? "fica bloqueado" : "abre"]].map(([t, x]) => h("li", h("strong", t), h("span", x)))),
      h("p.muted.small", "A primeira linha que combina decide. ", deny && h("span", "Faltou abrir algum site do trabalho? Veja o ", h("a", { href: "#/sites/cartorio" }, "Perfil de cartório"), "."))) : h("p", "Este grupo é isento: acessa todos os sites, sem filtro."), { actions: [!ro && btn("Ajustar grupo", () => policyForm(p), { ic: "edit", kind: "sm", k: "adj" })] }));
    block.el.hidden = deny;
    block.draw(); allow.draw(); danger.draw();
    if (services) mount(svc, deny ? h("p.muted", { style: { marginBottom: "14px" } }, "Neste modo, todo serviço que não está liberado já fica bloqueado.") : services.length ? Object.entries(Object.groupBy(services, (s) => s.category)).map(([cat, items]) => h("fieldset.field", { style: { marginBottom: "14px" }, disabled: ro }, h("legend", cat), h("div.checks", items.map((s) => h("label", h("input", { type: "checkbox", "data-k": "svc" + s.id, checked: p.blocked_services.includes(s.id), onchange: (e) => setPol(policy, (x) => { x.blocked_services = e.target.checked ? [...x.blocked_services, s.id] : x.blocked_services.filter((y) => y !== s.id); }) }), s.name))))) : empty("Nenhum serviço no catálogo"),
      h("div.switchline", h("div", h("strong", "Busca segura"), h("span.help.muted.small", "Esconde resultados adultos no Google, Bing, DuckDuckGo e YouTube.")), toggle("Busca segura", p.safe_search, (on) => setPol(policy, (x) => { x.safe_search = on; }), { disabled: ro })));
  };
  mount(body, warn, mode, h("div.cols", h("div.stack", allow.el, block.el, danger.el), h("div.stack", panel("Bloquear serviços inteiros", svc, { sub: "Marque para bloquear todos os domínios do serviço." }), panel("Testar um site", check, { sub: "Mostra o que acontece hoje, sem as alterações pendentes." }))));
  ctx.draw(draw);
  load(svc, () => api("dns/services"), (r) => { services = r; queueMicrotask(draw); return ""; }, ctx.signal);
}

// ---------- notary office profile ----------
// The catalogue comes from the server; what is on lives only in the policy's allowed_domains.
const LEVEL = { required: ["Obrigatório", "info"], optional: ["Opcional", ""], depends: ["Depende do estado", "", "globe"] };
function profile(body, ctx, acts) {
  if (!pols(S.draft).some((p) => p.id === policy)) policy = "default";
  let data = null; const box = h("div.stack"), pol = (c = S.draft) => pols(c).find((p) => p.id === policy), fits = (g) => !g.strict_only || pol().default_action === "deny";
  const put = (p, on, off = []) => { p.allowed_domains = [...new Set([...on, ...p.allowed_domains.filter((d) => !off.includes(d))])]; p.blocked_domains = p.blocked_domains.filter((d) => !on.includes(d)); };
  const sure = (g, off) => g.level !== "required" || !off.length || ask(`Deixar de liberar ${g.name}`, `Este grupo é obrigatório para o trabalho do cartório. Sem a liberação, uma lista de bloqueio pode impedir o acesso a ${off.slice(0, 3).join(", ")}${off.length > 3 ? ` e mais ${off.length - 3}` : ""}.`, "Deixar de liberar");
  const editGroup = (g) => { const all = names(g), had = all.filter((d) => pol().allowed_domains.includes(d)); sheet(g.name, [{ k: "on", label: "Domínios liberados", type: "checks", opts: all.map((d) => [d, d]), help: "Cada um vale com todos os subdomínios. Para liberar outro site, use Bloquear e liberar." }], { on: had }, async ({ on }) => {
    const off = all.filter((d) => !on.includes(d)); if (!(await sure(g, had.filter((d) => off.includes(d))))) throw new Error("O grupo continua como estava."); await edit((c) => put(pol(c), on, off)); }, { intro: g.note && note("", g.note) }); };
  const blocks = () => {
    const d = S.draft, b = data.block, lans = d.interfaces.filter((i) => ["lan", "opt"].includes(i.role)).map((i) => i.id), out = [];
    if ("force_dns" in b.dns) out.push(["Obrigar a rede a usar este DNS", "Vale para todas as políticas.", d.dns.force_dns, (c, on) => { c.dns.force_dns = on; }]);
    if ("block_encrypted_dns" in b.dns) out.push(["Bloquear DNS criptografado", "Vale para todas as políticas.", d.dns.block_encrypted_dns, (c, on) => { c.dns.block_encrypted_dns = on; }]);
    for (const r of b.rules) out.push([r.description, "Regra do firewall, vale para toda a rede.", d.firewall.rules.some((x) => x.id === r.id && x.enabled), (c, on) => { const old = c.firewall.rules.find((x) => x.id === r.id); if (old) old.enabled = on; else if (on) c.firewall.rules.unshift({ enabled: true, direction: "forward", interfaces: lans, ...r }); }]);
    for (const [ids, extra] of [[b.blocklists, false], [b.suggested?.blocklists || [], true]]) for (const id of ids) { const l = lists(d).find((x) => x.id === id); if (l) out.push([`Lista ${l.name}`, l.enabled ? "Nesta política." : "A lista está desligada em Listas de bloqueio.", l.enabled && pol().blocklists.includes(id), (c, on) => { const p = pol(c); p.blocklists = p.blocklists.filter((x) => x !== id); if (on) { p.blocklists.push(id); lists(c).find((x) => x.id === id).enabled = true; } }, extra]); }
    return out;
  };
  const restore = async () => { if (await ask("Restaurar o perfil", "Os grupos e bloqueios que vêm ligados de fábrica voltam a ficar ligados nesta política. Nada do que você acrescentou é apagado.", "Restaurar", { danger: false })) tryEdit((c) => { const on = blocks().filter((x) => !x[4] && !x[2]); put(pol(c), data.allow.filter((g) => g.default && fits(g)).flatMap(names)); for (const x of on) x[3](c, true); }).catch(() => {}); };
  const draw = () => {
    if (!data) return; const ro = !canEdit(), allowed = new Set(pol().allowed_domains), count = (g) => names(g).filter((d) => allowed.has(d)).length;
    mount(acts, pickPolicy(draw), !ro && btn("Restaurar perfil", restore, { ic: "undo", k: "restore" }));
    const flip = (g) => async (on, el) => { const ds = names(g); if (!on && !(await sure(g, ds.filter((d) => allowed.has(d))))) return void (el.checked = true); tryEdit((c) => put(pol(c), on ? ds : [], on ? [] : ds)).catch(() => { el.checked = !on; }); };
    const shown = (g) => h("span.break", names(g).slice(0, 4).join(", "), names(g).length > 4 && ` e mais ${names(g).length - 4}`);
    const cols = [{ label: "Grupo", full: true, cell: (g) => [h("strong", g.name), g.note && h("span.sub", g.note)] }, { label: "Domínios", full: true, cell: shown }];
    const level = { label: "Uso no cartório", cell: (g) => [tag(...(LEVEL[g.level] || [g.level])), g.states?.length > 0 && h("span.sub", g.states.join(", "))] };
    mount(box, panel("Sites que o cartório precisa", table([{ label: "", cls: "keep", cell: (g) => toggle(`Liberar ${g.name}`, count(g) > 0, flip(g), { disabled: ro, "data-k": "g" + g.id }) }, ...cols, level, { label: "Situação", cell: (g) => { const n = count(g), t = names(g).length; return n === t ? tag("Liberado", "good") : n ? tag(`${n} de ${t} liberados`, "warn") : h("span.muted", "Sem liberação"); } },
      { label: "", cls: "act", cell: (g) => !ro && iconBtn("edit", `Editar ${g.name}`, () => editGroup(g), { k: "eg" + g.id }) }], data.allow.filter(fits), { empty: empty("O perfil não tem grupos") }), { flush: true, sub: pol().default_action === "deny" ? "Nesta política só abre o que está liberado. Desligar um grupo fecha os sites dele." : "Ligado, o grupo vence as listas de bloqueio comuns nesta política." }),
    panel("Bloqueios recomendados", blocks().map(([name, sub, on, set, extra]) => h("div.switchline", h("div", h("strong", name), " ", extra && tag("Sugestão"), h("span.help.muted.small", sub)), toggle(name, on, (v, el) => tryEdit((c) => set(c, v)).catch(() => { el.checked = !v; }), { disabled: ro, "data-k": "b" + name }))), { foot: data.block.suggested?.service_categories?.length > 0 && h("span", `Muitos cartórios também bloqueiam ${data.block.suggested.service_categories.join(", ").toLowerCase()}. `, h("a", { href: "#/sites" }, "Escolher serviços")) }),
    data.allow.some((g) => !fits(g)) && panel("Só para o modo restrito", table([...cols, level], data.allow.filter((g) => !fits(g))), { flush: true, sub: "Domínios amplos, onde qualquer pessoa hospeda páginas. Só podem ser ligados em um grupo que bloqueia tudo, menos o liberado." }));
  };
  mount(body, box); ctx.draw(draw);
  load(box, () => api("dns/profile"), (r) => { data = r; queueMicrotask(draw); return ""; }, ctx.signal);
}

// ---------- policies ----------
function policyForm(x) {
  const v = structuredClone(x || { name: "", clients: [], filtering: true, blocklists: lists(S.draft).map((l) => l.id), blocked_patterns: [], safe_search: false, default_action: pols(S.draft).find((p) => p.id === "default").default_action, only_resolved: true, allowed_addresses: [] }), def = x?.id === "default";
  v.sched = !!v.schedule; v.schedule ??= { days: [0, 1, 2, 3, 4], start: "08:00", end: "18:00" };
  sheet(x ? `Política ${x.name}` : "Nova política", [
    { k: "name", label: "Nome", req: true, len: 60, ph: "Ex.: Recepção" },
    ...(def ? [] : [{ k: "clients", label: "Computadores", type: "list", req: true, check: V.who, ph: "192.168.0.20\n192.168.0.64/27\n3c:52:82:10:aa:01", help: "IPs, redes ou MACs. O MAC acompanha o aparelho mesmo quando o IP muda, desde que não haja um roteador entre ele e o ARGOS. Depois do MAC, o mais específico vence." }]),
    { k: "filtering", label: "Filtrar sites", type: "switch", help: "Desligado, o grupo fica isento e acessa tudo. Use para servidores." },
    { k: "default_action", label: "Modo", type: "seg", opts: [["deny", "Bloquear tudo, menos o liberado"], ["allow", "Liberar tudo, menos o bloqueado"]], if: (o) => o.filtering },
    { k: "only_resolved", label: "Barrar o acesso direto por IP", type: "switch", if: (o) => o.filtering && o.default_action === "deny", help: "Impede contornar o bloqueio digitando um IP ou usando um programa que não consulta nomes." },
    { k: "allowed_addresses", label: "IPs liberados", type: "list", rows: 2, check: V.net, ph: "198.51.100.20", if: (o) => o.filtering && o.default_action === "deny" && o.only_resolved, help: "Serviços da internet acessados pelo IP, sem nome." },
    { k: "blocked_patterns", label: "Bloquear por expressão", type: "list", rows: 3, ph: "cassino\n(^|[.-])bets?[0-9]*[.-]", check: (v) => (/^[!-~]{1,200}$/.test(v) ? null : "Use até 200 caracteres, sem espaço nem acento."), if: (o) => o.filtering, help: "Uma por linha. Bloqueia todo site com a palavra ou expressão regular em qualquer parte do nome. Sites liberados continuam abrindo." },
    { k: "blocklists", label: "Listas", type: "checks", opts: lists(S.draft).map((l) => [l.id, l.name]), if: (o) => o.filtering }, { k: "safe_search", label: "Busca segura", type: "switch", if: (o) => o.filtering },
    { k: "sched", label: "Filtrar só em certos horários", type: "switch", if: (o) => o.filtering, off: false }, { k: "schedule.days", label: "Dias", type: "checks", req: true, opts: DAYS.map((d, i) => [i, d]), if: (o) => o.filtering && o.sched },
    { k: "schedule.start", label: "Das", type: "time", req: true, if: (o) => o.filtering && o.sched }, { k: "schedule.end", label: "Até", type: "time", req: true, if: (o) => o.filtering && o.sched },
    { k: "schedule.also", label: "Outros horários no mesmo dia", type: "list", rows: 2, ph: "13:00-18:00", check: V.spans, help: "Um por linha, para pular o almoço, por exemplo.", if: (o) => o.filtering && o.sched },
  ], v, async (o) => { const off = leaving(x, o.default_action) ? await broad(x) : []; await edit((c) => { const { sched, ...p } = o; if (!sched) p.schedule = null; if (off.length) p.allowed_domains = pols(c).find((y) => y.id === x.id).allowed_domains.filter((d) => !off.includes(d)); saveItem(pols(c), { enabled: true, ...x, ...p, id: x?.id || newId("p") }); }); });
}
function policies(body, ctx) {
  ctx.draw(() => mount(body, panel("Políticas", table([
    { label: "Política", full: true, cell: (p) => [h("a", { href: `#/sites//${p.id}` }, h("strong", p.name)), h("span.sub", p.id === "default" ? "Vale para quem não está em outro grupo" : p.clients.join(", "))] },
    { label: "Modo", cell: (p) => [!p.filtering ? tag("Isento", "warn") : p.default_action === "deny" ? tag("Restrito", "good", "shield") : tag("Comum", "info"), p.schedule && h("span.sub", hours(p.schedule))] }, { label: "Listas", cell: (p) => p.blocklists.map((id) => lists(S.draft).find((l) => l.id === id)?.name).join(", ") || "Nenhuma" },
    { label: "Sites próprios", cell: (p) => [`${num(p.blocked_domains.length)} bloqueados`, h("span.sub", plural(p.allowed_domains.length, "liberado", "liberados"), p.blocked_patterns.length > 0 && `, ${plural(p.blocked_patterns.length, "expressão", "expressões")}`)] }, { label: "Serviços", cell: (p) => (p.blocked_services.length ? plural(p.blocked_services.length, "bloqueado", "bloqueados") : "Nenhum") },
    { label: "", cls: "act", cell: (p) => (p.id === "default" ? canEdit() && iconBtn("edit", "Editar a política Todos", () => policyForm(p), { k: "e" + p.id }) : actions(p.name, pols, p, policyForm)) },
  ], pols(S.draft)), { flush: true, sub: "Regras diferentes para a diretoria, a recepção ou os visitantes.", actions: [addBtn("Nova política", () => policyForm())] })));
}

// ---------- lists ----------
const listForm = (x) => sheet(x ? "Editar lista" : "Adicionar lista", [{ k: "name", label: "Nome", req: true, len: 80 }, { k: "url", label: "Endereço da lista", req: true, len: 500, ph: "https://exemplo.org/lista.txt", check: (v) => (/^https?:\/\/[^\s'"\\]+$/.test(v) ? lists(S.draft).filter((l) => l.id !== x?.id && l.url === v).map((l) => `Esta lista já está cadastrada, com o nome ${l.name}.`)[0] : "Use um endereço que comece com https://.") },
  { k: "allows", label: "O que a lista faz", type: "seg", opts: [[false, "Bloqueia sites"], [true, "Libera sites"]], help: "Uma lista que libera vence as listas comuns, mas não o que você bloqueou por nome nem os golpes." },
  { k: "beats_allowed", label: "É uma lista de golpes ou vírus", type: "switch", if: (o) => !o.allows, off: false, help: "Bloqueia mesmo o que uma política liberou." },
  ...(x ? [] : [{ k: "use", label: "Usar em", type: "checks", opts: pols(S.draft).map((p) => [p.id, p.name]) }])], x || { use: ["default"], allows: false }, ({ use, ...v }) => edit((c) => { const id = x?.id || newId("l"); saveItem(lists(c), { enabled: true, description: "", ...x, ...v, id }); for (const p of pols(c)) if (use?.includes(p.id)) p.blocklists.push(id); }));
async function removeList(l) {
  if (await ask("Remover lista", `“${l.name}” deixa de ser usada em todas as políticas.`, "Remover")) tryEdit((c) => { c.dns.blocklists = lists(c).filter((x) => x.id !== l.id); for (const p of pols(c)) p.blocklists = p.blocklists.filter((x) => x !== l.id); }).catch(() => {});
}
function blocklists(body, ctx) {
  let info = null, error = null;
  const get = async () => { try { info = Object.fromEntries((await api("dns/lists")).map((l) => [l.id, l])); error = null; } catch (e) { error = e; } if (!ctx.signal.aborted) draw(); };
  const draw = () => mount(body, error && note("bad", `Não foi possível ver a situação das listas. ${error.message} `, btn("Tentar de novo", get, { kind: "sm" })), panel("Listas de sites", table([
    { label: "", cls: "keep", cell: (l) => onOff(l.name, lists, l) }, { label: "Lista", full: true, cell: (l) => [h("strong", l.name), " ", l.beats_allowed && tag("Perigo", "bad", "block"), l.allows && tag("Libera", "good", "check"), h("span.sub.break", l.url)] },
    { label: "Domínios", cls: "r", cell: (l) => (info?.[l.id] ? [num(info[l.id].entries), info[l.id].unused > 0 && h("span.sub", plural(info[l.id].unused, "linha não usada", "linhas não usadas"))] : info || error ? "–" : "…") }, { label: "Atualizada", cell: (l) => { const i = info?.[l.id]; return !i ? h("span.muted", "após aplicar") : i.error ? [tag("Falhou", "bad"), h("span.sub", i.error)] : dateTime(i.updated); } },
    { label: "", cls: "act", cell: (l) => canEdit() && [iconBtn("edit", `Editar ${l.name}`, () => listForm(l), { k: "e" + l.id }), iconBtn("trash", `Remover ${l.name}`, () => removeList(l), { k: "x" + l.id })] },
  ], lists(S.draft), { rowProps: (l) => ({ class: l.enabled ? null : "off" }), empty: empty("Nenhuma lista cadastrada", "Listas trazem milhares de domínios para bloquear ou liberar, mantidas por terceiros e atualizadas sozinhas.", addBtn("Adicionar lista", () => listForm())) }),
  { flush: true, sub: `Atualizadas a cada ${S.draft.dns.list_update_hours} horas. Se um download falhar, a última cópia boa continua valendo.`, actions: [S.session.role === "admin" && lists(S.draft).length > 0 && btn("Atualizar agora", (e) => busy(e.currentTarget, async () => { await api("dns/lists/update", {}); toast("Atualização iniciada."); setTimeout(get, 3000); }), { ic: "refresh", kind: "sm", k: "upd" }), addBtn("Adicionar lista", () => listForm(), "primary sm")] }));
  ctx.draw(draw); get();
}

// ---------- local names ----------
const recForm = (x) => sheet(x ? "Editar nome" : "Novo nome local", [{ k: "name", label: "Nome", req: true, map: domainOf, check: V.domain, ph: "servidor.lan", help: "Um nome criado aqui passa na frente das listas de bloqueio: se estiver em uma delas, deixa de ser bloqueado." }, { k: "type", label: "Tipo", type: "seg", opts: [["A", "IPv4"], ["AAAA", "IPv6"], ["CNAME", "Outro nome"], ["TXT", "Texto (TXT)"], ["MX", "E-mail (MX)"], ["SRV", "Serviço (SRV)"]], help: "Um nome pode ter mais de um registro." },
  { k: "value", label: "Destino", req: true, if: (o) => o.type !== "TXT", check: (v, o) => (o.type === "A" ? V.ip4(v) : o.type === "AAAA" ? V.ip(v) : v.startsWith("*.") ? "Não use asterisco aqui." : V.domain(v)), ph: "192.168.0.10", help: "Um IP ou, em nome, e-mail e serviço, o nome do servidor. Para um nome dentro de um curinga continuar com o endereço da internet, crie-o como Outro nome apontando para ele mesmo." },
  { k: "text", label: "Texto", req: true, len: 255, if: (o) => o.type === "TXT", check: (v) => (/^[ !#-\[\]-~]{1,255}$/.test(v) ? null : "Use só letras sem acento, números e sinais, sem aspas nem barra invertida.") },
  { k: "port", label: "Porta do serviço", type: "number", min: 1, max: 65535, req: true, if: (o) => o.type === "SRV", off: null },
  { k: "priority", label: "Prioridade", type: "number", min: 0, max: 65535, req: true, if: (o) => ["MX", "SRV"].includes(o.type), off: 10, help: "O menor número é tentado primeiro." }, { k: "weight", label: "Peso", type: "number", min: 0, max: 65535, req: true, if: (o) => o.type === "SRV", off: 0, help: "Divide o uso entre servidores de mesma prioridade." },
  { k: "wildcard", label: "Valer também para todos os subdomínios", type: "switch" },
  { k: "wildnote", type: "note", if: (o) => o.wildcard, label: note("warn", h("strong", "O domínio inteiro responde só por este registro"), h("p", "Se ele tiver um site na internet, o site deixa de abrir na rede.")) }], { type: "A", priority: 10, weight: 0, ...x, text: x?.value }, ({ text, ...v }) => edit((c) => saveItem(recs(c), { enabled: true, ...x, ...v, value: v.type === "TXT" ? text : v.value, id: x?.id || newId("n") })));
const zoneForm = (x) => sheet(x ? "Editar encaminhamento" : "Encaminhar um domínio", [{ k: "domain", label: "Domínio", req: true, map: domainOf, check: V.domain, ph: "empresa.local" }, { k: "servers", label: "Servidores que respondem por ele", type: "list", rows: 2, req: true, check: V.ip, ph: "10.20.0.5" }], x || {}, (v) => edit((c) => saveItem(zones(c), { enabled: true, ...x, ...v, id: x?.id || newId("z") })));
function localNames(body, ctx) {
  const off = (x) => ({ class: x.enabled ? null : "off" });
  ctx.draw(() => mount(body, panel("Nomes locais", table([{ label: "", cls: "keep", cell: (r) => onOff(r.name, recs, r) }, { label: "Nome", cell: (r) => h("strong.break", r.wildcard ? `*.${r.name}` : r.name) }, { label: "Destino", full: true, cell: (r) => [h("span.break", r.type === "SRV" ? `${r.value}, porta ${r.port}` : r.value), ["MX", "SRV"].includes(r.type) && h("span.sub", `prioridade ${r.priority}`)] }, { label: "Tipo", cell: (r) => r.type }, { label: "", cls: "act", cell: (r) => actions(r.name, recs, r, recForm) }], recs(S.draft),
    { rowProps: off, empty: empty("Nenhum nome local", "Dê nomes aos servidores e impressoras, para ninguém precisar decorar IPs.", addBtn("Novo nome", () => recForm())) }), { flush: true, sub: "Só existem dentro da rede.", actions: [addBtn("Novo nome", () => recForm(), "primary sm")] }),
  panel("Domínios encaminhados", table([{ label: "", cls: "keep", cell: (r) => onOff(r.domain, zones, r) }, { label: "Domínio", cell: (r) => h("strong", r.domain) }, { label: "Servidores", cell: (r) => r.servers.join(", ") }, { label: "", cls: "act", cell: (r) => actions(r.domain, zones, r, zoneForm) }], zones(S.draft),
    { rowProps: off, empty: h("p.muted", { style: { padding: "0 18px 18px" } }, "Nenhum. Use quando um domínio interno é respondido por outro servidor, como o Active Directory.") }), { flush: true, sub: "Perguntas sobre estes domínios vão para servidores específicos.", actions: [addBtn("Encaminhar", () => zoneForm(), "sm")] })));
}

// ---------- server ----------
export function settings(title, sub, fields, get, put) {
  const id = location.hash + title, had = typed.get(id), f = form(fields, had?.v || get()), start = had?.start || JSON.stringify(f.raw());
  const keep = () => { const v = f.raw(); JSON.stringify(v) === start ? typed.delete(id) : typed.set(id, { v, start }); }; f.el.addEventListener("input", keep); f.el.addEventListener("change", keep);
  const ok = h("button.btn.primary", { type: "submit" }, "Guardar alteração"); f.el.style.display = ""; f.el.classList.add("stack", "settings");
  if (canEdit()) f.el.append(h("div", ok)); else f.el.querySelectorAll("input,select,textarea").forEach((i) => (i.disabled = true));
  f.el.addEventListener("submit", async (e) => { e.preventDefault(); const v = f.read(); if (!v || ok.disabled) return; ok.disabled = true; const was = typed.get(id); typed.delete(id); try { await edit((c) => put(c, v)); } catch (x) { if (was) typed.set(id, was); f.fail(x); } finally { ok.disabled = false; } });
  return panel(title, f.el, { sub });
}
function server(body, ctx) {
  const keys = ["enabled", "upstream_mode", "upstreams", "dnssec", "force_dns", "block_encrypted_dns", "block_mode", "log_queries", "anonymize_clients", "list_update_hours", "extra_clients", "serve_dot", "serve_doh", "rate_limit", "rate_limit_exempt"];
  ctx.draw(() => mount(body, settings("Servidor DNS", null, [
    { k: "enabled", label: "Responder às consultas da rede", type: "switch" },
    { k: "upstream_mode", label: "Como descobrir os endereços", type: "seg", opts: [["forward_tls", "Servidores com criptografia (padrão)"], ["forward_https", "Criptografia pela porta 443"], ["forward", "Servidores comuns"], ["recursive", "Direto na raiz"]] },
    { k: "recursive_note", type: "note", if: (v) => v.upstream_mode === "recursive", label: note("warn", "Este modo consulta a internet diretamente e precisa da porta 53 TCP liberada pelo provedor. Se ela estiver bloqueada, os sites param de abrir. Na dúvida, use o modo padrão.") },
    { k: "https_note", type: "note", if: (v) => v.upstream_mode === "forward_https" && !S.draft.packages.includes("doh"), label: note("warn", "Instale antes o pacote DNS por HTTPS, na tela Pacotes. Este modo serve para links que bloqueiam a porta 853.") },
    { k: "upstreams", label: "Servidores", type: "list", rows: 3, if: (v) => v.upstream_mode !== "recursive", ph: "1.1.1.1@853#cloudflare-dns.com", help: "Com criptografia: ip@853#nome. Pela porta 443: ip#nome/caminho, e sem caminho vale /dns-query. Comuns: apenas o IP.", check: (a) => { const b = a.find((u) => V.ip(u.split(/[@#]/)[0])); return b ? `“${b}” precisa começar com um IP.` : null; } },
    { k: "force_dns", label: "Impedir o uso de outro DNS", type: "switch", help: "Computadores configurados com outro servidor são respondidos pelo ARGOS mesmo assim." },
    { k: "block_encrypted_dns", label: "Bloquear DNS criptografado de terceiros", type: "switch", help: "Navegadores usam isso para escapar do filtro." },
    { k: "dnssec", label: "Conferir assinaturas (DNSSEC)", type: "switch", help: "Recusa respostas falsificadas." }, { k: "log_queries", label: "Registrar as consultas", type: "switch", help: "Necessário para ver em Registros quem acessou o quê." },
    { k: "anonymize_clients", label: "Não guardar qual computador consultou", type: "switch", if: (v) => v.log_queries },
    { k: "block_mode", label: "Resposta para site bloqueado", type: "seg", opts: [["nxdomain", "Site não existe"], ["zero", "Endereço vazio"]], more: true }, { k: "list_update_hours", label: "Atualizar as listas a cada (horas)", type: "number", min: 1, max: 720, req: true, more: true },
    { k: "rate_limit", label: "Consultas por segundo de cada aparelho", type: "number", min: 0, max: 100000, req: true, more: true, help: "Acima disso o ARGOS ignora o excesso, para um aparelho com vírus não deixar a rede toda lenta. O padrão, 1000, serve também para um servidor que pergunta pelo cartório inteiro. Zero: sem limite." },
    { k: "rate_limit_exempt", label: "Aparelhos sem limite", type: "list", rows: 2, check: V.net, more: true, if: (v) => v.rate_limit > 0, help: "Servidores que consultam por muitas pessoas, como o Active Directory." },
    { k: "extra_clients", label: "Outras redes que podem consultar", type: "list", rows: 2, check: V.net, more: true }, { k: "serve_dot", label: "Aceitar consultas por DNS sobre TLS", type: "switch", more: true }, { k: "serve_doh", label: "Aceitar consultas por DNS sobre HTTPS", type: "switch", more: true },
  ], () => S.draft.dns, (c, v) => { for (const k of keys) if (k in v) c.dns[k] = v[k]; }),
  settings("Proteção contra endereços internos", "Impede que um site de fora se passe por um equipamento da rede (DNS rebinding).", [
    { k: "rebind_protection", label: "Recusar resposta de fora com endereço interno", type: "switch", help: "Vale para todos os grupos. Os nomes locais, os domínios encaminhados e os sites liberados não são afetados." },
    { k: "rebind_exceptions", label: "Domínios que podem responder com endereço interno", type: "list", rows: 3, map: toDomain, check: V.domain, ph: "sistema.exemplo.com.br", if: (v) => v.rebind_protection, help: "Um por linha, valem com os subdomínios. Use para sistemas seus publicados na internet com IP da rede. Se um domínio interno assinado com DNSSEC der erro, acrescente-o aqui." },
  ], () => S.draft.dns, (c, v) => Object.assign(c.dns, v))));
}
