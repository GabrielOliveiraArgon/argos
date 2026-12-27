// Devices on the network: who they are, what they use, and what each may do.
import { h, mount, head, tabs, table, tag, sheet, dialog, empty, panel, search, seg, note, kv, btn, iconBtn, busy, load, toast, ask, selecting } from "../ui.js";
import { api, qs } from "../api.js";
import { S, on, edit, canEdit, seesClients, ifName, ifOpts, newId, saveItem, now } from "../state.js";
import { actions, addBtn, tryEdit } from "../crud.js";
import { V, bps, data, dateTime, stamp, instant, plural, num } from "../format.js";
import { lineChart } from "../charts.js";
import { settings } from "./dns.js";

const KIND = { computer: "Computador", phone: "Celular", printer: "Impressora", server: "Servidor", camera: "Câmera", network: "Equipamento de rede", other: "Outro" };
const STATE = { ok: ["Liberado", "good"], blocked: ["Bloqueado", "bad", "block"], paused: ["Em pausa", "warn", "pause"], quota: ["Cota esgotada", "bad", "block"], time: ["Fora do horário", "warn", "clock"], disabled: ["Cadastro desligado", ""] };
const PERIOD = { day: "por dia", week: "por semana", month: "por mês" }, DAYS = ["Seg", "Ter", "Qua", "Qui", "Sex", "Sáb", "Dom"];
const TABS = [["#/aparelhos", "Na rede"], ["#/aparelhos/pessoas", "Pessoas"], ["#/aparelhos/grupos", "Limites por grupo"], ["#/aparelhos/opcoes", "Opções"]];
const devs = (c) => c.devices.known, people = (c) => c.devices.people, find = (c, id) => devs(c).find((d) => d.id === id);
const personName = (id, c = S.draft) => people(c).find((p) => p.id === id)?.name, polName = (id) => S.draft.dns.policies.find((p) => p.id === id)?.name || id;
const path = (id) => `devices/${encodeURIComponent(id)}`, link = (id) => `#/aparelhos/ver/${encodeURIComponent(id)}`;
const mayReport = () => !!S.base?.system.users.find((u) => u.username === S.session?.user)?.site_reports;
const mac = (s) => s.replace(/-/g, ":").toLowerCase();

// ---------- limits, shared by a device and a group ----------
const sameDays = (l) => new Set((l?.allowed_times || []).map((t) => t.days.join())).size < 2;
const fromLimits = (l) => ({ down: l?.download_kbit ? l.download_kbit / 1000 : null, up: l?.upload_kbit ? l.upload_kbit / 1000 : null, days: l?.allowed_times[0]?.days || [0, 1, 2, 3, 4], times: (l?.allowed_times || []).map((t) => `${t.start}-${t.end}`), gb: l?.quota ? l.quota.megabytes / 1000 : null, period: l?.quota?.period || "day", action: l?.quota?.action || "notify" });
const toLimits = (v, old) => ({ download_kbit: v.down ? Math.round(v.down * 1000) : null, upload_kbit: v.up ? Math.round(v.up * 1000) : null,
  allowed_times: sameDays(old) ? v.times.map((t) => { const [start, end] = t.split("-"); return { days: v.days, start, end }; }) : old.allowed_times, quota: v.gb ? { megabytes: Math.max(1, Math.round(v.gb * 1000)), period: v.period, action: v.action } : null });
function limitFields(old, show = () => true) {
  const f = (k, label, more) => ({ k: "l." + k, label, ...more, if: (v) => show(v) && (!more.if || more.if(v.l)) }), one = sameDays(old), speed = { type: "number", min: .064, max: 100000, step: "any", ph: "sem limite" };
  return [f("down", "Velocidade para baixar (Mbit/s)", speed), f("up", "Velocidade para enviar (Mbit/s)", speed),
    f("qos", null, { type: "note", if: (l) => (l.down || l.up) && !S.draft.packages.includes("qos"), label: note("warn", "O limite de velocidade só funciona com o pacote Controle de banda instalado. Instale em Pacotes.") }),
    ...(one ? [f("times", "Internet só nestes horários", { type: "list", rows: 2, ph: "08:00-12:00\n13:00-18:00", help: "Um horário por linha. Vazio libera o dia todo.", check: (a) => { const b = a.find((t) => !/^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$/.test(t)); return b ? `“${b}” precisa ser como 08:00-12:00.` : a.length > 10 ? "Use no máximo 10 horários." : null; } }),
      f("days", "Nos dias", { type: "checks", opts: DAYS.map((d, i) => [i, d]), req: true, off: [0, 1, 2, 3, 4], if: (l) => l.times.length > 0 })]
      : [f("mixed", null, { type: "note", label: note("", "Este cadastro tem horários diferentes para cada dia. Eles continuam valendo e não mudam aqui.") })]),
    f("gb", "Cota de internet (GB)", { type: "number", min: .001, max: 100000, step: "any", ph: "sem cota", help: "Soma o que baixa e o que envia." }), f("period", "A cota vale", { type: "select", opts: Object.entries(PERIOD), if: (l) => l.gb > 0 }),
    f("action", "Quando a cota acabar", { type: "seg", opts: [["notify", "Só avisar"], ["block", "Cortar a internet"]], if: (l) => l.gb > 0 })];
}
const limitText = (l) => !l ? "" : [l.download_kbit && `baixa até ${bps(l.download_kbit * 1000)}`, l.upload_kbit && `envia até ${bps(l.upload_kbit * 1000)}`, l.allowed_times.length && `das ${l.allowed_times.map((t) => `${t.start} às ${t.end}`).join(" e das ")}`, l.quota && `${num(l.quota.megabytes / 1000)} GB ${PERIOD[l.quota.period]}`].filter(Boolean).join(", ");

// ---------- actions ----------
function deviceForm(x, preset) {
  const v = { kind: "computer", macs: [], addresses: [], person: null, ...x, ...preset }; v.own = !!x?.limits; v.l = fromLimits(x?.limits);
  sheet(x ? "Editar aparelho" : "Cadastrar aparelho", [{ k: "name", label: "Nome", req: true, len: 64, ph: "Ex.: Balcão 1" }, { k: "kind", label: "Tipo", type: "select", opts: Object.entries(KIND) },
    { k: "person", label: "Quem usa", type: "select", opts: [[null, "Ninguém em especial"], ...people(S.draft).map((p) => [p.id, p.name])], help: people(S.draft).length ? null : "Cadastre os funcionários na aba Pessoas." },
    { k: "macs", label: "Endereços MAC", type: "list", rows: 2, map: mac, check: (a, o) => V.mac(a), ph: "3c:52:82:10:aa:01", help: "Um por linha. Um notebook costuma ter dois: cabo e Wi-Fi." },
    { k: "addresses", label: "IPs", type: "list", rows: 2, check: (a, o) => V.ip(a) || (a.length || o.macs?.length ? null : "Informe um MAC ou um IP."), more: !(v.addresses.length || (preset && !v.macs.length)), help: "Só para quem não tem MAC nesta rede, como clientes de VPN." },
    { k: "own", label: "Limites só deste aparelho", type: "switch", help: "Ligado, vale no lugar dos limites do grupo." }, ...limitFields(x?.limits, (o) => o.own)],
  v, ({ own, l, ...o }) => {
    if (!o.macs.length && !o.addresses.length) throw new Error("Informe o MAC ou o IP do aparelho.");
    return edit((c) => saveItem(devs(c), { enabled: true, blocked: false, description: "", ...x, ...o, limits: own ? toLimits(l, x?.limits) : null, id: x?.id || newId("d") }));
  });
}
const block = (d, blocked) => tryEdit((c) => { find(c, d.id).blocked = blocked; }).then(() => toast(blocked ? "O bloqueio vale depois de aplicar e derruba as conexões abertas." : "O desbloqueio vale depois de aplicar."), () => {});
function pause(d, name, done) {
  sheet(`Pausar ${name}`, [{ k: "minutes", label: "Por quanto tempo", type: "seg", opts: [[15, "15 min"], [60, "1 hora"], [240, "4 horas"], [0, "Até um horário"]] }, { k: "until", label: "Até", type: "datetime-local", req: true, if: (v) => v.minutes === 0, check: (v) => { const t = instant(v); return t > now() && t < now() + 30 * 86400 ? null : "Escolha um horário futuro, em até 30 dias."; } }], { minutes: 60 },
    async (v) => { await api(path(d.id) + "/pause", v.minutes ? { minutes: v.minutes } : { until: instant(v.until) }); toast(`${name} está sem internet.`); done(); }, { label: "Pausar agora", intro: note("", "A pausa corta a internet na hora e termina sozinha. Não precisa aplicar alterações.") });
}
const resume = (d, done) => (e) => busy(e.currentTarget, async () => { await api(path(d.id) + "/pause", undefined, { method: "DELETE", headers: { "X-Argos": "1" } }); toast("A internet voltou."); done(); });

/** The filter group follows the address, so the device needs a fixed one. */
function groupForm(d, live) {
  const num4 = (ip) => ip.split(".").reduce((a, b) => a * 256 + +b, 0), v4 = live.addresses.find((a) => !V.ip4(a));
  const fixed = (c) => d.addresses[0] || c.dhcp.flatMap((s) => s.reservations).find((r) => r.enabled && d.macs.includes(r.mac.toLowerCase()))?.address, scope = (c) => v4 && c.dhcp.find((s) => s.enabled && ((num4(s.range_start) ^ num4(v4)) & num4(s.netmask)) === 0);
  if (!fixed(S.draft) && (!scope(S.draft) || !d.macs.length)) return toast("O grupo depende de um IP fixo. Este aparelho não recebe IP do DHCP do ARGOS, então fixe o IP nele e cadastre o IP na política de sites.", "warn");
  sheet("Mudar de grupo", [{ k: "policy", label: "Grupo de sites", type: "select", opts: S.draft.dns.policies.map((p) => [p.id, p.name]) }], { policy: live.group }, ({ policy }) => edit((c) => {
    let ip = fixed(c); if (!ip) { ip = v4; scope(c).reservations.push({ id: newId("m"), enabled: true, description: d.name, mac: d.macs[0], address: ip, hostname: "" }); }
    for (const p of c.dns.policies) p.clients = p.clients.filter((a) => a !== ip);
    if (policy !== "default") c.dns.policies.find((p) => p.id === policy).clients.push(ip);
  }), { intro: note("", fixed(S.draft) ? `O aparelho usa o IP fixo ${fixed(S.draft)}.` : `O IP ${v4} será reservado para este aparelho, porque o grupo é escolhido pelo IP.`) });
}
const stateTag = (d) => [tag(...STATE[d.state]), d.state === "paused" && d.paused_until && h("span.sub", `até ${stamp(d.paused_until)}`)];
const quota = (q) => { const p = (q.used / q.limit) * 100; return h(`div.meter${p >= 100 ? ".bad" : p >= 80 ? ".warn" : ""}`, h("span", `${data(q.used)} de ${data(q.limit)}`), h("span.track", h("i", { style: { width: `${Math.min(100, p)}%` } }))); };
const rate = (d) => [h("div.nowrap", `Baixa ${bps(d.down_bps)}`), h("div.nowrap.muted", `Envia ${bps(d.up_bps)}`)];

// ---------- the list ----------
function network(body, ctx, acts) {
  let all = null, q = "", show = "all"; const box = h("div.stack"), bar = h("div.row", search("", (v) => { q = v.toLowerCase(); draw(); }, "Filtrar por nome, pessoa, IP ou MAC"), seg([["all", "Todos"], ["online", "Ligados agora"], ["held", "Sem internet"]], "all", (v) => { show = v; draw(); }, "Mostrar"));
  const get = () => api("devices").then((r) => { all = r; if (!ctx.signal.aborted) draw(); });
  const again = () => get().catch(() => {});
  const suggest = (s) => deviceForm(null, { macs: s.mac ? [s.mac] : [], addresses: s.mac ? [] : [s.address] });
  const draw = () => {
    mount(acts, addBtn("Cadastrar aparelho", () => deviceForm())); if (!all) return;
    const live = new Map(all.devices.map((d) => [d.id, d])), rows = devs(S.draft).map((d) => ({ ...d, live: live.get(d.id) })).filter((d) => (show === "all" || (show === "online" ? d.live?.online : d.live && d.live.state !== "ok" && d.live.state !== "disabled")) && (!q || [d.name, personName(d.person), ...d.macs, ...d.addresses, ...(d.live?.addresses || [])].join(" ").toLowerCase().includes(q)));
    const news = all.strangers.filter((s) => (show !== "held" || s.waiting) && (show !== "online" || s.online) && (!q || `${s.mac} ${s.address}`.toLowerCase().includes(q))), waiting = all.strangers.filter((s) => s.waiting).length;
    mount(box, waiting > 0 && note("warn", h("strong", plural(waiting, "aparelho espera a sua aprovação", "aparelhos esperam a sua aprovação")), h("p", "Eles ficam sem internet até serem cadastrados.")),
      panel("Aparelhos cadastrados", table([{ label: "Aparelho", full: true, cell: (d) => [d.live ? h("a", { href: link(d.id) }, h("strong", d.name)) : h("strong", d.name), h("span.sub", [KIND[d.kind], personName(d.person)].filter(Boolean).join(" · "))] },
        { label: "Situação", cell: (d) => (!d.live ? tag("Aguardando aplicar", "info", "clock") : [stateTag(d.live), h("span.sub", d.live.online ? "ligado agora" : d.live.last_seen ? `visto ${stamp(d.live.last_seen)}` : "nunca visto")]) }, { label: "IP", cell: (d) => (d.live?.addresses.length ? d.live.addresses.slice(0, 2).map((a) => h("div.break", a)) : "–") },
        { label: "Agora", cell: (d) => (d.live?.online ? rate(d.live) : "–") }, { label: "Hoje", cell: (d) => (d.live ? (d.live.quota ? quota(d.live.quota) : data(d.live.day.down + d.live.day.up)) : "–") },
        { label: "", cls: "act", cell: (d) => canEdit() && [d.live && (d.live.state === "paused" ? iconBtn("play", `Tirar ${d.name} da pausa`, resume(d, again), { k: "p" + d.id }) : iconBtn("pause", `Pausar ${d.name}`, () => pause(d, d.name, again), { k: "p" + d.id })),
          iconBtn(d.blocked ? "check" : "block", `${d.blocked ? "Desbloquear" : "Bloquear"} ${d.name}`, () => block(d, !d.blocked), { k: "b" + d.id }), actions(d.name, devs, find(S.draft, d.id), deviceForm)] }], rows,
      { rowProps: (d) => ({ class: d.enabled ? null : "off" }), empty: q || show !== "all" ? empty("Nenhum aparelho combina com o filtro") : empty("Nenhum aparelho cadastrado", "Dê nome aos computadores, impressoras e celulares para controlar e medir cada um.", addBtn("Cadastrar aparelho", () => deviceForm())) }), { flush: true }),
      news.length > 0 && panel("Aparelhos sem cadastro", table([{ label: "Endereço", full: true, cell: (s) => [h("strong", s.address), h("span.sub", s.mac || "sem MAC nesta rede")] }, { label: "Situação", cell: (s) => [s.waiting ? tag("Aguardando aprovação", "warn", "clock") : tag("Liberado", ""), s.private_mac && h("span.sub", "MAC aleatório, comum em celulares"), s.behind_router && h("span.sub", "parece ser um roteador")] },
        { label: "Rede", cell: (s) => (s.interface ? ifName(s.interface) : "–") }, { label: "Visto", cell: (s) => (s.online ? "agora" : stamp(s.last_seen)) }, { label: "Agora", cell: (s) => (s.online ? rate(s) : "–") }, { label: "", cls: "act", cell: (s) => canEdit() && btn("Cadastrar", () => suggest(s), { kind: "sm", k: "c" + (s.mac || s.address), "aria-label": `Cadastrar ${s.address}` }) }], news), { flush: true, sub: "Apareceram na rede e ainda não têm nome." }));
  };
  mount(body, bar, h("div", { style: { height: "20px" } }), box); load(box, () => api("devices"), (r) => { all = r; queueMicrotask(draw); return ""; }, ctx.signal);
  mount(acts, addBtn("Cadastrar aparelho", () => deviceForm())); on("draft", draw, ctx.signal); ctx.every(5000, () => all && !box.contains(document.activeElement) && !selecting(box) && again());
  on("log:event", (e) => { if (e.data?.notice === "device.new") again(); }, ctx.signal);
}

// ---------- one device ----------
const STEP = { hour: ["48 horas", 2 * 86400], day: ["30 dias", 30 * 86400], month: ["12 meses", 365 * 86400] };
function one(body, ctx, id) {
  let live = null, step = "day"; const top = h("div"), chart = h("div"), conns = h("div"), again = () => get().catch(() => {});
  const get = () => api("devices").then((r) => { live = r.devices.find((d) => d.id === id); if (!ctx.signal.aborted) draw(); });
  const draw = () => {
    const d = find(S.draft, id); if (!d || !live) return mount(top, panel(null, empty("Aparelho não encontrado", "Ele pode ter sido removido.", h("a.btn", { href: "#/aparelhos" }, "Ver todos"))));
    const own = d.limits, group = S.draft.devices.group_limits.find((g) => g.policy === live.group)?.limits, text = limitText(own || group);
    mount(top, panel(d.name, h("div.stack.tight", kv([["Situação", h("span", stateTag(live))], ["Tipo", KIND[d.kind]], ["Quem usa", personName(d.person)], ["IP", live.addresses.join(", ") || "–"], ["MAC", d.macs.join(", ") || "–"], ["Rede", live.interface ? ifName(live.interface) : "–"], ["Grupo de sites", polName(live.group)], ["Limites", text ? `${text} (${own ? "só deste aparelho" : "do grupo"})` : "sem limites"], ["Visto", live.online ? "agora" : live.last_seen ? dateTime(live.last_seen) : "nunca"], ["Conhecido desde", dateTime(live.first_seen)]]),
      live.quota && h("div", h("p.small.muted", `Cota ${PERIOD[live.quota.period]}`), quota(live.quota)), live.behind_router && note("warn", "Este aparelho parece ser um roteador. Os que estão atrás dele aparecem como um só.")),
    { sub: live.online ? `Baixando ${bps(live.down_bps)}, enviando ${bps(live.up_bps)}` : null, actions: canEdit() && [live.state === "paused" ? btn("Tirar da pausa", resume(d, again), { ic: "play" }) : btn("Pausar", () => pause(d, d.name, again), { ic: "pause" }), btn(d.blocked ? "Desbloquear" : "Bloquear", () => block(d, !d.blocked), { ic: d.blocked ? "check" : "block" }), btn("Mudar de grupo", () => groupForm(d, live), { ic: "globe" }), btn("Editar", () => deviceForm(d), { ic: "edit" })],
      foot: h("div.row.between", h("span", `Hoje ${data(live.day.down + live.day.up)}, na semana ${data(live.week.down + live.week.up)}, no mês ${data(live.month.down + live.month.up)}`), S.base.devices.site_reports && mayReport() && btn("Relatório de sites", () => report(`${path(id)}/sites`, d.name), { kind: "sm", ic: "list" })) }));
  };
  const usage = () => load(chart, () => api(`${path(id)}/usage${qs({ step, since: Math.floor(now() - STEP[step][1]) })}`), (r) => lineChart([["Baixou", "down"], ["Enviou", "up"]].map(([name, k]) => ({ name, points: r.points.map((p) => [p.start, p[k]]) })), { fmt: data, height: 220, label: "Uso de internet" }), ctx.signal);
  const open = () => load(conns, () => api(path(id) + "/connections"), (r) => table([{ label: "Endereço remoto", full: true, cell: (c) => h("span.break", c.remote) }, { label: "Porta", cell: (c) => `${c.port ?? "–"} ${c.protocol.toUpperCase()}` }, { label: "Sentido", cell: (c) => (c.direction === "out" ? "Saindo" : "Entrando") }, { label: "Baixou", cls: "r", cell: (c) => data(c.down) }, { label: "Enviou", cls: "r", cell: (c) => data(c.up) }],
    [...r.connections].sort((a, b) => b.down + b.up - a.down - a.up).slice(0, 100), { empty: empty("Nenhuma conexão aberta") }), ctx.signal);
  mount(body, h("div.stack", h("div", h("a", { href: "#/aparelhos" }, "Voltar para a lista")), top, panel("Uso de internet", chart, { actions: [seg(Object.entries(STEP).map(([k, v]) => [k, v[0]]), step, (v) => { step = v; usage(); }, "Período")] }), S.session.role === "admin" && panel("Conexões abertas", conns, { flush: true, actions: [btn("Atualizar", open, { kind: "sm", ic: "refresh" })] })));
  load(top, () => api("devices"), (r) => { live = r.devices.find((d) => d.id === id); queueMicrotask(draw); return ""; }, ctx.signal); usage(); if (S.session.role === "admin") open();
  on("draft", () => live && draw(), ctx.signal); ctx.every(5000, () => live && !top.contains(document.activeElement) && again());
}

/** Names of sites are personal data: a reason first, and the server records who looked. */
function report(where, name) {
  sheet(`Sites acessados: ${name}`, [{ k: "reason", label: "Motivo da consulta", req: true, len: 200, ph: "Ex.: apuração pedida pela direção", check: (v) => (v.length < 5 ? "Escreva pelo menos 5 caracteres." : null) }, { k: "days", label: "Período", type: "seg", opts: [[1, "24 horas"], [7, "7 dias"], [30, "30 dias"]] }], { days: 7 }, async (v) => {
    const until = Math.floor(now()), r = await api(where + qs({ since: until - v.days * 86400, until }), undefined, { headers: { "X-Argos-Reason": encodeURIComponent(v.reason) } });
    const d = dialog("sheet", `Sites acessados: ${name}`, [h("p.muted", `De ${dateTime(r.since)} a ${dateTime(r.until)}. Motivo: ${v.reason}`), table([{ label: "Site", full: true, cell: (s) => h("strong.break", s.name) }, { label: "Consultas", cls: "r", cell: (s) => num(s.queries) }, { label: "Bloqueadas", cls: "r", cell: (s) => num(s.blocked) }, { label: "Último acesso", cell: (s) => stamp(s.last) }], r.sites, { empty: empty("Nenhum site no período") }), h("p.small.muted", "Uma página abre vários endereços sozinha, como anúncios e contadores. Nem todo nome da lista foi digitado pela pessoa.")], [btn("Fechar", () => d.close())]);
  }, { label: "Abrir relatório", intro: note("warn", "A abertura fica registrada com o seu usuário, o horário e o motivo.") });
}

// ---------- people, groups, options ----------
const personForm = (x) => sheet(x ? "Editar pessoa" : "Nova pessoa", [{ k: "name", label: "Nome", req: true, len: 80 }, { k: "department", label: "Setor", len: 60, ph: "Ex.: Atendimento" }], x || {}, (v) => edit((c) => saveItem(people(c), { enabled: true, description: "", ...x, ...v, id: x?.id || newId("u") })));
function persons(body, ctx, acts) {
  ctx.draw(() => { const has = (p) => devs(S.draft).filter((d) => d.person === p.id), rep = S.base.devices.site_reports && mayReport(); mount(acts, addBtn("Nova pessoa", () => personForm()));
    mount(body, panel(null, table([{ label: "Pessoa", full: true, cell: (p) => [h("strong", p.name), h("span.sub", p.department)] }, { label: "Aparelhos", full: true, cell: (p) => has(p).map((d) => d.name).join(", ") || h("span.muted", "nenhum") }, { label: "", cls: "act", cell: (p) => [rep && people(S.base).some((x) => x.id === p.id) && iconBtn("list", `Relatório de sites de ${p.name}`, () => report(`devices/people/${encodeURIComponent(p.id)}/sites`, p.name), { k: "r" + p.id }), actions(p.name, people, p, personForm)] }], people(S.draft),
      { empty: empty("Nenhuma pessoa cadastrada", "Cadastre os funcionários e diga quais aparelhos cada um usa.", addBtn("Nova pessoa", () => personForm())) }), { flush: true })); });
}
function groups(body, ctx) {
  const get = (c, id) => c.devices.group_limits.find((g) => g.policy === id)?.limits;
  const open = (p) => { const old = get(S.draft, p.id); sheet(`Limites de ${p.name}`, limitFields(old), { l: fromLimits(old) }, ({ l }) => edit((c) => { const v = toLimits(l, old), rest = c.devices.group_limits.filter((g) => g.policy !== p.id), none = !v.download_kbit && !v.upload_kbit && !v.quota && !v.allowed_times.length; c.devices.group_limits = none ? rest : [...rest, { policy: p.id, limits: v }]; }), { intro: note("", "Vale para cada aparelho do grupo que não tenha limites próprios.") }); };
  ctx.draw(() => mount(body, panel(null, table([{ label: "Grupo", cell: (p) => h("strong", p.name) }, { label: "Limites de cada aparelho", full: true, cell: (p) => limitText(get(S.draft, p.id)) || h("span.muted", "sem limites") }, { label: "", cls: "act", cell: (p) => canEdit() && iconBtn("edit", `Editar limites de ${p.name}`, () => open(p), { k: "g" + p.id }) }], S.draft.dns.policies), { flush: true, foot: h("span", "Os grupos são os mesmos de ", h("a", { href: "#/sites/politicas" }, "Sites e DNS"), ".") })));
}
function options(body, ctx) {
  const dev = (c) => c.devices, onIfs = ifOpts(["lan", "opt"]), keys = ["approval", "approval_interfaces", "quarantine_allow", "usage_months"];
  const turnOn = () => { const groups = S.draft.dns.policies, out = dev(S.draft).unrecorded_policies; sheet("Ligar o relatório de sites", [{ k: "told", label: "O cartório já avisou a equipe", type: "switch", help: "Os funcionários sabem que os sites acessados na rede do cartório são registrados e podem ser consultados.", check: (v) => (v ? null : "Avise a equipe antes de ligar.") }, { k: "sites_days", label: "Guardar por quantos dias", type: "number", min: 1, max: 90, req: true },
    ...(groups.length > 1 || out.length ? [{ k: "recorded", label: "Grupos que entram no relatório", type: "checks", opts: groups.map((p) => [p.id, p.name]), help: "Desmarque quem não deve aparecer, por exemplo visitantes.", check: (v) => (v.length ? null : "Marque pelo menos um grupo.") }] : [])], { ...dev(S.draft), recorded: groups.map((p) => p.id).filter((id) => !out.includes(id)) }, (v) => edit((c) => { Object.assign(c.devices, { site_reports: true, sites_days: v.sites_days, unrecorded_policies: v.recorded ? groups.map((p) => p.id).filter((id) => !v.recorded.includes(id)) : [] }); }), { label: dev(S.draft).site_reports ? "Salvar" : "Ligar relatório", intro: note("warn", "O relatório mostra quais sites cada funcionário acessou. São dados pessoais: use só com motivo e acesso restrito.") }); };
  const off = async () => { if (await ask("Desligar o relatório de sites", "O ARGOS para de guardar quais sites cada aparelho acessou.", "Desligar", { danger: false })) tryEdit((c) => { c.devices.site_reports = false; }).catch(() => {}); };
  ctx.draw(() => { const d = dev(S.draft), who = S.draft.system.users.filter((u) => u.site_reports).map((u) => u.username);
    mount(body, h("div.stack", settings("Aparelhos novos", null, [{ k: "approval", label: "Quando aparecer um aparelho sem cadastro", type: "seg", opts: [["off", "Não avisar"], ["learn", "Só avisar"], ["enforce", "Exigir aprovação"]] },
      { k: "approval_note", type: "note", if: (v) => v.approval === "enforce", label: note("warn", "Cadastre antes os aparelhos que já usam a rede. Os que não tiverem cadastro ficam sem internet.") }, { k: "approval_interfaces", label: "Exigir nestas redes", type: "checks", opts: onIfs, if: (v) => v.approval === "enforce", check: (a) => (a.length ? null : "Escolha pelo menos uma rede.") },
      { k: "quarantine_allow", label: "O que eles podem acessar enquanto esperam", type: "list", rows: 2, check: V.net, ph: "192.168.0.10", if: (v) => v.approval === "enforce" }, { k: "usage_months", label: "Guardar o uso de internet por quantos meses", type: "number", min: 1, max: 60, req: true }], () => dev(S.draft), (c, v) => { for (const k of keys) if (k in v) c.devices[k] = v[k]; }),
    panel("Relatório de sites por funcionário", h("div.stack.tight", h("div", d.site_reports ? tag("Ligado", "good") : tag("Desligado", "")), d.site_reports ? kv([["Guarda por", plural(d.sites_days, "dia", "dias")], ["Quem pode abrir", who.join(", ") || "ninguém ainda"], ["Fora do relatório", d.unrecorded_policies.map(polName).join(", ") || "nenhum grupo"]]) : h("p", "Mostra os sites que cada aparelho e cada funcionário acessou. Só ligue depois de avisar a equipe."),
      d.site_reports && !who.length && note("", "Escolha quem pode abrir o relatório em ", h("a", { href: "#/sistema/usuarios" }, "Sistema, Usuários"), ". Nem administradores abrem sem essa permissão."), d.site_reports && !S.draft.dns.log_queries && note("warn", "O registro de consultas está desligado em Sites e DNS. Sem ele o relatório fica vazio."),
      canEdit() && h("div.row", d.site_reports ? [btn("Alterar", turnOn, { ic: "edit" }), btn("Desligar", off)] : btn("Ligar relatório", turnOn, { kind: "primary" }))))));
  });
}

export default function (root, ctx) {
  const [tab, id] = ctx.params, body = h("div"), acts = h("div.row");
  mount(root, head("Aparelhos", "Quem está na rede, quanto usa e o que cada um pode fazer.", acts), tabs(TABS, "#/aparelhos" + (tab && tab !== "ver" ? "/" + tab : ""), "Partes desta tela"), body);
  if (!seesClients()) return mount(body, panel(null, empty("Seu usuário não vê os aparelhos", "Peça a um administrador a permissão para ver o uso por pessoa.")));
  tab === "ver" ? one(body, ctx, id) : ({ pessoas: persons, grupos: groups, opcoes: options }[tab] || network)(body, ctx, acts);
}
