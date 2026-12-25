// S10
import { h, mount, head, table, tag, tabs, sheet, empty, search, seg, btn, dialog, kv, load, busy, icon, toast, note } from "../ui.js";
import { api, qs, download } from "../api.js";
import { S, on, canEdit, seesClients, ifName, newId } from "../state.js";
import { tryEdit } from "../crud.js";
import { dateTime, stamp, time, isIp } from "../format.js";
import { PROTO } from "../ports.js";
import { dnsReason } from "./dns.js";
import { ACTION, ruleName } from "./rules.js";

const DNS = { allowed: ["Liberado", "good"], cached: ["Da memória", ""], blocked: ["Bloqueado", "bad"], error: ["Erro", "warn"] };
const LV = { info: ["Informação", ""], warn: ["Atenção", "warn"], error: ["Erro", "bad"], critical: ["Crítico", "bad"] };
const SYSTEM = { default: "Bloqueio padrão", encrypted_dns: "DNS criptografado de terceiros", not_resolved: "Endereço não consultado pelo DNS" };
const WHY = { not_resolved: "Este grupo só acessa sites abertos pelo nome. O acesso direto por IP é recusado.", encrypted_dns: "O computador tentou usar outro DNS com criptografia, que escaparia do filtro." };
const ruleOf = (id) => (SYSTEM[id] || ((r) => (r ? ruleName(r) : id))(S.base.firewall.rules.find((x) => x.id === id)));
const polName = (id) => S.base.dns.policies.find((p) => p.id === id)?.name || id;
const fwTag = (r) => { const [t, tone, ic] = ACTION[r.action] || [r.action, ""]; return tag({ allow: "Permitido", drop: "Bloqueado", reject: "Recusado" }[r.action] || t, tone, ic); };
const at = { label: "Horário", cell: (r) => h("time.nowrap", { title: dateTime(r.ts) }, stamp(r.ts)) };

const KINDS = {
  fw: { stream: "fw", states: [["", "Tudo"], ["drop", "Bloqueado"], ["reject", "Recusado"], ["allow", "Permitido"]], ph: "Buscar IP, porta ou regra",
    cols: [at, { label: "Resultado", cell: fwTag }, { label: "Origem", cell: (r) => [r.src, h("span.sub", `${ifName(r.iface_in, S.base)}${r.sport ? `, porta ${r.sport}` : ""}`)] }, { label: "Destino", cell: (r) => [`${r.dst}${r.dport ? ":" + r.dport : ""}`, h("span.sub", `${r.proto.toUpperCase()}${r.iface_out ? `, por ${ifName(r.iface_out, S.base)}` : ""}`)] }, { label: "Regra", cell: (r) => ruleOf(r.rule) }],
    match: (r, f) => (!f.status || r.action === f.status) && (!f.q || JSON.stringify([r, ruleOf(r.rule)]).toLowerCase().includes(f.q.toLowerCase())), none: ["Nenhuma conexão registrada", "Aparecem aqui as conexões barradas e as que passam por regras com registro ligado."] },
  dns: { stream: "dns", states: [["", "Tudo"], ["blocked", "Bloqueado"], ["allowed", "Liberado"], ["cached", "Da memória"]], ph: "Buscar site ou IP do computador",
    cols: [at, { label: "Resultado", cell: (r) => tag(...(DNS[r.status] || [r.status, ""])) }, { label: "Site", full: true, cell: (r) => [h("strong.break", r.name), h("span.sub", dnsReason(r))] }, { label: "Computador", person: true, cell: (r) => r.client || "–" }, { label: "Tipo", cell: (r) => r.qtype }, { label: "Tempo", cls: "r", cell: (r) => `${Math.round(r.ms)} ms` }],
    match: (r, f) => (!f.status || r.status === f.status) && (!f.q || `${r.name} ${r.client || ""}`.toLowerCase().includes(f.q.toLowerCase())), none: ["Nenhuma consulta registrada", "As consultas aparecem aqui quando os computadores usam o DNS do ARGOS."] },
  events: { stream: "event", states: [["", "Tudo"], ["warn", "Atenção"], ["error", "Erro"], ["critical", "Crítico"]], ph: "Buscar acontecimento",
    cols: [at, { label: "Nível", cell: (r) => tag(...(LV[r.level] || [r.level, ""])) }, { label: "Acontecimento", full: true, cell: (r) => h("span.break", r.message) }, { label: "Parte", cell: (r) => r.source }],
    match: (r, f) => (!f.status || r.level === f.status) && (!f.q || r.message.toLowerCase().includes(f.q.toLowerCase())), none: ["Nada aconteceu ainda", "Quedas de link, trocas de firewall, entradas no painel e alterações ficam aqui."] },
};
const MAX = 400, PAGE = 100;

/** F07: why was this blocked, and allow it from here. */
function detail(kind, r) {
  let d; const close = () => d.close(), foot = [btn("Fechar", close)];
  if (kind === "dns") {
    const inside = r.reason === "rebind";
    if (inside && canEdit()) foot.push(btn("Permitir endereço interno para este nome", () => tryEdit((c) => { c.dns.rebind_exceptions = [...new Set([...c.dns.rebind_exceptions, r.name])]; }).then(() => { toast(`${r.name} poderá responder com endereço interno quando você aplicar.`); close(); }).catch(() => {}), { kind: "primary", ic: "check" }));
    if (r.status === "blocked" && !inside && canEdit()) foot.push(btn(`Liberar em ${polName(r.policy)}`, () => tryEdit((c) => { const p = c.dns.policies.find((x) => x.id === r.policy) || c.dns.policies.find((x) => x.id === "default"); p.allowed_domains = [...new Set([r.name, ...p.allowed_domains])]; p.blocked_domains = p.blocked_domains.filter((x) => x !== r.name); }).then(() => { toast(`${r.name} será liberado quando você aplicar.`); close(); }).catch(() => {}), { kind: "primary", ic: "check" }));
    if (r.status !== "blocked" && canEdit()) foot.push(btn("Bloquear este site", () => tryEdit((c) => { const p = c.dns.policies.find((x) => x.id === r.policy) || c.dns.policies.find((x) => x.id === "default"); p.blocked_domains = [...new Set([r.name, ...p.blocked_domains])]; p.allowed_domains = p.allowed_domains.filter((x) => x !== r.name); }).then(() => { toast(`${r.name} será bloqueado quando você aplicar.`); close(); }).catch(() => {}), { kind: "danger", ic: "block" }));
    d = dialog("box", r.name, [kv([["Resultado", tag(...(DNS[r.status] || [r.status]))], ["Motivo", dnsReason(r) || "Nenhum bloqueio se aplicou"], ["Política", polName(r.policy)], r.client && ["Computador", r.client], ["Horário", dateTime(r.ts)], ["Tipo de consulta", r.qtype]]), inside && h("p.muted", "Um servidor de fora respondeu com um endereço da sua rede. Isso pode ser um ataque. Permita somente se o sistema for seu ou de quem você confia.")], foot);
  } else if (kind === "fw") {
    const rule = S.base.firewall.rules.find((x) => x.id === r.rule);
    if (rule) foot.push(h("a.btn", { href: `#/regras/${rule.direction === "input" ? "firewall" : "trafego"}/${rule.id}`, onclick: close }, "Ver a regra"));
    if (canEdit() && r.src && r.action !== "allow" && !WHY[r.rule]) foot.push(btn("Permitir esta conexão", () => { close(); allowFw(r); }, { kind: "primary" }));
    d = dialog("box", "Detalhes da conexão", [kv([["Resultado", fwTag(r)], ["Motivo", ruleOf(r.rule)], ["Origem", `${r.src}${r.sport ? " porta " + r.sport : ""}`], ["Destino", `${r.dst}${r.dport ? " porta " + r.dport : ""}`], ["Protocolo", r.proto.toUpperCase()], ["Entrou por", ifName(r.iface_in, S.base)], ["Sairia por", r.iface_out ? ifName(r.iface_out, S.base) : "o próprio firewall"], ["Horário", dateTime(r.ts)]]),
      WHY[r.rule] && h("p.muted", WHY[r.rule]), r.rule === "not_resolved" && h("p.muted", "Para liberar este endereço, inclua o IP em ", h("a", { href: "#/sites/politicas", onclick: close }, "Políticas"), ", no campo IPs liberados do grupo."),
      r.rule === "default" && h("p.muted", "Nenhuma regra permitia esta conexão, então ela foi bloqueada.")], foot);
  } else d = dialog("box", "Acontecimento", [h("p", r.message), kv([["Nível", (LV[r.level] || [r.level])[0]], ["Parte", r.source], ["Horário", dateTime(r.ts)]])], foot);
}
const allowFw = (r) => { const tcp = ["tcp", "udp"].includes(r.proto) && r.dport, input = !r.iface_out, wan = S.base.interfaces.find((i) => i.id === r.iface_in)?.role === "wan"; sheet("Permitir esta conexão", [{ k: "description", label: "Descrição", req: true, len: 200 }], { description: `Permitir ${r.src} até ${r.dst}${r.dport ? ":" + r.dport : ""}` }, (v) => tryEdit((c) => c.firewall.rules.unshift({ id: newId("r"), enabled: true, description: v.description, action: "allow", direction: input ? "input" : "forward", interfaces: S.base.interfaces.some((i) => i.id === r.iface_in) ? [r.iface_in] : [], protocol: PROTO[r.proto] || /^\d+$/.test(r.proto) ? r.proto : "any", source: { addresses: [r.src] }, destination: { addresses: [r.dst], ports: tcp ? [String(r.dport)] : [] } })),
  { label: "Criar regra", intro: wan ? note("warn", "Esta conexão veio da internet. Permita somente se você conhece a origem.") : note("", `Vale só de ${r.src} para ${r.dst}${tcp ? `, porta ${r.dport}` : ""}.`) }); };

export default function (root, ctx) {
  const kind = { dns: "dns", eventos: "events" }[ctx.params[0]] || "fw", K = KINDS[kind], f = { q: ctx.params[1] || "", status: "" };
  let refused = "", rows = [], live = true, held = 0, more = true, gen = 0, ready = false, buffer = [], wait;
  const box = h("div"), foot = h("div.row", { style: { justifyContent: "center", padding: "12px" } }), liveBox = h("div.row");
  const people = kind !== "dns" || seesClients();
  const filter = () => { const ip = kind === "dns" && people && isIp(f.q); return { q: ip ? "" : f.q, client: ip ? f.q : "", status: f.status }; };
  const query = (before) => api(`logs/${kind}${qs({ ...filter(), before, limit: PAGE })}`);
  const day = (ago) => { const d = new Date(); d.setDate(d.getDate() - ago); return d.toLocaleDateString("sv"); };   // sv writes AAAA-MM-DD, in local time
  const exportCsv = () => sheet("Exportar em CSV", [{ k: "from", label: "De", type: "date", req: true }, { k: "to", label: "Até", type: "date", req: true, check: (v, o) => (o.from && v < o.from ? "O fim vem antes do início." : null), help: "O dia inteiro entra no arquivo." }], { from: day(6), to: day(0) },
    (v) => download(`logs/${kind}/export${qs({ ...filter(), since: Date.parse(v.from + "T00:00:00") / 1000, until: Date.parse(v.to + "T23:59:59") / 1000 })}`, null, `argos-${{ fw: "firewall", dns: "sites", events: "acontecimentos" }[kind]}-${v.from}-a-${v.to}.csv`),
    { label: "Exportar", waiting: "Gerando o arquivo. Pode levar alguns segundos.", intro: note("", h("p", f.q || f.status ? "Só entram os registros que combinam com a busca e o filtro desta tela." : "Entram todos os registros do período."), h("p", `São até 200 mil linhas, das mais novas para as mais antigas. A exportação fica registrada na auditoria.${people ? "" : " O arquivo não diz qual computador acessou cada site."}`)) });
  const cols = [...K.cols.filter((c) => people || !c.person), { label: "", cls: "act", cell: (r) => btn("Detalhes", () => detail(kind, r), { kind: "ghost sm", k: "d" + r.id }) }];
  const paint = () => {
    mount(box, table(cols, rows, { caption: "Registros, do mais novo para o mais antigo", empty: refused ? empty("Busca não aceita", refused) : f.q || f.status ? empty("Nada combina com a busca", "Tente outro termo ou tire o filtro.") : empty(...K.none) }));
    mount(foot, rows.length > 0 && more && btn("Carregar mais antigos", (e) => busy(e.currentTarget, async () => { const r = await query(rows.at(-1).id); more = r.length === PAGE; rows = rows.concat(r); live = false; paint(); }), { k: "more" }));
    mount(liveBox, btn(live ? "Pausar" : held ? `Retomar (${held} novos)` : "Retomar", () => { live = !live; if (live) reload(); else paint(); }, { ic: live ? "pause" : "play", k: "live" }), !S.live ? tag("Sem atualização ao vivo", "warn") : live ? tag("Ao vivo", "good", "play") : tag("Pausado", "", "pause"));
  };
  async function reload() { const g = ++gen; held = 0; ready = false; foot.replaceChildren(); refused = ""; await load(box, () => query().catch((e) => { if (e.status !== 422) throw e; if (g === gen) { refused = e.message; buffer = []; } return []; }), (r) => { if (g !== gen) return ""; rows = r; ready = true; more = r.length === PAGE; queueMicrotask(paint); return ""; }, ctx.signal); }
  mount(root, head("Registros", "O que o firewall e o filtro de sites fizeram, e por quê.", btn("Exportar CSV", exportCsv, { ic: "save", k: "csv" }), liveBox), tabs([["#/registros", "Firewall"], ["#/registros/dns", "Sites consultados"], ["#/registros/eventos", "Acontecimentos"]], { fw: "#/registros", dns: "#/registros/dns", events: "#/registros/eventos" }[kind], "Tipo de registro"),
    h("div.stack", h("div.row", search(f.q, (v) => { f.q = v.trim(); clearTimeout(wait); wait = setTimeout(reload, 300); }, people ? K.ph : "Buscar site"), seg(K.states, "", (v) => { f.status = v; reload(); }, "Resultado")), h("section.panel", box, foot)));
  reload(); on("live", () => { if (S.live && live) reload(); else if (rows.length) paint(); }, ctx.signal);   // back in contact: fetch what was missed
  // Batched: a busy firewall sends many lines a second.
  on("log:" + K.stream, (r) => { if (refused || !K.match(r, f)) return; if (live) buffer.push(r); else held++; }, ctx.signal);
  ctx.every(1000, () => { if (!buffer.length || !live || !ready) { if (!live && held) paint(); return; } const seen = new Set(rows.map((r) => r.id)); rows = [...buffer.reverse().filter((r) => r.id == null || !seen.has(r.id)), ...rows].slice(0, MAX); buffer = []; paint(); });
}
