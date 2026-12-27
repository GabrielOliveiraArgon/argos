// S03
import { v6 } from "./links.js";
import { h, mount, head, btn, iconBtn, table, tag, tabs, search, toggle, sheet, empty, icon, ask, toast, note } from "../ui.js";
import { api } from "../api.js";
import { S, edit, canEdit, newId, saveItem, dropItem, ifName, ifOpts, gwName } from "../state.js";
import { V, bytes, compact, hours } from "../format.js";
import { SERVICES, asksPorts, protoName, serviceOf, serviceOpts, serviceFields, serviceValue, withService } from "../ports.js";

export const ACTION = { allow: ["Permitir", "good", "check"], drop: ["Bloquear", "bad", "block"], reject: ["Recusar", "warn", "reject"] };
const DAYS = ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"];
export const aliasName = (id) => { const a = S.draft.firewall.aliases.find((x) => x.id === id); return a?.description || id; };
const place = (e, ifs, any) => {
  const what = [...e.address_aliases.map(aliasName), ...e.addresses];
  const text = what.length ? (e.invert ? "Todos menos " : "") + what.slice(0, 3).join(", ") + (what.length > 3 ? ` e mais ${what.length - 3}` : "") : null;
  const where = ifs.map((i) => ifName(i)).join(", ");
  return [text || where || any, text && where && h("span.sub", where)];
};
const ports = (r) => { const p = [...r.destination.port_aliases.map(aliasName), ...r.destination.ports], s = [...r.source.port_aliases.map(aliasName), ...r.source.ports], known = serviceOf(r), raw = `${protoName(r.protocol)}${p.length ? " " + p.join(", ") : ""}`; return [known?.ports ? known.name : raw, known?.ports && h("span.sub", raw), s.length > 0 && h("span.sub", `saindo da porta ${s.join(", ")}`)]; };
const lasting = () => ({ k: "lasting", type: "note", label: h("p.muted", "Vale para conexões novas; as já abertas continuam até terminar.") });
export const ruleName = (r) => r.description || `${ACTION[r.action][0]} ${serviceOf(r)?.name || protoName(r.protocol)}`;

function ruleForm(rule, dir) {
  const fresh = !rule, v = structuredClone(rule || { action: "allow", direction: dir, protocol: "any", family: "any", interfaces: dir === "input" ? [] : ["lan"].filter((i) => S.draft.interfaces.some((x) => x.id === i)), out_interfaces: [], source: {}, destination: {}, gateway: null, log: false });
  Object.assign(v, serviceValue(v)); v.sched = !!v.schedule; v.schedule ??= { days: [0, 1, 2, 3, 4], start: "08:00", end: "18:00" };
  const al = (kind) => S.draft.firewall.aliases.filter((a) => (a.kind === "port") === (kind === "port")).map((a) => [a.id, a.description || a.id]);
  const fwd = dir !== "input", hp = asksPorts;
  sheet(fresh ? "Nova regra" : "Editar regra", [
    { k: "description", label: "Descrição", ph: "Ex.: Impressoras sem internet", len: 200 },
    { k: "action", label: "Ação", type: "seg", opts: [["allow", "Permitir"], ["drop", "Bloquear"], ["reject", "Recusar"]], help: "Bloquear descarta em silêncio. Recusar avisa quem tentou, e o programa desiste na hora." },
    { ...lasting(), if: (o) => o.action !== "allow" },
    { k: "interfaces", label: "Entra por", type: "checks", opts: ifOpts(), help: "Nenhuma marcada vale para todas." },
    ...(fwd ? [{ k: "out_interfaces", label: "Sai por", type: "checks", opts: ifOpts(), help: "Nenhuma marcada vale para todas." }] : []),
    ...serviceFields(),
    { k: "destination.ports", label: "Portas de destino", type: "list", rows: 2, ph: "443\n5000-5100", check: V.port, if: hp, off: [], help: "Uma por linha ou separadas por vírgula. Vazio vale para todas." },
    ...(al("port").length ? [{ k: "destination.port_aliases", label: "Grupos de portas de destino", type: "checks", opts: al("port"), if: hp, off: [] }] : []),
    { k: "source.addresses", label: "Origem", type: "list", rows: 2, ph: "192.168.0.50", check: V.net, help: "IPs ou redes. Vazio vale para qualquer origem." },
    ...(al("address").length ? [{ k: "source.address_aliases", label: "Grupos de origem", type: "checks", opts: al("address") }] : []),
    { k: "destination.addresses", label: "Destino", type: "list", rows: 2, ph: "203.0.113.10", check: V.net, help: "IPs ou redes. Vazio vale para qualquer destino." },
    ...(al("address").length ? [{ k: "destination.address_aliases", label: "Grupos de destino", type: "checks", opts: al("address") }] : []),
    { k: "source.invert", label: "Todos menos a origem informada", type: "switch", more: true }, { k: "destination.invert", label: "Todos menos o destino informado", type: "switch", more: true },
    { k: "source.ports", label: "Portas de origem", type: "list", rows: 2, check: V.port, if: hp, off: [], more: true, help: "Raramente necessário." },
    { k: "family", label: "Versão do IP", type: "seg", opts: [["any", "Ambas"], ["ipv4", "IPv4"], ["ipv6", "IPv6"]], more: true },
    ...(fwd ? [{ k: "gateway", label: "Usar sempre o link", type: "select", opts: [[null, "Automático"], ...S.draft.gateways.map((g) => [g.id, gwName(g.id)])], more: true, help: "Se o link escolhido cair, o tráfego segue pelo que estiver no ar." }] : []),
    ...(fwd && S.draft.interfaces.some((i) => i.ipv6 === "auto") ? [{ k: "gateway6", type: "note", more: true, if: (o) => o.action === "allow" && S.draft.gateways.some((g) => g.id === o.gateway && !v6(g)), label: note("warn", "O IPv6 deste computador continua saindo pelo link padrão. Crie também uma regra para o gateway IPv6.") }] : []),
    ...(S.draft.qos.classes.length ? [{ k: "qos_class", label: "Prioridade de banda", type: "select", opts: [[null, "Padrão"], ...S.draft.qos.classes.map((c) => [c.id, c.description || c.id])], more: true }] : []),
    { k: "sched", label: "Valer só em certos horários", type: "switch", more: true },
    { k: "schedule.days", label: "Dias", type: "checks", opts: DAYS.map((d, i) => [i, d]), if: (x) => x.sched, req: true, more: true },
    { k: "schedule.start", label: "Das", type: "time", if: (x) => x.sched, req: true, more: true }, { k: "schedule.end", label: "Até", type: "time", if: (x) => x.sched, req: true, more: true, help: "Se for menor que o início, vale até o dia seguinte." }, { k: "schedule.also", label: "Outros horários no mesmo dia", type: "list", rows: 2, ph: "13:00-18:00", check: V.spans, help: "Um por linha, para pular o almoço, por exemplo.", if: (x) => x.sched, more: true },
    { k: "max_conn_per_source", label: "Máximo de conexões por origem", type: "number", min: 1, max: 1000000, more: true, ph: "sem limite" },
    { k: "log", label: "Registrar no histórico", type: "switch", more: true, help: "Cada conexão que cair nesta regra aparece em Registros." },
  ], v, (x) => edit((c) => {
    const { sched, service, number, ...r } = withService(x); if (!sched) r.schedule = null;
    const item = { ...(rule || { id: newId("r"), enabled: true, direction: dir }), ...r, source: { ...rule?.source, ...r.source }, destination: { ...rule?.destination, ...r.destination } };
    // A new rule goes first: first match wins, so at the end it would sit behind "allow everything".
    fresh ? c.firewall.rules.unshift(item) : saveItem(c.firewall.rules, item);
  }), { danger: !fresh && { label: "Remover", run: () => remove(rule) } });
}
async function remove(r) { if (await ask("Remover regra", `A regra “${ruleName(r)}” será removida quando você aplicar as alterações.`, "Remover")) edit((c) => dropItem(c.firewall.rules, r.id)).catch((e) => toast(e.message, "bad")); }

/** F01: block a port in one small form. */
const own = (v) => v.service === "custom";
export function blockPort() {
  const lan = S.draft.interfaces.filter((i) => ["lan", "opt"].includes(i.role)).map((i) => i.id), wan = S.draft.interfaces.filter((i) => i.role === "wan").map((i) => i.id);
  sheet("Bloquear porta", [
    { k: "service", label: "Serviço", type: "select", opts: [["custom", "Informar a porta"], ...serviceOpts()] },
    { k: "ports", label: "Portas", type: "list", rows: 2, req: true, check: V.port, ph: "3389", if: own, help: "Uma porta, várias ou uma faixa como 5000-5100." },
    { k: "protocol", label: "Protocolo", type: "seg", opts: [["tcp_udp", "TCP e UDP"], ["tcp", "Só TCP"], ["udp", "Só UDP"]], if: own },
    { k: "to", label: "Impedir o acesso", type: "seg", opts: [["wan", "à internet"], ["any", "a qualquer destino"]] },
    { k: "who", label: "Para quem", type: "seg", opts: [["all", "Toda a rede"], ["some", "Só alguns IPs"]] },
    { k: "addresses", label: "IPs ou redes", type: "list", rows: 2, req: true, check: V.net, ph: "192.168.0.50", if: (v) => v.who === "some", off: [] },
    { k: "log", label: "Registrar as tentativas", type: "switch" }, lasting(),
  ], { service: "custom", protocol: "tcp_udp", to: "wan", who: "all", log: true }, (v) => { const known = SERVICES[v.service]; if (known) Object.assign(v, { protocol: known.protocol, ports: known.ports }); return edit((c) => c.firewall.rules.unshift({
    id: newId("r"), enabled: true, description: `${known ? known.name + ":" : "Porta"} ${v.ports.join(", ")} bloqueada${v.who === "some" ? " para " + v.addresses.slice(0, 2).join(", ") : ""}`.slice(0, 200), action: "drop", direction: "forward", interfaces: lan, out_interfaces: v.to === "wan" ? wan : [], protocol: v.protocol, source: { addresses: v.addresses }, destination: { ports: v.ports }, log: v.log })); },
  { label: "Bloquear", intro: note("", "Conexões vindas da internet já são bloqueadas por padrão. Aqui você impede que computadores da rede usem a porta.") });
}

export default function (root, ctx) {
  const input = ctx.params[0] === "firewall", mark = ctx.params[1], dir = input ? "input" : "forward";
  let q = "", counters = {}, drag = null; const list = h("div.panel"), acts = h("div.row");
  mount(root, head("Regras do firewall", "A primeira regra que combina decide, de cima para baixo. O que não combina com nenhuma é bloqueado.", acts),
    tabs([["#/regras", "Tráfego entre redes"], ["#/regras/firewall", "Acesso ao próprio ARGOS"]], input ? "#/regras/firewall" : "#/regras", "Tipo de regra"),
    h("div.stack", h("div.row", search("", (v) => { q = v.toLowerCase(); draw(); }, "Filtrar por descrição, IP ou porta")), list));
  const move = (id, to) => edit((c) => {
    const rs = c.firewall.rules, own = rs.filter((r) => r.direction === dir), from = own.findIndex((r) => r.id === id);
    if (to < 0 || to >= own.length || from === to) return;
    const [r] = own.splice(from, 1); own.splice(to, 0, r);
    c.firewall.rules = rs.map((x) => (x.direction === dir ? own.shift() : x));
  }).catch((e) => toast(e.message, "bad"));
  const draw = () => {
    const ok = canEdit(), all = S.draft.firewall.rules.filter((r) => r.direction === dir), rows = all.filter((r) => !q || JSON.stringify([r, ruleName(r), r.interfaces.map((i) => ifName(i))]).toLowerCase().includes(q)), sortable = ok && !q;
    mount(acts, ok && !input && btn("Bloquear porta", blockPort, { ic: "block", k: "block" }), ok && btn("Nova regra", () => ruleForm(null, dir), { kind: "primary", ic: "plus", k: "new" }));
    const none = q ? empty("Nenhuma regra combina com o filtro", "Apague o filtro para ver todas.") : empty(input ? "Só os acessos essenciais estão liberados" : "Nenhuma regra ainda", input ? "O painel e o SSH pela rede interna, DNS e DHCP funcionam sem regra. Crie uma para liberar algo a mais." : "Sem regras, nada passa entre as redes. Comece liberando a rede interna para a internet.", ok && btn("Nova regra", () => ruleForm(null, dir), { kind: "primary", ic: "plus" }));
    mount(list, table([
      { label: "", cls: "keep", cell: (r) => [sortable && h("span.grip", { title: "Arraste para mudar a ordem" }, icon("grip")), " ", toggle(`Regra ${ruleName(r)} ligada`, r.enabled, (on, el) => edit((c) => { c.firewall.rules.find((x) => x.id === r.id).enabled = on; }).catch((e) => { el.checked = !on; toast(e.message, "bad"); }), { disabled: !ok })] },
      { label: "Ação", cell: (r) => tag(...ACTION[r.action]) },
      { label: "Regra", full: true, cell: (r) => [ok ? h("button.rowlink", { type: "button", "data-k": "e" + r.id, onclick: () => ruleForm(r, dir) }, ruleName(r)) : h("strong", ruleName(r)),
        h("span.sub", [r.schedule && `${r.schedule.days.length === 7 ? "todos os dias" : r.schedule.days.map((d) => DAYS[d]).join(", ")}, das ${hours(r.schedule)}`, r.gateway && `sempre por ${gwName(r.gateway)}`, r.log && "com registro", r.max_conn_per_source && `até ${r.max_conn_per_source} conexões por origem`].filter(Boolean).join(" · "))] },
      { label: "Origem", cell: (r) => place(r.source, r.interfaces, "Qualquer") }, { label: "Destino", cell: (r) => (input ? place(r.destination, [], "Este firewall") : place(r.destination, r.out_interfaces, "Qualquer")) }, { label: "Serviço", cell: ports },
      { label: "Uso", cls: "r", cell: (r) => { const c = counters[r.id]; return h("span", { "data-count": r.id }, c ? bytes(c.bytes) : "–", h("span.sub", c ? `${compact(c.packets)} pacotes` : "")); } },
      ...(ok ? [{ label: "", cls: "act", cell: (r) => { const i = all.indexOf(r); return [sortable && iconBtn("up", `Subir a regra ${ruleName(r)}`, () => move(r.id, i - 1), { disabled: i === 0, k: "u" + r.id }), sortable && iconBtn("down", `Descer a regra ${ruleName(r)}`, () => move(r.id, i + 1), { disabled: i === all.length - 1, k: "d" + r.id }), iconBtn("trash", `Remover a regra ${ruleName(r)}`, () => remove(r), { k: "x" + r.id })]; } }] : []),
    ], rows, { empty: none, caption: "Regras em ordem de avaliação", rowProps: (r) => ({ class: [r.enabled ? "" : "off", r.id === mark ? "mark" : ""].join(" ").trim() || null, draggable: sortable ? "true" : null,
      ondragstart: (e) => { drag = r.id; e.currentTarget.classList.add("dragging"); e.dataTransfer.effectAllowed = "move"; }, ondragend: (e) => { drag = null; e.currentTarget.classList.remove("dragging"); },
      ondragover: (e) => { if (drag && drag !== r.id) { e.preventDefault(); e.currentTarget.classList.add("over"); } }, ondragleave: (e) => e.currentTarget.classList.remove("over"), ondrop: (e) => { e.preventDefault(); e.currentTarget.classList.remove("over"); if (drag) move(drag, all.indexOf(r)); } }) }),
    h("footer.row", icon("block"), h("span", "Todo o resto é bloqueado", S.draft.firewall.log_default_drop ? " e registrado." : ".")));
    list.querySelector("tr.mark")?.scrollIntoView({ block: "center" });
  };
  ctx.draw(draw);
  const poll = async () => { try { counters = await api("rules/counters"); } catch { return; } if (!ctx.signal.aborted) for (const el of list.querySelectorAll("[data-count]")) { const c = counters[el.dataset.count]; mount(el, c ? bytes(c.bytes) : "–", h("span.sub", c ? `${compact(c.packets)} pacotes` : "")); } };
  poll(); ctx.every(5000, poll);
}
