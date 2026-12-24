// S09
import { h, mount, head, table, tag, tabs, sheet, empty, panel, load, btn, note, search } from "../ui.js";
import { api } from "../api.js";
import { S, on, edit, canEdit, seesClients, newId, saveItem, ifName, ifOpts, roleName } from "../state.js";
import { actions, addBtn, onOff } from "../crud.js";
import { V, bps, dateTime, plural } from "../format.js";

const TABS = [["#/rede", "Portas de rede"], ["#/rede/dhcp", "DHCP"], ["#/rede/aparelhos", "IPs entregues"], ["#/rede/rotas", "Rotas"]];
const ifs = (c) => c.interfaces, routes = (c) => c.static_routes, scopes = (c) => c.dhcp;
const MODE = { static: "IP fixo", dhcp: "Automático (DHCP)", pppoe: "Discagem PPPoE", unmanaged: "Definido no Debian" };

export default function (root, ctx) {
  const tab = ctx.params[0] || "", body = h("div.stack"), acts = h("div.row");
  mount(root, head("Rede e DHCP", "As portas deste equipamento e os endereços entregues aos computadores.", acts), tabs(TABS, "#/rede" + (tab && "/" + tab), "Partes desta tela"), body);
  ({ "": ports, dhcp, aparelhos: devices, rotas: statics }[tab] || ports)(body, ctx, acts);
}

function portForm(x, devs) {
  const ha = S.draft.ha.enabled, taken = new Set(ifs(S.draft).filter((i) => i.id !== x?.id).map((i) => i.device)), port = (v) => v.kind === "port", stat = (v) => v.mode === "static";
  const v = structuredClone(x || { role: "lan", mode: "static", kind: "port", members: [] }); v.vlan = !!v.vlan_id; v.aa = v.addresses?.a || []; v.ab = v.addresses?.b || [];
  const opts = devs.filter((d) => !taken.has(d.device)).map((d) => [d.device, `${d.device} (${d.mac})${d.up ? "" : ", sem cabo"}`]); if (x && !opts.some((o) => o[0] === x.device)) opts.unshift([x.device, x.device]);
  const wans6 = ifs(S.draft).filter((i) => i.role === "wan" && i.ipv6 === "auto" && i.id !== x?.id), inside = (o) => ["lan", "opt"].includes(o.role);
  const parts = (from) => ifs(S.draft).filter((i) => i.id !== x?.id && i.ipv6_from === from).map((i) => i.ipv6_subnet), free = Array.from({ length: 256 }, (_, n) => n).find((n) => !wans6.some((w) => parts(w.id).includes(n)));
  v.ipv6 ??= "none"; v.ipv6_from ??= null; if (!v.ipv6_from) v.ipv6_subnet = free;
  sheet(x ? `Editar ${ifName(x.id)}` : "Nova porta de rede", [
    { k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Rede do cartório" }, { k: "role", label: "Função", type: "seg", opts: ["lan", "wan", "sync", "opt"].map((r) => [r, roleName(r)]) },
    { k: "device", label: "Porta física", type: "select", opts, req: true, if: (o) => port(o) && !o.vlan }, { k: "vlan", label: "É uma VLAN", type: "switch", if: port, off: false },
    { k: "vlan_parent", label: "Porta que carrega a VLAN", type: "select", opts: devs.map((d) => [d.device, d.device]), req: true, if: (o) => port(o) && o.vlan, off: null }, { k: "vlan_id", label: "Número da VLAN", type: "number", min: 1, max: 4094, req: true, if: (o) => port(o) && o.vlan, off: null },
    { k: "mode", label: "Endereço", type: "select", opts: Object.entries(MODE) },
    { k: "aa", label: ha ? `IPs em ${S.draft.ha.nodes.a.name}` : "IPs", type: "list", rows: 2, req: true, check: V.cidr, ph: "192.168.0.2/24", if: stat, off: [] }, ...(ha ? [{ k: "ab", label: `IPs em ${S.draft.ha.nodes.b.name}`, type: "list", rows: 2, req: true, check: V.cidr, ph: "192.168.0.3/24", if: stat, off: [] }] : []),
    { k: "pppoe_user", label: "Usuário PPPoE", req: true, if: (o) => o.mode === "pppoe", off: "" }, { k: "pppoe_password", label: "Senha PPPoE", type: "password", req: true, if: (o) => o.mode === "pppoe", off: "", auto: "off" },
    { k: "ipv6", label: "IPv6 da operadora", type: "seg", opts: [["none", "Desligado"], ["auto", "Automático"]], if: (o) => o.role === "wan" && o.mode !== "unmanaged", off: "none", help: "Automático recebe o endereço e um prefixo para as redes internas. Para um IPv6 fixo, deixe desligado, escolha IP fixo em Endereço e escreva-o em IPs.",
      check: (m) => (m === "none" && x && (ifs(S.draft).some((i) => i.ipv6_from === x.id) || S.draft.gateways.some((g) => g.interface === x.id && g.address === "ra")) ? "Em uso. Tire antes o IPv6 das redes internas e o link com gateway IPv6 automático." : null) },
    { k: "ipv6_from", label: "IPv6 para os computadores", type: "select", opts: [[null, "Desligado"], ...wans6.map((w) => [w.id, `Prefixo de ${ifName(w.id)}`])], if: inside, off: null, help: wans6.length ? null : "Para usar, ligue antes o IPv6 automático na porta de internet." },
    { k: "ipv6_subnet", label: "Parte do prefixo (0 a 255)", type: "number", min: 0, max: 255, req: true, if: (o) => inside(o) && !!o.ipv6_from, off: 0, help: "Cada rede interna usa um número diferente.", check: (n, o) => (parts(o.ipv6_from).includes(n) ? "Outra rede já usa este número." : null) },
    { k: "ipv6_note", type: "note", if: (o) => inside(o) && !!o.ipv6_from, label: note("warn", "Os grupos de sites reconhecem cada computador pelo IPv4. No IPv6, todos seguem o grupo padrão, inclusive os liberados do filtro. O DNS continua sendo entregue só pelo IPv4.") },
    { k: "kind", label: "Tipo", type: "seg", opts: [["port", "Porta única"], ["bridge", "Ponte entre portas"], ["bond", "Portas agregadas"]], more: true }, { k: "members", label: "Portas que fazem parte", type: "checks", opts: devs.map((d) => [d.device, d.device]), req: true, if: (o) => o.kind !== "port", off: [], more: true },
    { k: "ipv6_ra", label: "Anunciar o IPv6 fixo aos computadores", type: "switch", more: true, if: (o) => !o.ipv6_from, off: false }, { k: "mtu", label: "Tamanho máximo do pacote (MTU)", type: "number", min: 1280, max: 9216, ph: "padrão", more: true },
  ], v, ({ vlan, aa, ab, ...o }) => edit((c) => {
    const id = x?.id || newId("if").slice(0, 11), n = ifs(c).filter((i) => i.kind === o.kind).length;
    if (vlan) o.device = `${o.vlan_parent}.${o.vlan_id}`; else if (o.kind !== "port") o.device = x?.kind === o.kind ? x.device : `${o.kind === "bridge" ? "br" : "bond"}${n}`;
    saveItem(ifs(c), { enabled: true, ...x, ...o, id, addresses: o.mode === "static" ? { a: aa, ...(ab?.length ? { b: ab } : {}) } : {} });
  }), { intro: note("warn", "Mudar o IP da porta por onde você acessa derruba esta página. Sem confirmação em 60 segundos, tudo volta.") });
}
function ports(body, ctx, acts) {
  let devs = [], error = null; const box = h("div");
  const open = (x) => portForm(x, devs), live = (i) => S.status?.interfaces.find((s) => s.id === i.id);
  const draw = () => {
    mount(acts, addBtn("Nova porta", () => open()));
    mount(box, panel(null, table([{ label: "", cls: "keep", cell: (i) => onOff(ifName(i.id), ifs, i) }, { label: "Porta", full: true, cell: (i) => [h("strong", ifName(i.id)), h("span.sub", `${i.device}${i.members.length ? ` (${i.members.join(", ")})` : ""} · ${MODE[i.mode]}${i.ipv6 === "auto" ? " · IPv6 automático" : i.ipv6_from ? ` · IPv6 de ${ifName(i.ipv6_from)}` : ""}`), i.ipv6 === "auto" && !S.draft.gateways.some((g) => g.interface === i.id && g.address === "ra") && h("a.small", { href: "#/links" }, "Falta o link: crie um com gateway IPv6 automático")] }, { label: "Função", cell: (i) => tag(roleName(i.role), "", { wan: "globe", lan: "net", sync: "swap", opt: "net" }[i.role]) },
      { label: "Conexão", cell: (i) => { const s = live(i); return !s ? h("span.muted", "–") : s.up ? tag("Conectada", "good") : tag("Sem conexão", "bad"); } }, { label: "Endereços agora", cell: (i) => { const a = live(i)?.addresses || i.addresses.a || []; return a.length ? a.map((x) => h("div", x)) : "–"; } },
      { label: "Tráfego", cell: (i) => { const s = live(i); return s ? [h("div.nowrap", `Recebe ${bps(s.rx_bps)}`), h("div.nowrap.muted", `Envia ${bps(s.tx_bps)}`)] : "–"; } }, { label: "", cls: "act", cell: (i) => actions(ifName(i.id), ifs, i, open) }], ifs(S.draft),
    { rowProps: (i) => ({ class: i.enabled ? null : "off" }), empty: empty("Nenhuma porta configurada", "Diga ao ARGOS qual porta é a internet e qual é a rede interna.", addBtn("Nova porta", () => open())) }), { flush: true }), error && note("warn", `Não foi possível listar as portas físicas. ${error.message}`));
  };
  mount(body, box); ctx.draw(draw); on("status", () => box.contains(document.activeElement) || draw(), ctx.signal);
  api("system/devices").then((d) => (devs = d)).catch((e) => { error = e; if (!ctx.signal.aborted) draw(); });
}

const scopeForm = (x) => sheet(x ? "Editar faixa" : "Nova faixa DHCP", [{ k: "interface", label: "Rede", type: "select", opts: ifOpts(["lan", "opt"]), req: true }, { k: "range_start", label: "Primeiro IP", req: true, check: V.ip4, ph: "192.168.0.100" }, { k: "range_end", label: "Último IP", req: true, check: V.ip4, ph: "192.168.0.200" }, { k: "netmask", label: "Máscara", req: true, check: V.ip4 },
  { k: "router", label: "Gateway entregue", nul: true, check: V.ip4, ph: "automático", more: true, help: "Vazio usa o IP virtual desta rede ou, sem ele, o IP do firewall." }, { k: "dns", label: "Servidores DNS entregues", type: "list", rows: 2, check: V.ip4, more: true, help: "Vazio usa o ARGOS, que é o que aplica o bloqueio de sites." },
  { k: "domain", label: "Domínio da rede", req: true, check: V.domain, more: true }, { k: "lease_minutes", label: "Validade do endereço (minutos)", type: "number", min: 2, max: 43200, req: true, more: true }], x || { interface: ifOpts(["lan"])[0]?.[0], netmask: "255.255.255.0", domain: "lan", lease_minutes: 720 }, (v) => edit((c) => saveItem(scopes(c), { enabled: true, reservations: [], ...x, ...v, id: x?.id || newId("d") })));
function reserveForm(scope, r, preset) {
  const list = (c) => scopes(c).find((s) => s.id === scope.id).reservations;
  sheet(r ? "Editar reserva" : "Reservar um IP", [{ k: "description", label: "Descrição", len: 200 }, { k: "mac", label: "Endereço MAC", req: true, check: V.mac, map: (s) => s.replace(/-/g, ":").toLowerCase(), ph: "3c:52:82:10:aa:01" }, { k: "address", label: "IP", req: true, check: V.ip4 }, { k: "hostname", label: "Nome na rede", map: (s) => s.toLowerCase(), check: (v) => (/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(v) ? null : "Use letras sem acento, números e hífen.") }], r || preset || {},
    (v) => edit((c) => saveItem(list(c), { enabled: true, ...r, ...v, id: r?.id || newId("m") })));
}
function dhcp(body, ctx, acts) {
  ctx.draw(() => {
    mount(acts, addBtn("Nova faixa", () => scopeForm())); const all = scopes(S.draft);
    mount(body, all.length ? all.map((s) => { const list = (c) => scopes(c).find((x) => x.id === s.id).reservations, name = (r) => r.description || r.hostname || r.mac;
      return panel(ifName(s.interface), table([{ label: "", cls: "keep", cell: (r) => onOff(name(r), list, r) }, { label: "Aparelho", cell: (r) => h("strong", name(r)) }, { label: "IP", cell: (r) => r.address }, { label: "MAC", cell: (r) => r.mac }, { label: "", cls: "act", cell: (r) => actions(name(r), list, r, (y) => reserveForm(s, y)) }], s.reservations,
        { rowProps: (r) => ({ class: r.enabled ? null : "off" }), empty: h("p.muted", { style: { padding: "0 18px 18px" } }, "Nenhuma reserva. Reserve um IP para impressoras e servidores, ou faça isso em IPs entregues.") }), { flush: true, sub: `De ${s.range_start} a ${s.range_end}, ${plural(s.reservations.length, "reserva", "reservas")}`,
        actions: [onOff(`DHCP em ${ifName(s.interface)}`, scopes, s), addBtn("Reservar IP", () => reserveForm(s), "sm"), actions(`DHCP em ${ifName(s.interface)}`, scopes, s, scopeForm)] }); }) : panel(null, empty("O DHCP está desligado", "Ative para o ARGOS distribuir os IPs da rede. Antes, desligue o DHCP do roteador ou servidor atual.", addBtn("Nova faixa", () => scopeForm()))));
  });
}
function devices(body, ctx) {
  let q = "", rows = []; const box = h("div");
  const reserve = (l) => { const n = (ip) => ip.split(".").reduce((a, b) => a * 256 + +b, 0), s = scopes(S.draft).find((s) => ((n(s.range_start) ^ n(l.address)) & n(s.netmask)) === 0) || scopes(S.draft)[0]; if (s) reserveForm(s, null, { mac: l.mac, address: l.address, hostname: l.hostname }); };
  const known = (l) => l.static || scopes(S.draft).some((s) => s.reservations.some((r) => r.mac.toLowerCase() === l.mac.toLowerCase()));
  const draw = () => table([{ label: "Aparelho", cell: (l) => h("strong", l.hostname || "Sem nome") }, { label: "IP", cell: (l) => !seesClients() ? l.address : h("a", { href: `#/registros/dns/${l.address}`, title: "Ver consultas" }, l.address) }, { label: "MAC", cell: (l) => l.mac }, { label: "Validade", cell: (l) => (known(l) ? tag("IP reservado", "info", "check") : dateTime(l.expires)) }, { label: "", cls: "act", cell: (l) => canEdit() && !known(l) && scopes(S.draft).length > 0 && btn("Reservar este IP", () => reserve(l), { kind: "ghost sm", k: l.mac }) }],
    rows.filter((l) => !q || `${l.hostname} ${l.address} ${l.mac}`.toLowerCase().includes(q)), { empty: q ? empty("Nenhum aparelho combina com o filtro") : empty("Nenhum aparelho recebeu IP", "Os aparelhos aparecem aqui quando pegam um endereço do DHCP do ARGOS.") });
  mount(body, h("div.row", search("", (v) => { q = v.toLowerCase(); mount(box, draw()); }, "Filtrar por nome, IP ou MAC")), panel(null, box, { flush: true, foot: seesClients() && "Clique no IP para ver os sites que o aparelho consultou." }));
  load(box, () => api("dhcp/leases"), (r) => { rows = r; return draw(); }, ctx.signal); on("draft", () => rows.length && mount(box, draw()), ctx.signal);
}
const routeForm = (x) => sheet(x ? "Editar rota" : "Nova rota", [{ k: "description", label: "Descrição", len: 200, ph: "Ex.: Unidade do centro" }, { k: "network", label: "Rede de destino", req: true, check: V.net, ph: "10.20.0.0/16" }, { k: "via", label: "Pelo roteador", req: true, check: V.ip, ph: "192.168.0.250" }], x || {}, (v) => edit((c) => saveItem(routes(c), { enabled: true, ...x, ...v, id: x?.id || newId("t") })));
function statics(body, ctx, acts) {
  ctx.draw(() => { mount(acts, addBtn("Nova rota", () => routeForm())); mount(body, panel(null, table([{ label: "", cls: "keep", cell: (r) => onOff(r.network, routes, r) }, { label: "Rede de destino", cell: (r) => h("strong", r.network) }, { label: "Pelo roteador", cell: (r) => r.via }, { label: "Descrição", cell: (r) => r.description || "–" }, { label: "", cls: "act", cell: (r) => actions(r.network, routes, r, routeForm) }], routes(S.draft),
    { rowProps: (r) => ({ class: r.enabled ? null : "off" }), empty: empty("Nenhuma rota fixa", "Só é preciso quando outra rede fica atrás de um roteador interno, como uma filial.", addBtn("Nova rota", () => routeForm())) }), { flush: true })); });
}
