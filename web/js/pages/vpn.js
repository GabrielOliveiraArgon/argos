// VPN: people working from home, other offices, and links to a server elsewhere.
import { h, mount, head, table, tag, tabs, sheet, dialog, empty, panel, note, kv, btn, iconBtn, ask, busy, toast, icon } from "../ui.js";
import { api } from "../api.js";
import { S, edit, canEdit, changes, loadConfig, ifOpts, gwName, ifName, newId, saveItem } from "../state.js";
import { addBtn, needs, onOff, tryEdit } from "../crud.js";
import { V, isIp, isIp4, isDomain, data, stamp } from "../format.js";

const TABS = [["", "WireGuard"], ["openvpn", "Servidor OpenVPN"], ["conexoes", "Conexões OpenVPN"], ["ipsec", "IPsec"]].map(([p, t]) => ["#/vpn" + (p && "/" + p), t]);
const SECRET = "__secret__", vp = (c) => c.vpn, name = (x) => x.description || x.id, KEY = /^[A-Za-z0-9+/]{43}=$/;
const host = (v) => (v && !isIp(v) && !isDomain(v) ? "Informe um IP ou um nome, sem espaços." : null);
export const pem = (v) => (/-----BEGIN [\s\S]+-----END /.test(v) || v === SECRET ? null : "Cole o texto inteiro, com as linhas BEGIN e END.");
const insideNets = () => S.draft.interfaces.filter((i) => ["lan", "opt"].includes(i.role)).flatMap((i) => (i.addresses.a || []).filter((a) => isIp4(a.split("/")[0]))).map(network);
function network(a) { const [ip, p] = a.split("/"), size = 2 ** (32 - +p), n = Math.floor(ip.split(".").reduce((x, y) => x * 256 + +y, 0) / size) * size; return `${dotted(n)}/${p}`; }
function dotted(n) { return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join("."); }
/** Short id from the name: it becomes a device name and appears in notices. */
function vpnId(text) { const used = new Set(["wireguard", "openvpn", "openvpn_links", "ipsec"].flatMap((k) => vp(S.draft)[k].map((t) => t.id))), base = text.normalize("NFD").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 8) || "vpn"; let id = base, n = 2; while (used.has(id)) id = base + n++; return id; }
/** Tunnels start closed by the firewall: these are the rules that let them be useful. */
function rules(c, id, label, { inward, outward, internet }) {
  const v = "vpn_" + id, inside = c.interfaces.filter((i) => ["lan", "opt"].includes(i.role) && !c.portal.interfaces.includes(i.id)).map((i) => i.id), wan = c.interfaces.filter((i) => i.role === "wan").map((i) => i.id), add = (description, interfaces, out_interfaces) => c.firewall.rules.push({ id: newId("r"), enabled: true, description, action: "allow", direction: "forward", protocol: "any", interfaces, out_interfaces });
  if (inward) add(`${label}: acesso à rede do cartório`, [v], [...inside, ...(internet ? wan : [])]); if (outward) add(`${label}: saída da rede do cartório`, inside, [v]);
}
const open = [{ k: "inward", label: "Quem vem pela VPN acessa a rede do cartório", type: "switch", help: "Cria uma regra que você pode ajustar depois em Regras." }], both = [{ ...open[0], label: "O outro lado acessa a rede do cartório" }, { k: "outward", label: "A rede do cartório acessa o outro lado", type: "switch" }];
async function remove(key, t) {
  const v = "vpn_" + t.id, only = (r) => [r.interfaces, r.out_interfaces].some((l) => l.length === 1 && l[0] === v), n = S.draft.firewall.rules.filter(only).length;
  if (await ask("Remover VPN", `${name(t)} será removida quando você aplicar${n ? `, junto com ${n} regra(s) feitas só para ela` : ""}. Quem usa esta VPN perde a conexão.`, "Remover")) tryEdit((c) => { vp(c)[key] = vp(c)[key].filter((x) => x.id !== t.id); c.firewall.rules = c.firewall.rules.filter((r) => !only(r)); }).catch(() => {});
}
const acts = (key, t, form) => canEdit() && [iconBtn("edit", `Editar ${name(t)}`, () => form(t), { k: "e" + t.id }), iconBtn("trash", `Remover ${name(t)}`, () => remove(key, t), { k: "x" + t.id })];
const upTag = (x) => (!x ? tag("Sem informação", "") : x.up ? tag("Conectada", "good") : x.up === false ? tag("Sem conexão", "bad") : tag("Pronta", "info"));

// ---------- files for people ----------
async function profile(tunnel, who, label) {
  const p = await api(`vpn/profile/${encodeURIComponent(tunnel)}/${encodeURIComponent(who)}`), url = URL.createObjectURL(new Blob([p.content], { type: "application/octet-stream" }));
  const d = dialog("box", `Acesso de ${label}`, [p.qr ? [h("p", "No celular, abra o aplicativo WireGuard e leia o código. No computador, baixe o arquivo."), h("img.qr", { src: `data:image/svg+xml,${encodeURIComponent(p.qr)}`, alt: "Código QR do acesso", width: 240, height: 240 })] : h("p", "Baixe o arquivo e abra no aplicativo OpenVPN Connect."), note("warn", "Quem tiver este arquivo entra na VPN. Entregue só à pessoa certa e não envie por grupo.")], [btn("Fechar", () => d.close()), h("a.btn.primary", { href: url, download: p.filename }, icon("save"), "Baixar arquivo")]);
  d.addEventListener("close", () => setTimeout(() => URL.revokeObjectURL(url), 10000));
}
const profileBtn = (tunnel, p, applied) => S.session.role === "admin" && iconBtn("save", applied ? `Baixar o acesso de ${name(p)}` : `Aplique antes de baixar o acesso de ${name(p)}`, (e) => busy(e.currentTarget, () => profile(tunnel, p.id, name(p))), { disabled: !applied, k: "f" + p.id });
const isApplied = (key, t, list, p) => vp(S.base)[key].find((x) => x.id === t.id)?.[list].some((x) => x.id === p.id);

// ---------- WireGuard ----------
const publicHost = { k: "public_host", label: "Endereço do cartório na internet", req: true, check: host, ph: "cartorio.ddns.com.br", help: "Nome ou IP fixo que os aparelhos vão procurar. Se o IP muda, crie um nome em Serviços, DNS dinâmico." };
const through = { k: "all", label: "O que passa pela VPN", type: "seg", opts: [[false, "Só a rede do cartório"], [true, "Toda a internet do aparelho"]] };
const freeNet = (n) => { const used = JSON.stringify([S.draft.interfaces, S.draft.vpn]); while (used.includes(`10.${n}.0.`)) n--; return `10.${n}.0`; };
const wgForm = (x) => sheet(x ? "Editar VPN" : "Nova VPN WireGuard", [{ k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Acesso de casa" }, publicHost, through, ...(x ? [] : open), { k: "port", label: "Porta UDP", type: "number", min: 1, max: 65535, req: true, more: true }, { k: "address", label: "Endereço do ARGOS na VPN", req: true, check: V.cidr, more: true, help: "A rede da VPN precisa ser diferente da rede do cartório." }],
  x ? { ...x, all: x.client_networks.includes("0.0.0.0/0") } : { port: 51820, address: freeNet(99) + ".1/24", all: false, inward: true }, async ({ all, inward, ...o }) => {
    const id = x?.id || vpnId(o.description), key = x ? null : (await api("vpn/wireguard/keys", {})).private_key, was = x?.client_networks.includes("0.0.0.0/0");
    await edit((c) => { saveItem(vp(c).wireguard, { enabled: true, mtu: 1420, peers: [], ...x, ...o, id, private_key: x?.private_key || key, client_networks: x && was === all ? x.client_networks : all ? ["0.0.0.0/0"] : [network(o.address), ...insideNets()] }); if (!x) rules(c, id, o.description, { inward, internet: all }); });
  });
function nextAddress(t) { const [ip, p] = t.address.split("/"), size = 2 ** (32 - +p), base = Math.floor(ip.split(".").reduce((x, y) => x * 256 + +y, 0) / size) * size, used = new Set([ip, ...t.peers.map((q) => q.address)]); for (let i = 2; i < size - 1; i++) if (!used.has(dotted(base + i))) return dotted(base + i); return ""; }
const peerForm = (t, x) => sheet(x ? "Editar acesso" : "Novo acesso", [{ k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Celular da Ana" }, { k: "site", label: "Quem é", type: "seg", opts: [[false, "Uma pessoa"], [true, "Outra unidade"]] }, { k: "networks", label: "Redes do outro lado", type: "list", rows: 2, req: true, check: V.net, ph: "10.20.0.0/24", if: (v) => v.site, off: [] },
  { k: "endpoint", label: "Endereço do outro lado (opcional)", nul: true, if: (v) => v.site, off: null, ph: "filial.exemplo.com.br:51820", check: (v) => (/^.+:\d+$/.test(v) ? null : "Informe endereço e porta."), help: "Vazio: o outro lado é que liga para cá." }, { k: "address", label: "IP dentro da VPN", req: true, check: V.ip, more: true }, ...(x ? [] : [{ k: "public_key", label: "Chave pública do outro lado", more: true, check: (v) => (KEY.test(v) ? null : "A chave tem 44 caracteres e termina com =."), help: "Só se o outro lado já tem a própria chave. Vazio: o ARGOS cria as chaves e gera o arquivo." }])],
  x ? { ...x, site: x.networks.length > 0 } : { site: false, address: nextAddress(t) }, async ({ site, public_key, ...o }) => {
    const k = x || public_key ? null : await api("vpn/wireguard/keys", {}); await edit((c) => { const p = vp(c).wireguard.find((y) => y.id === t.id).peers; saveItem(p, { enabled: true, keepalive_s: 25, ...(x || { public_key: public_key || k.public_key, private_key: k?.private_key ?? null, preshared_key: k?.preshared_key ?? null }), ...o, id: x?.id || newId("p") }); });
  });
const who = (p) => [h("strong", name(p)), h("span.sub", p.networks?.length ? `unidade, redes ${p.networks.join(", ")}` : p.address || "")];
const seen = (r) => (!r ? h("span.muted", "–") : r.online ? tag("Conectado", "good") : [tag("Desconectado", ""), r.handshake && h("span.sub", `visto ${stamp(r.handshake)}`)]), traffic = (r) => (r ? [h("div.nowrap", `Recebeu ${data(r.rx)}`), h("div.nowrap.muted", `Enviou ${data(r.tx)}`)] : "–");
function wireguard(body, live) {
  const all = vp(S.draft).wireguard, peers = (t) => (c) => vp(c).wireguard.find((y) => y.id === t.id).peers;
  mount(body, needs("wireguard", "WireGuard"), all.length ? all.map((t) => panel(name(t), [table([{ label: "", cls: "keep", cell: (p) => onOff(name(p), peers(t), p) }, { label: "Quem", full: true, cell: (p) => who(p) }, { label: "Situação", cell: (p) => seen(live?.[t.id]?.peers[p.id]) }, { label: "Tráfego", cell: (p) => traffic(live?.[t.id]?.peers[p.id]) }, { label: "", cls: "act", cell: (p) => [p.private_key && profileBtn(t.id, p, isApplied("wireguard", t, "peers", p)), canEdit() && [iconBtn("edit", `Editar ${name(p)}`, () => peerForm(t, p), { k: "e" + p.id }), iconBtn("trash", `Remover ${name(p)}`, async () => { if (await ask("Remover acesso", `${name(p)} perde o acesso quando você aplicar.`, "Remover")) tryEdit((c) => { const l = peers(t)(c); l.splice(l.findIndex((y) => y.id === p.id), 1); }).catch(() => {}); }, { k: "x" + p.id })]] }], t.peers,
      { rowProps: (p) => ({ class: p.enabled ? null : "off" }), empty: empty("Ninguém tem acesso ainda", "Crie um acesso para cada aparelho. Se um for perdido, você remove só ele.", addBtn("Novo acesso", () => peerForm(t))) })],
    { flush: true, sub: `${t.public_host || "sem endereço na internet"}, porta ${t.port}`, actions: [onOff(name(t), (c) => vp(c).wireguard, t), t.peers.length > 0 && addBtn("Novo acesso", () => peerForm(t), "sm"), acts("wireguard", t, wgForm)], foot: live?.[t.id]?.public_key && h("span.break", `Chave pública deste lado: ${live[t.id].public_key}`) }))
    : panel(null, empty("Nenhuma VPN WireGuard", "A opção mais simples e rápida para trabalhar de casa: a pessoa lê um código no celular e pronto.", addBtn("Nova VPN", () => wgForm()))));
}

// ---------- OpenVPN server ----------
const ovForm = (x) => sheet(x ? "Editar servidor" : "Novo servidor OpenVPN", [{ k: "description", label: "Nome", req: true, len: 200 }, publicHost, through, ...(x ? [] : open), { k: "port", label: "Porta", type: "number", min: 1, max: 65535, req: true, more: true }, { k: "protocol", label: "Protocolo", type: "seg", opts: [["udp", "UDP"], ["tcp", "TCP"]], more: true, help: "UDP é mais rápido. TCP passa em redes que bloqueiam UDP." }, { k: "network", label: "Rede da VPN", req: true, check: V.net, more: true }],
  x ? { ...x, all: !x.push_networks.length } : { port: 1194, protocol: "udp", network: freeNet(98) + ".0/24", all: false, inward: true }, async ({ all, inward, ...o }) => {
    const id = x?.id || vpnId(o.description), ca = x ? {} : await api("vpn/openvpn/authority", {});
    await edit((c) => { saveItem(vp(c).openvpn, { enabled: true, clients: [], ...x, ...ca, ...o, id, push_networks: all ? [] : x?.push_networks.length ? x.push_networks : insideNets() }); if (!x) rules(c, id, o.description, { inward, internet: all }); });
  });
const clientForm = (t) => sheet("Novo acesso", [{ k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Notebook do Bruno" }], {}, async (o) => {
  const id = newId("c"), fresh = t.ca_key !== SECRET, made = await api("vpn/openvpn/client", { id, server: t.id, ...(fresh ? { ca_cert: t.ca_cert, ca_key: t.ca_key } : {}) });
  await edit((c) => vp(c).openvpn.find((y) => y.id === t.id).clients.push({ id, enabled: true, address: null, revoked: false, ...o, ...made }));
});
function server(body, live) {
  const all = vp(S.draft).openvpn, cl = (t) => (c) => vp(c).openvpn.find((y) => y.id === t.id).clients;
  const revoke = async (t, p) => { if (await ask("Cancelar acesso", `O certificado de ${name(p)} deixa de valer para sempre quando você aplicar. Para voltar, crie um acesso novo.`, "Cancelar acesso")) tryEdit((c) => { cl(t)(c).find((y) => y.id === p.id).revoked = true; }).catch(() => {}); };
  mount(body, needs("openvpn", "OpenVPN"), all.length ? all.map((t) => panel(name(t), table([{ label: "Quem", full: true, cell: (p) => who(p) }, { label: "Situação", cell: (p) => (p.revoked ? tag("Cancelado", "bad") : seen(live?.[t.id]?.peers[p.id])) }, { label: "Tráfego", cell: (p) => traffic(live?.[t.id]?.peers[p.id]) }, { label: "", cls: "act", cell: (p) => !p.revoked && [profileBtn(t.id, p, isApplied("openvpn", t, "clients", p)), canEdit() && iconBtn("block", `Cancelar o acesso de ${name(p)}`, () => revoke(t, p), { k: "x" + p.id })] }], t.clients,
      { rowProps: (p) => ({ class: p.revoked || !p.enabled ? "off" : null }), empty: empty("Ninguém tem acesso ainda", null, addBtn("Novo acesso", () => clientForm(t))) }),
    { flush: true, sub: `${t.public_host || "sem endereço na internet"}, porta ${t.port} ${t.protocol.toUpperCase()}`, actions: [onOff(name(t), (c) => vp(c).openvpn, t), t.clients.length > 0 && addBtn("Novo acesso", () => clientForm(t), "sm"), acts("openvpn", t, ovForm)] }))
    : panel(null, empty("Nenhum servidor OpenVPN", "Para quem já usa OpenVPN nos computadores. Para um acesso novo, o WireGuard é mais simples.", addBtn("Novo servidor", () => ovForm()))));
}

// ---------- OpenVPN links to a server elsewhere ----------
function importForm(x) {
  if (changes().length || S.pending) return toast("A importação aplica na hora. Aplique ou descarte antes as alterações que estão aguardando.", "warn");
  const file = h("input.input", { type: "file", accept: ".ovpn,.conf", "aria-label": "Arquivo .ovpn", onchange: async () => { const f = file.files[0]; if (!f) return; if (f.size > 100000) return toast("O arquivo é grande demais para ser um .ovpn.", "bad"); const t = d.querySelector("textarea"); t.value = await f.text(); t.dispatchEvent(new Event("input", { bubbles: true })); } });
  const d = sheet(x ? `Renovar ${name(x)}` : "Importar arquivo .ovpn", [{ k: "content", label: "Conteúdo do arquivo", type: "longtext", rows: 6, req: true, len: 100000, help: "Escolha o arquivo acima ou cole o texto." }, ...(x ? [] : [{ k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Monitoramento" }]), { k: "networks", label: "Redes do outro lado", type: "list", rows: 2, check: V.net, ph: "192.168.50.0/24", help: "Só o que estiver aqui vai pela VPN. As rotas do arquivo não são usadas sozinhas." },
    { k: "username", label: "Usuário da VPN", len: 128, help: x ? "Vazio mantém o atual." : "Só se a VPN pedir." }, { k: "password", label: "Senha da VPN", type: "password", len: 128, auto: "new-password" }, { k: "gateway", label: "Sair pelo link", type: "select", opts: [[null, x ? "Manter como está" : "O que estiver em uso"], ...S.draft.gateways.map((g) => [g.id, gwName(g.id)])] }],
  { networks: x?.networks || [] }, async (v) => {
    const send = { ...v, id: x?.id || vpnId(v.description) }; if (!send.gateway) delete send.gateway;
    summary(send, await api("vpn/openvpn/import", { ...send, check: true }));
  }, { label: "Conferir arquivo", intro: h("div.stack.tight", h("p.muted", "Use o arquivo com os certificados incluídos. No pfSense, é a opção Inline Configurations."), file) });
}
function summary(send, r) {
  const extra = r.file_networks.filter((n) => !r.networks.includes(n)), bad = r.errors.length > 0 || (r.needs_login && r.notes.some((n) => n.startsWith("Esta VPN pede"))), out = h("div");
  const ok = btn(r.replaces ? "Renovar e aplicar" : "Importar e aplicar", (e) => { const b = e.currentTarget; busy(b, async () => {
    if (changes().length || S.pending) throw new Error("Aplique ou descarte antes as alterações que estão aguardando.");
    try { await api("vpn/openvpn/import", { ...send, check: false, base_revision: S.revision }); } catch (x) { mount(out, note("bad", h("strong", x.message), x.errors.length > 0 && h("ul", x.errors.map((y) => h("li", y.message))))); return; }
    d.close(); await loadConfig(); location.hash = "/vpn/conexoes";
  }); }, { kind: "primary", disabled: bad });
  const d = dialog("sheet", r.replaces ? "Conferir a renovação" : "Conferir a importação", [out, bad && note("bad", h("strong", "Ainda não dá para importar"), h("ul", [...r.errors.map((e) => e.message), ...(r.errors.length ? [] : ["Esta VPN pede usuário e senha. Volte e informe os dois."])].map((m) => h("li", m)))),
    kv([["Servidor", `${r.server}, porta ${r.port} ${r.protocol.toUpperCase()}`], ["Certificado", r.certificate], ["Vence em", r.valid_until.split("-").reverse().join("/")], ["Redes pela VPN", r.networks.join(", ") || "nenhuma"], ["Link", r.gateway ? gwName(r.gateway) : "o que estiver em uso"], ["Chave extra", r.tls_key || "não usa"]]),
    extra.length > 0 && note("warn", h("strong", "O arquivo cita redes que não serão usadas"), h("p", `${extra.join(", ")}. Se precisar delas, volte e inclua em Redes do outro lado.`)), r.notes.map((n) => note("", n)), note("", "A VPN entra em teste na hora. Confirme em 60 segundos, ou tudo volta ao que era.")], [btn("Fechar", () => d.close()), ok]);
}
const linkForm = (x) => { const keep = x ? "Vazio mantém a atual." : null, area = { type: "longtext", rows: 4, len: 20000 }, v = x ? { ...x, key: "", tls: x.tls_crypt ? "crypt" : x.tls_auth ? "auth" : "none", tls_key: "" } : { protocol: "udp", port: 1194, auth: "SHA1", tls: "auth", tls_auth_direction: 1, fallback_cipher: null };
  sheet(x ? "Editar conexão" : "Nova conexão OpenVPN", [{ k: "description", label: "Nome", req: true, len: 200 }, { k: "server", label: "Servidor", req: true, check: host }, { k: "port", label: "Porta", type: "number", min: 1, max: 65535, req: true }, { k: "protocol", label: "Protocolo", type: "seg", opts: [["udp", "UDP"], ["tcp", "TCP"]] }, { k: "networks", label: "Redes do outro lado", type: "list", rows: 2, check: V.net, ph: "192.168.50.0/24" }, { k: "gateway", label: "Sair pelo link", type: "select", opts: [[null, "O que estiver em uso"], ...S.draft.gateways.map((g) => [g.id, gwName(g.id)])] },
    { k: "ca_cert", label: "Certificado da autoridade (CA)", ...area, req: true, check: pem }, { k: "cert", label: "Certificado deste firewall", ...area, req: true, check: pem }, { k: "key", label: "Chave privada", ...area, req: !x, check: pem, help: keep }, { k: "tls", label: "Chave extra", type: "seg", opts: [["auth", "tls-auth"], ["crypt", "tls-crypt"], ["none", "Não usa"]] }, { k: "tls_key", label: "Texto da chave extra", ...area, len: 2000, req: !x, check: pem, if: (o) => o.tls !== "none", off: "", help: keep }, { k: "tls_auth_direction", label: "Direção", type: "select", opts: [[1, "1"], [0, "0"], [null, "Sem direção"]], if: (o) => o.tls === "auth", off: 1 },
    { k: "auth", label: "Resumo (auth)", type: "select", opts: ["SHA1", "SHA256", "SHA384", "SHA512"].map((a) => [a, a]) }, { k: "auth_note", type: "note", label: note("warn", "Precisa ser igual ao do servidor. No pfSense, o normal é SHA256.") }, { k: "username", label: "Usuário (se pedir)", len: 128 }, { k: "password", label: "Senha", type: "password", len: 128, auto: "new-password", if: (o) => o.username, off: "", req: true }, { k: "fallback_cipher", label: "Cifra para servidor antigo", type: "select", more: true, opts: [[null, "Negociar"], ...["AES-256-CBC", "AES-192-CBC", "AES-128-CBC"].map((a) => [a, a])] }, { k: "legacy_lzo", label: "O servidor ainda usa compressão LZO", type: "switch", more: true }],
  v, ({ tls, tls_key, key, ...o }) => { const same = x && !tls_key && (tls === "none" || (tls === "crypt" ? x.tls_crypt : x.tls_auth)); if (tls !== "none" && !tls_key && !same) throw new Error("Cole o texto da chave extra."); const extra = tls_key || (tls === "crypt" ? x?.tls_crypt : x?.tls_auth); return edit((c) => saveItem(vp(c).openvpn_links, { enabled: true, ...x, ...o, key: key || x.key, tls_auth: tls === "auth" ? extra : null, tls_crypt: tls === "crypt" ? extra : null, id: x?.id || vpnId(o.description) })); }); };
function links(body, live) {
  const all = vp(S.draft).openvpn_links, add = canEdit() && [btn("Importar arquivo .ovpn", () => importForm(), { kind: all.length ? "sm" : "primary", ic: "save", k: "import" }), addBtn("Preencher à mão", () => linkForm(), all.length ? "sm" : "")];
  mount(body, needs("openvpn", "OpenVPN"), panel(null, table([{ label: "", cls: "keep", cell: (t) => onOff(name(t), (c) => vp(c).openvpn_links, t) }, { label: "Conexão", full: true, cell: (t) => [h("strong", name(t)), h("span.sub.break", `${t.server}, porta ${t.port} ${t.protocol.toUpperCase()}`)] }, { label: "Situação", cell: (t) => [upTag(live?.[t.id]), live?.[t.id]?.mute && h("span.sub", "conectada, mas o tráfego não volta direito")] }, { label: "Redes", cell: (t) => t.networks.join(", ") || "–" }, { label: "Link", cell: (t) => (t.gateway ? gwName(t.gateway) : "o que estiver em uso") },
    { label: "", cls: "act", cell: (t) => canEdit() && [vp(S.base).openvpn_links.some((y) => y.id === t.id) && iconBtn("refresh", `Renovar ${name(t)} com outro arquivo`, () => importForm(t), { k: "n" + t.id }), acts("openvpn_links", t, linkForm)] }], all, { rowProps: (t) => ({ class: t.enabled ? null : "off" }), empty: empty("Nenhuma conexão", "Liga este firewall a um servidor OpenVPN que já existe, como o do monitoramento.", add) }), { flush: true, actions: all.length > 0 && add }));
}

// ---------- IPsec ----------
const psk = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(24))));
const ipsecForm = (x) => sheet(x ? "Editar túnel" : "Novo túnel IPsec", [{ k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Unidade do centro" }, { k: "interface", label: "Sai pelo link", type: "select", opts: ifOpts(["wan"]) }, { k: "remote", label: "Endereço do outro lado", req: true, check: host }, { k: "local_networks", label: "Redes deste lado", type: "list", rows: 2, req: true, check: V.net }, { k: "remote_networks", label: "Redes do outro lado", type: "list", rows: 2, req: true, check: V.net, ph: "10.20.0.0/24" },
  { k: "psk", label: "Senha compartilhada", type: x ? "password" : "text", req: true, len: 128, auto: "new-password", check: (v) => (v === SECRET || /^[A-Za-z0-9+/=_-]{20,128}$/.test(v) ? null : "Use de 20 a 128 letras e números, sem espaços."), help: x ? null : "Copie para o equipamento do outro lado. Depois de salva ela não aparece mais." }, ...(x ? [] : both), { k: "local_id", label: "Identificação deste lado", more: true, check: host, ph: "o IP do link" }, { k: "remote_id", label: "Identificação do outro lado", more: true, check: host, ph: "o endereço dele" }, { k: "legacy_crypto", label: "Equipamento antigo", type: "switch", more: true, help: "Aceita uma criptografia mais fraca (AES-256, SHA-256, grupo 14)." }],
  x || { interface: ifOpts(["wan"])[0]?.[0], local_networks: insideNets(), psk: psk(), inward: true, outward: true }, ({ inward, outward, ...o }) => { const id = x?.id || vpnId(o.description); return edit((c) => { saveItem(vp(c).ipsec, { enabled: true, ...x, ...o, id }); if (!x) rules(c, id, o.description, { inward, outward }); }); });
const ipsec = (body, live) => mount(body, needs("ipsec", "IPsec"), panel(null, table([{ label: "", cls: "keep", cell: (t) => onOff(name(t), (c) => vp(c).ipsec, t) }, { label: "Túnel", full: true, cell: (t) => [h("strong", name(t)), h("span.sub.break", `${t.remote}, por ${ifName(t.interface)}`)] }, { label: "Situação", cell: (t) => upTag(live?.[t.id]) }, { label: "Redes", full: true, cell: (t) => `${t.local_networks.join(", ")} com ${t.remote_networks.join(", ")}` }, { label: "", cls: "act", cell: (t) => acts("ipsec", t, ipsecForm) }], vp(S.draft).ipsec,
  { rowProps: (t) => ({ class: t.enabled ? null : "off" }), empty: empty("Nenhum túnel IPsec", "Liga o cartório a roteadores e firewalls de outras marcas.", addBtn("Novo túnel", () => ipsecForm())) }), { flush: true, actions: vp(S.draft).ipsec.length > 0 && addBtn("Novo túnel", () => ipsecForm(), "sm") }));

export default function (root, ctx) {
  const views = { "": wireguard, openvpn: server, conexoes: links, ipsec }, tab = views[ctx.params[0]] ? ctx.params[0] : "", body = h("div.stack"), warn = h("div"); let live = null;
  mount(root, head("VPN", "Acesso seguro ao cartório de fora e ligação com outras unidades."), tabs(TABS, "#/vpn" + (tab && "/" + tab), "Partes desta tela"), h("div.stack", warn, body));
  const draw = () => views[tab](body, live); ctx.draw(draw);
  if (S.session.role !== "admin") return;
  const get = async () => { try { const s = await api("vpn/status"); live = s.tunnels; mount(warn, s.serving === false && S.base.ha.enabled && note("", "Este firewall está de reserva. As VPNs funcionam no principal."), s.warnings.map((w) => note("warn", w))); } catch (e) { mount(warn, note("", `Não foi possível ver quem está conectado. ${e.message}`)); return; } if (!ctx.signal.aborted && !body.contains(document.activeElement)) draw(); };
  get(); ctx.every(10000, get);
}
