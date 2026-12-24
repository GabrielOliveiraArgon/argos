// Guest Wi-Fi: a network of its own, a page to accept the terms, and codes for the front desk.
import { h, mount, head, table, tag, sheet, dialog, empty, panel, load, note, btn, iconBtn, ask, busy, toast, kv } from "../ui.js";
import { api } from "../api.js";
import { S, edit, canEdit, ifName, ifOpts, newId } from "../state.js";
import { needs } from "../crud.js";
import { V, isIp4, stamp, dateTime, duration, plural } from "../format.js";
import { settings } from "./dns.js";

const num = (ip) => ip.split(".").reduce((a, b) => a * 256 + +b, 0), opensPanel = (c, id) => (c.system.web_interfaces.length ? c.system.web_interfaces.includes(id) : c.interfaces.find((i) => i.id === id)?.role === "lan");
const clash = (c, net) => c.interfaces.flatMap((i) => Object.values(i.addresses).flat()).find((a) => { const [ip, p] = a.split("/"); if (!isIp4(ip)) return false; const size = 2 ** (32 - Math.min(+p, 24)); return Math.floor(num(ip) / size) === Math.floor(num(net) / size); });

/** Network, DHCP, exit rule and portal in one draft. */
async function wizard() {
  let ports = []; try { ports = await api("system/devices"); } catch { /* a VLAN still works */ }
  const c0 = S.draft, used = new Set(c0.interfaces.flatMap((i) => [i.device, ...i.members])), free = ports.filter((p) => !used.has(p.device)), opts = c0.interfaces.filter((i) => i.role === "opt" && !c0.portal.interfaces.includes(i.id)), lans = c0.interfaces.filter((i) => ["lan", "opt"].includes(i.role) && !i.vlan_parent);
  const how = [...(opts.length ? [["ready", "Uma rede extra já criada"]] : []), ...(free.length ? [["port", "Uma placa livre"]] : []), ...(lans.length ? [["vlan", "Uma VLAN na placa da rede"]] : [])], fresh = (o) => o.how !== "ready";
  if (!how.length) return toast("Não há placa livre nem rede interna para criar a VLAN.", "warn");
  sheet("Criar a rede de visitantes", [{ k: "how", label: "Por onde os visitantes entram", type: "seg", opts: how }, { k: "ready", label: "Rede", type: "select", opts: opts.map((i) => [i.id, ifName(i.id)]), if: (o) => o.how === "ready" },
    { k: "port", label: "Placa", type: "select", opts: free.map((p) => [p.device, `${p.device} · ${p.mac}`]), if: (o) => o.how === "port" }, { k: "parent", label: "Placa da rede interna", type: "select", opts: lans.map((i) => [i.device, `${ifName(i.id)} (${i.device})`]), if: (o) => o.how === "vlan" },
    { k: "vid", label: "Número da VLAN", type: "number", min: 2, max: 4094, req: true, if: (o) => o.how === "vlan", check: (v, o) => (used.has(`${o.parent}.${v}`) ? "Esta VLAN já existe." : null) }, { k: "vlan_note", type: "note", if: (o) => o.how === "vlan", label: note("warn", "O switch e o Wi-Fi também precisam ser configurados com o mesmo número de VLAN. Sem isso os visitantes não chegam ao ARGOS.") },
    { k: "net", label: "Rede dos visitantes", req: true, if: fresh, ph: "10.99.0.0/24", check: (v) => (!/^(\d+\.){3}0\/24$/.test(v) || V.net(v) ? "Use uma rede como 10.99.0.0/24." : clash(S.draft, v.split("/")[0]) ? "Esta rede já está em uso." : null), help: "Precisa ser diferente da rede do cartório." },
    { k: "method", label: "Para entrar, o visitante", type: "seg", opts: [["accept", "Aceita os termos"], ["voucher", "Digita um código"]] }], { how: how[0][0], ready: opts[0]?.id, port: free[0]?.device, parent: lans[0]?.device, vid: 50, net: "10.99.0.0/24", method: c0.portal.method },
  (o) => edit((c) => {
    let id = o.ready;
    if (fresh(o)) {
      id = newId("if").slice(0, 11); const base = o.net.slice(0, -4), pair = c.ha.enabled;
      c.interfaces.push({ id, enabled: true, description: "Visitantes", role: "opt", kind: "port", members: [], mode: "static", device: o.how === "vlan" ? `${o.parent}.${o.vid}` : o.port, vlan_parent: o.how === "vlan" ? o.parent : null, vlan_id: o.how === "vlan" ? o.vid : null, addresses: pair ? { a: [`${base}2/24`], b: [`${base}3/24`] } : { a: [`${base}1/24`] } });
      if (pair) { const ids = new Set(c.ha.virtual_ips.map((v) => v.vrid)); let vrid = 20; while (ids.has(vrid)) vrid++; c.ha.virtual_ips.push({ id: newId("v"), enabled: true, description: "Visitantes", interface: id, address: `${base}1/24`, vrid }); }
      c.dhcp.push({ id: newId("d"), enabled: true, interface: id, range_start: `${base}50`, range_end: `${base}250`, netmask: "255.255.255.0", router: null, dns: [], domain: "visitantes", lease_minutes: 120, reservations: [] });
    }
    const inner = c.interfaces.filter((i) => i.role !== "wan" && i.id !== id).map((i) => i.id), label = "Visitantes: sem acesso à rede do cartório";
    // First in the list, so a wider rule below never lets a guest in.
    if (inner.length && !c.firewall.rules.some((r) => r.description === label && r.interfaces.includes(id))) c.firewall.rules.unshift({ id: newId("r"), enabled: true, description: label, action: "drop", direction: "forward", protocol: "any", interfaces: [id], out_interfaces: inner });
    const wans = c.interfaces.filter((i) => i.role === "wan").map((i) => i.id);
    if (!c.firewall.rules.some((r) => r.enabled && r.action === "allow" && r.interfaces.length === 1 && r.interfaces[0] === id)) c.firewall.rules.push({ id: newId("r"), enabled: true, description: "Visitantes: só a internet", action: "allow", direction: "forward", protocol: "any", interfaces: [id], out_interfaces: wans });
    c.portal.interfaces.push(id); c.portal.method = o.method;
  }), { label: "Criar rede", intro: note("", "O ARGOS cria a rede separada, a entrega de IPs e a regra que libera só a internet. Os visitantes não alcançam os computadores do cartório. Tudo fica aguardando até você aplicar.") });
}

/** Cards to cut out. Printing hides the panel through body.printing. */
function printCodes(list) {
  const p = h("div.print", list.map((v) => h("div", h("small", S.base.system.site_name || "Visitantes"), h("strong", S.base.portal.title), h("code", v.code), h("small", `Vale por ${duration(v.minutes * 60)} depois do primeiro uso. Use até ${dateTime(v.until)}.`))));
  document.body.append(p); document.body.classList.add("printing");
  addEventListener("afterprint", () => { p.remove(); document.body.classList.remove("printing"); }, { once: true });
  print();
}

export default function (root, ctx) {
  const acts = h("div.row"), body = h("div.stack"), people = h("div"), codes = h("div"), admin = S.session.role === "admin", get = (c) => c.portal;
  let info = null, vouchers = [];
  mount(root, head("Portal de visitantes", "Uma rede separada para quem visita o cartório, com página de entrada.", acts), body);
  const refresh = async () => { try { info = await api("portal"); if (admin && get(S.base).method === "voucher") vouchers = (await api("portal/vouchers")).vouchers; } catch (e) { info = { error: e }; } if (!ctx.signal.aborted) live(); };
  const end = (s) => async (e) => { const b = e.currentTarget; if (await ask("Desconectar visitante", `${s.address} perde a internet agora.${s.voucher ? " O código usado deixa de valer." : ""}`, "Desconectar")) await busy(b, async () => { await api(`portal/sessions/${encodeURIComponent(s.mac)}`, undefined, { method: "DELETE", headers: { "X-Argos": "1" } }); await refresh(); }); };
  const drop = (v) => async (e) => { const b = e.currentTarget; if (await ask("Apagar código", `O código ${v.code} deixa de valer${v.mac ? " e quem o usa é desconectado" : ""}.`, "Apagar")) await busy(b, async () => { await api(`portal/vouchers/${encodeURIComponent(v.id)}`, undefined, { method: "DELETE", headers: { "X-Argos": "1" } }); await refresh(); }); };
  const create = () => sheet("Criar códigos", [{ k: "count", label: "Quantos", type: "number", min: 1, max: 200, req: true }, { k: "minutes", label: "Cada um vale por (minutos)", type: "number", min: 5, max: 43200, req: true, help: "Conta a partir do primeiro uso." }, { k: "days", label: "Guardar sem uso por (dias)", type: "number", min: 1, max: 365, req: true }], { count: 10, minutes: get(S.base).session_minutes, days: 30 }, async (v) => {
    const made = (await api("portal/vouchers", v)).vouchers; refresh();
    const d = dialog("box", plural(made.length, "código criado", "códigos criados"), h("ul.chips", made.map((x) => h("li.chip", h("span", x.code), " "))), [btn("Fechar", () => d.close()), btn("Imprimir", () => { d.close(); printCodes(made); }, { kind: "primary" })]);
  }, { label: "Criar" });
  const live = () => {
    if (info?.error) { mount(people, note("bad", info.error.message)); return mount(codes); }
    const on = get(S.base).interfaces.length > 0 && S.base.packages.includes("portal");
    mount(people, on && panel("Visitantes conectados", table([{ label: "IP", cell: (s) => h("strong", s.address) }, { label: "MAC", cell: (s) => s.mac }, { label: "Entrou", cell: (s) => stamp(s.start) }, { label: "Até", cell: (s) => stamp(s.end) }, { label: "", cls: "act", cell: (s) => admin && iconBtn("x", `Desconectar ${s.address}`, end(s), { k: "s" + s.mac }) }], info.sessions, { empty: empty("Nenhum visitante agora") }), { flush: true, sub: info.serving ? "A página de entrada está no ar." : info.active ? "Este firewall está de reserva." : null }), info.warnings.map((w) => note("warn", w)));
    const ready = vouchers.filter((v) => !v.mac);
    mount(codes, on && admin && get(S.base).method === "voucher" && panel("Códigos", table([{ label: "Código", cell: (v) => h("strong.tn", v.code) }, { label: "Situação", cell: (v) => (v.mac ? tag("Em uso", "info", "check") : tag("Livre", "good")) }, { label: "Duração", cell: (v) => duration(v.minutes * 60) }, { label: "Usar até", cell: (v) => dateTime(v.until) }, { label: "", cls: "act", cell: (v) => iconBtn("trash", `Apagar ${v.code}`, drop(v), { k: "v" + v.id }) }], vouchers, { empty: empty("Nenhum código", "Crie alguns e deixe na recepção.", btn("Criar códigos", create, { kind: "primary", ic: "plus" })) }),
      { flush: true, sub: `${plural(info.vouchers.free, "livre", "livres")}, ${info.vouchers.used} em uso`, actions: vouchers.length > 0 && [ready.length > 0 && btn("Imprimir livres", () => printCodes(ready), { kind: "sm" }), btn("Criar códigos", create, { kind: "sm", ic: "plus" })] }));
  };
  ctx.draw(() => {
    const p = get(S.draft), bad = p.interfaces.filter((i) => opensPanel(S.draft, i));
    mount(acts, canEdit() && p.interfaces.length > 0 && btn("Criar outra rede", wizard, { ic: "plus" }));
    mount(body, needs("portal", "Portal de visitantes"), bad.length > 0 && note("bad", h("strong", `${bad.map((i) => ifName(i)).join(", ")} também abre este painel`), h("p", "A rede dos visitantes não pode ser a mesma que abre o painel. Use uma rede separada ou mude em Sistema, Abrir o painel a partir de.")),
      p.interfaces.length ? [people, codes, settings("Página de entrada", null, [{ k: "interfaces", label: "Redes com portal", type: "checks", opts: ifOpts(["lan", "opt"]), check: (a) => { const b = a.find((i) => opensPanel(S.draft, i)); return b ? `${ifName(b)} também abre este painel. Escolha uma rede separada.` : null; }, help: "Cada uma precisa de uma regra que libere a saída para a internet." },
        { k: "method", label: "Para entrar, o visitante", type: "seg", opts: [["accept", "Aceita os termos"], ["voucher", "Digita um código"]] }, { k: "title", label: "Título da página", len: 80, req: true }, { k: "terms", label: "Termos de uso", type: "longtext", rows: 6, len: 20000 }, { k: "session_minutes", label: "Tempo de cada acesso (minutos)", type: "number", min: 5, max: 43200, req: true },
        { k: "allowed_macs", label: "Aparelhos que entram direto", type: "list", rows: 2, check: V.mac, map: (s) => s.replace(/-/g, ":").toLowerCase(), ph: "3c:52:82:10:aa:01", help: "MAC de TVs e impressoras, que não abrem a página." }], () => get(S.draft), (c, v) => Object.assign(c.portal, v))]
        : panel(null, empty("Nenhuma rede de visitantes", "Em um passo o ARGOS cria a rede separada, entrega os IPs e libera só a internet.", canEdit() && btn("Criar rede de visitantes", wizard, { kind: "primary", ic: "plus" }))));
    if (info) live();
  });
  refresh(); ctx.every(10000, () => !body.contains(document.activeElement) && refresh());
}
