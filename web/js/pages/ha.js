// S08
import { h, mount, head, table, tag, sheet, empty, panel, kv, btn, note, dialog, ask, busy, toast, helm, icon } from "../ui.js";
import { api } from "../api.js";
import { S, on, edit, canEdit, newId, saveItem, ifName, ifOpts, loadConfig } from "../state.js";
import { actions, addBtn, onOff, tryEdit } from "../crud.js";
import { V, time } from "../format.js";
import { settings } from "./dns.js";

const vips = (c) => c.ha.virtual_ips;
const vipForm = (x) => { const used = vips(S.draft).map((v) => v.vrid); let free = 10; while (used.includes(free)) free++; return sheet(x ? "Editar IP virtual" : "Novo IP virtual", [
  { k: "description", label: "Descrição", len: 200, ph: "Ex.: Gateway da rede" }, { k: "interface", label: "Porta de rede", type: "select", opts: ifOpts(["lan", "wan", "opt"]), req: true },
  { k: "address", label: "Endereço", req: true, check: V.cidr, ph: "192.168.0.1/24", help: "Precisa estar livre na rede." }, { k: "vrid", label: "Número do grupo (VRID)", type: "number", min: 1, max: 255, req: true, more: true, help: "Não pode repetir em outro equipamento da mesma rede." },
], x || { interface: ifOpts(["lan"])[0]?.[0], vrid: free }, (v) => edit((c) => saveItem(vips(c), { enabled: true, ...x, ...v, id: x?.id || newId("v") }))); };

async function addSecond(button) {
  await busy(button, async () => {
    const t = await api("ha/token");
    const copy = btn("Copiar código", async () => { try { await navigator.clipboard.writeText(t.token); toast("Código copiado."); } catch { toast("Selecione o código e copie com Ctrl+C.", "warn"); } }, { ic: "copy" });
    const addr = S.draft.ha.nodes[S.status?.node || "a"].sync_address;
    const d = dialog("box", "Adicionar o segundo firewall", [h("ol.stack.tight", h("li", "1. Instale o ARGOS no segundo equipamento e ligue o cabo na porta SYNC dos dois."), h("li", "2. No primeiro acesso dele, escolha “o segundo, para fazer par”."), h("li", "3. Informe estes dados:")),
      kv([["IP do primeiro firewall", addr], ["Código", h("strong", { style: { fontSize: "1.375rem", letterSpacing: ".06em", userSelect: "all" } }, t.token)]]), h("p.muted.small", t.expires_at ? `O código vale até ${time(t.expires_at)} e só funciona uma vez.` : "O código vale por poucos minutos e só funciona uma vez.")], [copy, btn("Concluir", () => d.close(), { kind: "primary" })]);
  });
}
const joinForm = () => sheet("Entrar em um par existente", [{ k: "address", label: "IP do primeiro firewall na porta SYNC", req: true, check: V.ip, ph: "172.31.255.1" }, { k: "token", label: "Código de pareamento", req: true }], {},
  async (v) => { await api("ha/pair", v); toast("Par formado. A configuração foi copiada do primeiro firewall."); await loadConfig(); }, { label: "Entrar no par", intro: note("warn", "A configuração deste firewall será substituída pela do primeiro.") });
const num4 = (ip) => ip.split(".").reduce((n, x) => n * 256 + Number(x), 0), text4 = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
const net4 = (ip, bits) => Math.floor(num4(ip) / 2 ** (32 - bits));
/** Turn a firewall that works alone into the first of a pair: the address the computers know becomes the shared one. */
async function enableForm() {
  let devs = []; try { devs = await api("system/devices"); } catch { /* a port already registered still works */ }
  const me = S.status?.node || "a", other = me === "a" ? "b" : "a", all = S.draft.interfaces, used = new Set(all.flatMap((i) => [i.device, i.vlan_parent, ...i.members]));
  const own = [...all.filter((i) => i.role === "sync").map((i) => ["if:" + i.id, `${ifName(i.id)} (${i.device})`]), ...devs.filter((d) => !used.has(d.device)).map((d) => ["dev:" + d.device, `${d.device} (${d.mac})${d.up ? "" : ", sem cabo"}`]), ...all.filter((i) => i.role === "opt" && !i.vlan_parent).map((i) => ["if:" + i.id, `${ifName(i.id)} (${i.device}), já em uso`])];
  if (!own.length) return void dialog("box", "Falta uma porta de rede", [h("p", "Os dois firewalls conversam por um cabo só deles, e todas as portas deste equipamento já estão em uso."), h("p", "Instale mais uma placa de rede, ou libere uma porta em ", h("a", { href: "#/rede" }, "Rede e DHCP"), ".")], []);
  const fixed = (roles) => all.filter((i) => i.enabled && i.mode === "static" && roles.includes(i.role)).map((i) => ({ i, addr: (i.addresses[me] || []).find((a) => V.ip4(a.split("/")[0]) === null) })).filter((x) => x.addr).map((x) => { const [ip, bits] = x.addr.split("/"); return { ...x, ip, bits: Number(bits), name: ifName(x.i.id) }; });
  const inner = fixed(["lan", "opt"]), wans = fixed(["wan"]);
  const leased = (n) => S.draft.dhcp.some((d) => (n >= num4(d.range_start) && n <= num4(d.range_end)) || d.reservations.some((r) => num4(r.address) === n));
  const value = {}, fields = [{ k: "sync", label: "Porta do cabo entre os dois firewalls", type: "select", opts: own, req: true, help: "Ligue um cabo direto desta porta à mesma porta do segundo. Por ela os dois se copiam. Não pode ser uma porta que os computadores usam.", check: (v) => (inner.some((x) => "if:" + x.i.id === v) && inner.length === 1 ? "Esta é a rede interna. Escolha outra porta." : null) }];
  value.sync = own[0][0];
  const near = (x, taken) => (v, o) => (V.ip4(v) ? "Informe um endereço IPv4, sem a barra." : net4(v, x.bits) !== net4(x.ip, x.bits) ? `Precisa ser da mesma rede de ${x.ip}.` : v === x.ip ? "Este endereço é o que os computadores já usam." : o[taken] === v ? "Os dois firewalls precisam de endereços diferentes." : leased(num4(v)) ? "Este endereço é distribuído pelo DHCP. Use um fora da faixa." : null);
  const used4 = (id) => (o) => o.sync !== "if:" + id;
  inner.forEach((x, n) => {
    const mine = (x.i.addresses[me] || []).map((a) => a.split("/")[0]).filter((a) => a !== x.ip && V.ip4(a) === null && net4(a, x.bits) === net4(x.ip, x.bits)), his = (x.i.addresses[other] || []).map((a) => a.split("/")[0]).filter((a) => a !== x.ip);
    const free = []; for (let k = 1; free.length < 3 && k < 250; k++) { const a = num4(x.ip) + k; if (net4(text4(a + 1), x.bits) === net4(x.ip, x.bits) && !leased(a) && text4(a) !== mine[0] && text4(a) !== his[0]) free.push(text4(a)); }
    value[`in${n}a`] = mine[0] || free.shift() || ""; value[`in${n}b`] = his[0] || free.shift() || "";
    fields.push({ k: `n${n}`, type: "note", if: used4(x.i.id), label: h("div", h("h3", x.name), h("p.muted", `Os computadores continuam usando ${x.ip}. Este endereço passa a ser dos dois: fica com o firewall que estiver no comando.`)) },
      { k: `in${n}a`, label: `Endereço só deste firewall em ${x.name}`, req: true, if: used4(x.i.id), check: near(x), help: "Um IP livre da rede, para abrir o painel deste equipamento mesmo quando ele for o reserva." },
      { k: `in${n}b`, label: `Endereço só do segundo em ${x.name}`, req: true, if: used4(x.i.id), check: near(x, `in${n}a`), help: "Outro IP livre, para o segundo equipamento. Confira se nenhum aparelho já usa estes dois." });
  });
  wans.forEach((x, n) => { value[`wan${n}`] = (x.i.addresses[other] || [])[0]?.split("/")[0] || ""; fields.push({ k: `wan${n}`, label: `IP do segundo firewall em ${x.name}`, req: true, check: near(x), help: `Este firewall continua com ${x.ip}. O segundo precisa de outro IP fixo da mesma operadora. Se você só tem um, peça mais um a ela.` }); });
  const sync = all.find((i) => i.role === "sync"); value.sa = sync?.addresses[me]?.[0]?.split("/")[0] || "172.31.255.1"; value.sb = sync?.addresses[other]?.[0]?.split("/")[0] || "172.31.255.2";
  const pairNet = (v, o) => (V.ip4(v) ? "Informe um endereço IPv4, sem a barra." : o.sa === v ? "Os dois firewalls precisam de endereços diferentes." : o.sa && net4(o.sa, 30) !== net4(v, 30) ? "Os dois precisam ser vizinhos, como 172.31.255.1 e 172.31.255.2." : null);
  fields.push({ k: "sa", label: "Endereço deste firewall no cabo", req: true, more: true, check: V.ip4, help: "Vale só entre os dois. Só mude se esta rede já existir no cartório." }, { k: "sb", label: "Endereço do segundo no cabo", req: true, more: true, check: pairNet });
  const summary = (v) => new Promise((done) => {
    let go = false; const shared = inner.filter((x) => "if:" + x.i.id !== v.sync), card = own.find(([k]) => k === v.sync)[1];
    const d = dialog("box", "Confira antes de guardar", [table([{ label: "Rede", cell: (r) => h("strong", r[0]) }, { label: "Dos dois", cell: (r) => r[1] }, { label: "Este firewall", cell: (r) => r[2] }, { label: "Segundo", cell: (r) => r[3] }],
      [...shared.map((x) => { const n = inner.indexOf(x); return [x.name, x.ip, v[`in${n}a`], v[`in${n}b`]]; }), ...wans.map((x, n) => [x.name, "–", x.ip, v[`wan${n}`]]), ["Cabo entre os dois", "–", v.sa, v.sb]]),
    h("p", `Porta do cabo: ${card}.`), h("p.muted", "Nada muda na rede agora. Depois de guardar, use “Revisar e aplicar”. Com a alteração confirmada, esta tela mostra como ligar o segundo equipamento."),
    S.draft.firewall.port_forwards.some((f) => f.enabled) && wans.length > 0 && note("warn", "Há serviços publicados na internet. Para continuarem abertos pelo mesmo IP quando o segundo assumir, crie depois um IP virtual no link.")],
    [btn("Voltar", () => d.close()), btn("Guardar", () => { go = true; d.close(); }, { kind: "primary" })]);
    d.addEventListener("close", () => done(go));
  });
  sheet("Adicionar um segundo firewall", fields, value, async (v) => {
    if (!(await summary(v))) return false;
    await edit((c) => {
      const [how, id] = [v.sync.slice(0, v.sync.indexOf(":")), v.sync.slice(v.sync.indexOf(":") + 1)]; let cable = how === "if" && c.interfaces.find((i) => i.id === id);
      if (!cable) { let name = "sync", n = 2; while (c.interfaces.some((i) => i.id === name)) name = "sync" + n++; cable = { id: name, enabled: true, description: "SYNC", device: id }; c.interfaces.push(cable); }
      Object.assign(cable, { role: "sync", mode: "static", enabled: true, addresses: { [me]: [v.sa + "/30"], [other]: [v.sb + "/30"] } });
      const own4 = (x, mine, his) => { const i = c.interfaces.find((y) => y.id === x.i.id), a = `${mine}/${x.bits}`; i.addresses = { [me]: [a, ...i.addresses[me].filter((y) => y !== x.addr && y !== a)], [other]: [`${his}/${x.bits}`] }; };
      let vrid = 51;
      inner.forEach((x, n) => { if (x.i.id === cable.id) return; own4(x, v[`in${n}a`], v[`in${n}b`]); while (c.ha.virtual_ips.some((y) => y.vrid === vrid)) vrid++; c.ha.virtual_ips = [...c.ha.virtual_ips.filter((y) => y.address !== x.addr), { id: newId("v"), enabled: true, description: `Gateway de ${x.name}`.slice(0, 200), interface: x.i.id, address: x.addr, vrid }]; });
      wans.forEach((x, n) => own4(x, x.ip, v[`wan${n}`]));
      Object.assign(c.ha, { enabled: true, sync_interface: cable.id, secret: c.ha.secret || [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, "0")).join("") });
      c.ha.nodes[me].sync_address = v.sa; c.ha.nodes[other].sync_address = v.sb;
    });
  }, { label: "Ver resumo", intro: note("", h("p", "Com dois equipamentos, se um parar o outro assume sozinho. Aqui você prepara este, que já está funcionando. O segundo recebe tudo por cópia.")) });
}

/** The virtual addresses become this firewall's own, so the computers keep the same gateway. */
const alone = async () => {
  if (!(await ask("Usar só este firewall", "Use somente se o segundo firewall não existe ou está desligado. Os IPs virtuais passam a ser fixos deste equipamento, e os computadores continuam com o mesmo gateway. O aviso de par ausente some.", "Usar só este", { danger: false }))) return;
  const me = S.status?.node || "a";
  await tryEdit((c) => {
    for (const v of c.ha.virtual_ips) { const i = c.interfaces.find((x) => x.id === v.interface); if (v.enabled && i) i.addresses[me] = [v.address, ...(i.addresses[me] || []).filter((a) => a !== v.address)]; }
    c.ha.virtual_ips = []; c.ha.enabled = false;
  }).catch(() => {});
};

export default function (root, ctx) {
  const pair = h("div"), lone = h("div"), rest = h("div.stack"), acts = h("div.row");
  mount(root, head("Alta disponibilidade", "Dois firewalls com a mesma configuração. Se um parar, o outro assume os IPs virtuais e as conexões abertas continuam.", acts), h("div.stack", pair, rest));
  const paint = () => {
    const s = S.status, ha = S.base.ha; mount(lone, ha.enabled && S.draft.ha.enabled && s?.peer && !s.peer.reachable && canEdit() && note("", h("p", "Este cartório tem um firewall só?"), btn("Usar só este firewall", alone, { kind: "sm", k: "alone" }))); if (!ha.enabled) return mount(pair); if (!s) return mount(pair, panel(null, h("p.muted", S.statusError?.message || "Consultando os dois firewalls…")));
    const me = s.node || "a", other = me === "a" ? "b" : "a", master = s.ha_role === "master" || s.ha_role === "standalone", ok = s.peer?.reachable, sync = ok && s.peer.in_sync;
    const active = ha.virtual_ips.filter((v) => v.enabled);
    const node = (id, on, up, extra) => h("section.node" + (on ? ".master" : ""), { "aria-label": ha.nodes[id].name }, h("div.row.between", h("div.row", helm(!up ? "bad" : on ? "" : "idle"), h("h2", ha.nodes[id].name)), !up ? tag("Sem contato", "bad") : on ? tag("Principal", "good") : tag("Reserva", "info", "clock")),
      kv([["Situação", !up ? "Não responde pela porta SYNC" : on ? "Atende a rede agora" : "Pronto para assumir"], ["Porta SYNC", ha.nodes[id].sync_address], ...extra]), on && active.length > 0 && h("div", h("p.small.muted", "IPs virtuais com ele"), h("div.chips", active.map((v) => h("span.tag", v.address.split("/")[0])))));
    mount(pair, h("div.pair", node(me, master, s.ha_role !== "fault", [["Revisão", S.revision]]), h("div.wire", h("strong." + (sync ? "good" : ok ? "warn" : "bad"), sync ? "Sincronizados" : ok ? "Sincronizando" : "Sem contato"),
      h("svg.line", { viewBox: "0 0 200 12", preserveAspectRatio: "none", "aria-hidden": "true" }, h("line" + (sync ? ".flow" : ""), { x1: 4, x2: 196, y1: 6, y2: 6, stroke: sync ? "var(--good)" : ok ? "var(--warn)" : "var(--bad)", "stroke-width": 3, "stroke-linecap": "round", "stroke-dasharray": sync ? null : "1 14" })),
      h("span", sync ? "Configuração e conexões copiadas ao vivo" : ok ? "As configurações ainda são diferentes" : "Confira o cabo da porta SYNC e se o outro está ligado")), node(other, ok && !master, ok, [["Revisão", s.peer?.revision ?? "–"]])));
    const admin = S.session.role === "admin";
    mount(acts, admin && s.ha_role === "master" && btn("Passar para o reserva", async (e) => { const b = e.currentTarget; if (await ask("Passar o comando", `${ha.nodes[other].name} assume a rede. As conexões abertas continuam. Use antes de uma manutenção neste equipamento.`, "Passar o comando", { danger: false })) busy(b, async () => { await api("ha/role", { action: "release" }); toast("O reserva está assumindo."); setTimeout(loadConfig, 2500); }); }, { ic: "swap", disabled: !sync, k: "sw" }),
      admin && s.ha_role === "backup" && btn("Voltar a disputar o comando", (e) => busy(e.currentTarget, async () => { await api("ha/role", { action: "resume" }); toast("Este firewall voltou a disputar o comando."); setTimeout(loadConfig, 2500); }), { ic: "undo", k: "sw" }), admin && !ok && btn("Adicionar segundo firewall", (e) => addSecond(e.currentTarget), { kind: "primary", ic: "plus", k: "add2" }));
  };
  ctx.draw(() => {
    const ha = S.draft.ha; paint();
    if (!ha.enabled) { mount(acts); return mount(rest, panel(null, empty("Este firewall trabalha sozinho", "Com um segundo equipamento, a rede continua no ar mesmo que este desligue. Os dois precisam de uma porta de rede livre, ligada por um cabo direto.", canEdit() && btn("Adicionar um segundo firewall", (e) => busy(e.currentTarget, enableForm), { kind: "primary" }), canEdit() && btn("Este é o segundo: entrar em um par", joinForm)))); }
    mount(rest, S.base.ha.enabled ? lone : note("", "A alta disponibilidade começa quando você aplicar as alterações. Depois, volte aqui para adicionar o segundo firewall."),
      panel("IPs virtuais", table([{ label: "", cls: "keep", cell: (v) => onOff(v.address, vips, v) }, { label: "Endereço", cell: (v) => h("strong", v.address) }, { label: "Descrição", cell: (v) => v.description || "–" }, { label: "Porta de rede", cell: (v) => ifName(v.interface) }, { label: "Grupo", cell: (v) => v.vrid }, { label: "", cls: "act", cell: (v) => actions(v.address, vips, v, vipForm) }], ha.virtual_ips,
        { rowProps: (v) => ({ class: v.enabled ? null : "off" }), empty: empty("Nenhum IP virtual", "Cadastre pelo menos o IP que os computadores usam como gateway. É ele que muda de firewall.", addBtn("Novo IP virtual", () => vipForm())) }), { flush: true, sub: "Endereços que acompanham o firewall principal.", actions: [addBtn("Novo IP virtual", () => vipForm(), "sm")] }),
      settings("Funcionamento do par", null, [{ k: "preempt", label: "Voltar ao firewall preferido quando ele se recuperar", type: "switch" }, { k: "sync_states", label: "Copiar as conexões abertas", type: "switch", help: "Downloads, chamadas e sistemas não caem na troca." }, { k: "failover_on_wan_loss", label: "Trocar também quando todos os links caírem", type: "switch" },
        { k: "nodes.a.name", label: "Nome do firewall A", req: true, more: true, check: (v) => (/^[A-Za-z0-9][A-Za-z0-9-]{0,40}$/.test(v) ? null : "Use letras, números e hífen.") }, { k: "nodes.a.priority", label: "Preferência do A", type: "number", min: 1, max: 254, req: true, more: true, help: "O de maior número é o preferido." },
        { k: "nodes.b.name", label: "Nome do firewall B", req: true, more: true, check: (v) => (/^[A-Za-z0-9][A-Za-z0-9-]{0,40}$/.test(v) ? null : "Use letras, números e hífen.") }, { k: "nodes.b.priority", label: "Preferência do B", type: "number", min: 1, max: 254, req: true, more: true },
        { k: "advert_int_s", label: "Intervalo entre avisos (segundos)", type: "number", min: 0.1, max: 10, step: "any", req: true, more: true, help: "O reserva assume depois de cerca de três avisos perdidos." }], () => S.draft.ha,
      (c, v) => { const { nodes, ...o } = v; Object.assign(c.ha, o); for (const n of ["a", "b"]) Object.assign(c.ha.nodes[n], nodes[n]); }));
  });
  on("status", paint, ctx.signal);
}
