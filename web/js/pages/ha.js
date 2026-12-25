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
const enableForm = () => sheet("Ativar alta disponibilidade", [
  { k: "sync_interface", label: "Porta de sincronização", type: "select", opts: ifOpts(["sync", "opt"]), req: true, help: "Cabo direto entre os dois firewalls." },
  { k: "a", label: "IP deste firewall nessa porta", req: true, check: V.ip }, { k: "b", label: "IP do segundo firewall", req: true, check: V.ip },
], { sync_interface: ifOpts(["sync", "opt"])[0]?.[0], a: S.draft.interfaces.find((i) => i.role === "sync")?.addresses.a?.[0]?.split("/")[0] || "172.31.255.1", b: "172.31.255.2" },
(v) => edit((c) => { const s = [...crypto.getRandomValues(new Uint8Array(24))].map((b) => b.toString(16).padStart(2, "0")).join(""); Object.assign(c.ha, { enabled: true, sync_interface: v.sync_interface, secret: c.ha.secret || s }); c.ha.nodes.a.sync_address = v.a; c.ha.nodes.b.sync_address = v.b; }), { label: "Ativar" });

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
    if (!ha.enabled) { mount(acts); return mount(rest, panel(null, empty("Este firewall trabalha sozinho", "Com um segundo equipamento, a rede continua no ar mesmo que este desligue. Os dois precisam de uma porta de rede livre, ligada por um cabo direto.", canEdit() && btn("Este será o primeiro do par", enableForm, { kind: "primary" }), canEdit() && btn("Entrar em um par existente", joinForm)))); }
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
