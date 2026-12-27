// S04
import { h, mount, head, table, tag, sheet, empty, panel, seg, btn } from "../ui.js";
import { S, edit, canEdit, newId, saveItem, ifName, ifOpts } from "../state.js";
import { actions, addBtn, onOff, tryEdit } from "../crud.js";
import { V } from "../format.js";

const PROTO = [["tcp", "TCP"], ["udp", "UDP"], ["tcp_udp", "TCP e UDP"]], WHOLE = [["gre", "GRE"], ["esp", "ESP"]];   // the last two have no ports
const ported = (v) => !WHOLE.some(([p]) => p === v.protocol);
const pf = (c) => c.firewall.port_forwards, out = (c) => c.firewall.outbound, one = (c) => c.firewall.one_to_one;
const desc = { k: "description", label: "Descrição", len: 200 };
const save = (list, prefix, old) => (v) => edit((c) => saveItem(list(c), { enabled: true, ...old, ...v, id: old?.id || newId(prefix) }));

function forwardForm(x) {
  const wan = ifOpts(["wan"]);
  sheet(x ? "Editar redirecionamento" : "Novo redirecionamento", [
    { ...desc, ph: "Ex.: Câmeras para a central" }, { k: "interface", label: "Chega por", type: "select", opts: wan, req: true }, { k: "protocol", label: "Protocolo", type: "seg", opts: [...PROTO, ...WHOLE], help: "GRE e ESP são para um servidor de VPN dentro da rede. Num link que já tem um túnel IPsec do próprio ARGOS, redirecionar ESP pode derrubar o túnel." },
    { k: "external_port", label: "Porta na internet", req: true, check: V.port, ph: "8443", if: ported, off: null }, { k: "target", label: "Enviar para o IP interno", req: true, check: V.ip, ph: "192.168.0.30" },
    { k: "target_port", label: "Porta no computador interno", type: "number", min: 1, max: 65535, ph: "a mesma", help: "Vazio mantém a mesma porta.", if: ported, off: null },
    { k: "source", label: "Aceitar somente destas origens", type: "list", rows: 2, check: V.net, ph: "198.51.100.0/24", help: "Vazio aceita de qualquer lugar da internet. Sempre que puder, informe quem vai acessar." },
    { k: "external_address", label: "IP público específico", nul: true, check: V.ip, more: true, ph: "qualquer IP do link", help: "Use o IP virtual para o redirecionamento acompanhar o firewall ativo." },
    { k: "reflection", label: "Funcionar também de dentro da rede", type: "switch", more: true }, { k: "log", label: "Registrar no histórico", type: "switch", more: true },
  ], x || { interface: wan[0]?.[0], protocol: "tcp", reflection: true, source: [] }, save(pf, "pf", x));
}
const auto = () => S.draft.firewall.outbound_mode === "automatic", isWan = (id) => S.draft.interfaces.some((i) => i.id === id && i.role === "wan");
const outIfs = (x) => [...(auto() && !(x && isWan(x.interface)) ? [] : ifOpts(["wan"])), ...ifOpts(["vpn"]), ...ifOpts(["opt"]), ...ifOpts(["lan"])];
const outForm = (x) => sheet(x ? "Editar NAT de saída" : "Novo NAT de saída", [desc, { k: "interface", label: "Sai por", type: "select", opts: outIfs(x), req: true },
  { k: "source", label: "Redes de origem", type: "list", rows: 2, check: V.net, ph: "192.168.0.0/24", help: "Vazio vale para todas." }, { k: "to", label: "Sair com o IP", nul: true, check: V.ip, ph: "o da interface", help: "Vazio usa o IP da própria interface." }],
x || { interface: outIfs()[0]?.[0], source: [] }, save(out, "nat", x));
const oneForm = (x) => sheet(x ? "Editar NAT um para um" : "Novo NAT um para um", [desc, { k: "interface", label: "Link", type: "select", opts: ifOpts(["wan"]), req: true }, { k: "external", label: "IP público", req: true, check: V.ip }, { k: "internal", label: "IP interno", req: true, check: V.ip, help: "Isto só traduz o endereço. Para liberar a entrada, crie depois uma regra com este IP no destino." }],
  x || { interface: ifOpts(["wan"])[0]?.[0] }, save(one, "um", x));

/** 1:1 NAT only translates: something must still let the traffic in, to the INTERNAL address. */
const letsIn = (x) => S.draft.firewall.rules.some((r) => r.enabled && r.action === "allow" && r.direction === "forward" && (!r.interfaces.length || r.interfaces.includes(x.interface)) && !r.destination.invert && r.destination.addresses.some((a) => a.replace(/\/(32|128)$/, "") === x.internal));
const letInForm = (x) => sheet(`Liberar a entrada em ${x.internal}`, [
  { k: "ports", label: "Portas", type: "list", rows: 2, req: true, check: V.port, ph: "443", help: "Só o que for informado fica aberto para a internet." }, { k: "protocol", label: "Protocolo", type: "seg", opts: PROTO },
  { k: "addresses", label: "Aceitar somente destas origens", type: "list", rows: 2, check: V.net, ph: "198.51.100.0/24", help: "Vazio aceita de qualquer lugar da internet." }, { k: "log", label: "Registrar no histórico", type: "switch" },
], { protocol: "tcp", log: true }, (v) => edit((c) => c.firewall.rules.unshift({ id: newId("r"), enabled: true, description: `Entrada para ${x.description || x.internal}`.slice(0, 200), action: "allow", direction: "forward", interfaces: [x.interface], protocol: v.protocol, source: { addresses: v.addresses }, destination: { addresses: [x.internal], ports: v.ports }, log: v.log })), { label: "Criar regra" });

export default function (root, ctx) {
  const box = h("div.stack"); mount(root, box);
  const sw = (list, name) => ({ label: "", cls: "keep", cell: (x) => onOff(name(x), list, x) });
  const act = (list, name, form) => ({ label: "", cls: "act", cell: (x) => actions(name(x), list, x, form) });
  ctx.draw(() => {
    const f = S.draft.firewall, nm = (x) => x.description || (x.external_port ? `porta ${x.external_port}` : x.protocol.toUpperCase()), nd = (x) => x.description || ifName(x.interface);
    const rowProps = (x) => ({ class: x.enabled ? null : "off" });
    mount(box, h("div", { style: { marginBottom: "-20px" } }, head("Redirecionamentos", "Publique na internet um serviço que está dentro da rede.", addBtn("Novo redirecionamento", () => forwardForm()))),
      panel(null, table([sw(pf, nm), { label: "Serviço", full: true, cell: (x) => [h("strong", nm(x)), h("span.sub", [ifName(x.interface), x.log && "com registro", !x.reflection && "só de fora"].filter(Boolean).join(" · "))] },
        { label: "Na internet", cell: (x) => [`${[...PROTO, ...WHOLE].find((p) => p[0] === x.protocol)[1]} ${x.external_port || ""}`, h("span.sub", x.external_address || "IP do link")] },
        { label: "Destino interno", cell: (x) => `${x.target}${x.target_port ? ":" + x.target_port : ""}` }, { label: "Quem pode", cell: (x) => (x.source.length ? x.source.join(", ") : tag("Toda a internet", "warn")) }, act(pf, nm, forwardForm)],
      f.port_forwards, { rowProps, empty: empty("Nada está publicado na internet", "É a situação mais segura. Crie um redirecionamento quando alguém de fora precisar acessar um equipamento interno.", addBtn("Novo redirecionamento", () => forwardForm())) }), { flush: true }),
      panel("NAT um para um", table([sw(one, nd), { label: "Nome", full: true, cell: nd }, { label: "IP público", cell: (x) => x.external }, { label: "IP interno", cell: (x) => x.internal }, { label: "Entrada", cell: (x) => (letsIn(x) ? tag("Liberada por regra", "good") : canEdit() ? btn("Liberar entrada", () => letInForm(x), { kind: "sm", ic: "plus", k: "in" + x.id }) : tag("Sem regra", "warn")) }, act(one, nd, oneForm)], f.one_to_one, { rowProps, empty: h("div.body.muted", { style: { padding: "0 18px 18px" } }, "Nenhum. Use para dar a um servidor um IP público só dele.") }), { flush: true, sub: "Um IP público inteiro para um equipamento interno. Isto só traduz o endereço: para o tráfego entrar, crie uma regra de liberação com o IP interno no destino.", actions: [addBtn("Adicionar", () => oneForm(), "sm")] }),
      panel("NAT de saída", [h("div", { style: { padding: "0 18px 14px" } }, h("fieldset.field", { disabled: !canEdit() }, seg([["automatic", "Automático"], ["manual", "Manual"]], f.outbound_mode, (v) => tryEdit((c) => { c.firewall.outbound_mode = v; }).catch(() => {}), "NAT de saída"),
        h("p.help", f.outbound_mode === "automatic" ? "A rede interna sai por qualquer link com o IP dele. É o certo para quase todos os casos. Na lista abaixo valem só as regras de IPv6, de VPN e de outras interfaces que não são de internet." : "Só saem para a internet as redes listadas abaixo."))),
      table([sw(out, nd), { label: "Nome", full: true, cell: nd }, { label: "Sai por", cell: (x) => [ifName(x.interface), auto() && isWan(x.interface) && ![...x.source, x.to || ""].some((a) => a.includes(":")) && h("span.sub", "sem efeito no modo automático")] }, { label: "Origem", cell: (x) => x.source.join(", ") || "Todas" }, { label: "Com o IP", cell: (x) => x.to || "Da interface" }, act(out, nd, outForm)], f.outbound,
        { rowProps, empty: auto() ? h("div.body.muted", { style: { padding: "0 18px 18px" } }, "Nenhuma regra. A internet não precisa de nenhuma neste modo.") : empty("Nenhuma saída configurada", "No modo manual e sem itens aqui, a rede interna fica sem internet.", addBtn("Adicionar", () => outForm())) })], { flush: true, actions: [addBtn("Adicionar", () => outForm(), "sm")] }));
  });
}
