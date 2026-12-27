// Optional parts of ARGOS.
import { h, mount, head, tag, btn, empty, panel, load, note, ask, toast, busy } from "../ui.js";
import { api } from "../api.js";
import { S, changes, loadConfig } from "../state.js";

const GROUPS = [["VPN", ["wireguard", "openvpn", "ipsec"]], ["Rede", ["qos", "portal", "haproxy", "mdns", "upnp", "igmp", "frr", "radius"]], ["Monitoramento e proteção", ["nrpe", "zabbix", "node_exporter", "netflow", "snmp", "lldp", "ups", "acme", "ids"]]];
const PLACE = { qos: "banda", portal: "portal", wireguard: "vpn", openvpn: "vpn", ipsec: "vpn", haproxy: "servicos/balanceador", mdns: "servicos/rede", upnp: "servicos/rede", igmp: "servicos/rede", lldp: "servicos/rede", frr: "servicos/rotas", radius: "servicos/radius", nrpe: "servicos/monitoramento", node_exporter: "servicos/monitoramento", zabbix: "servicos/monitoramento", netflow: "servicos/monitoramento", snmp: "servicos/monitoramento", ups: "servicos/nobreak", acme: "servicos/certificado", ids: "ids" };

export default function (root, ctx) {
  let list = null, jobs = {}; const box = h("div.stack"), admin = S.session.role === "admin";
  mount(root, head("Pacotes", "Funções extras. Instale só o que o cartório usa: cada uma ocupa memória e precisa de atualização."), box);
  const get = async () => { list = await api("packages"); if (!ctx.signal.aborted) draw(); };
  const act = (p, action) => async (e) => {
    const b = e.currentTarget;
    if (S.pending || changes().length) return toast("Aplique ou descarte antes as alterações que estão aguardando.", "warn");
    if (action === "remove" && !(await ask(`Remover ${p.name}`, "A função para de funcionar agora. As configurações dela ficam guardadas para uma próxima instalação.", "Remover"))) return;
    await busy(b, async () => { const j = await api(`packages/${p.id}/${action}`, {}); jobs[j.id] = p; await get(); });
  };
  const follow = async () => {
    for (const [id, p] of Object.entries(jobs)) {
      const j = await api(`packages/jobs/${id}`).catch((e) => (e.status === 404 ? { state: "gone" } : null)); if (!j || j.state === "running") continue;
      delete jobs[id];
      if (j.state === "failed") toast(`${p.name}: ${j.error}`, "bad"); else if (j.state === "done") toast(`${p.name}: ${j.action === "remove" ? "removido" : "instalado"}.`);
      if (!changes().length) await loadConfig();
    }
    await get();
  };
  const card = (p) => {
    const wait = list.some((x) => x.job), on = p.installed && p.ready;
    return h("article.pkg", h("div.row.between", h("h3", p.name), p.job ? tag("Trabalhando", "info", "refresh") : on ? tag("Instalado", "good") : p.installed ? tag("Instalando de novo", "warn") : p.unavailable && tag("Indisponível", "")), h("p", p.description), p.id === "ids" && !p.installed && !p.unavailable && h("p.small.muted", "Recomendado se o equipamento tiver 4 GB de memória ou mais. Comece no modo que só avisa."), p.unavailable && h("p.small.muted", p.unavailable), p.error && note("bad", p.error),
      h("div.row.between", h("span.small.muted", p.memory_mb ? `cerca de ${p.memory_mb} MB de memória` : "quase não usa memória"), h("div.row", p.installed && PLACE[p.id] && h("a.btn.sm", { href: "#/" + PLACE[p.id] }, "Configurar"),
        admin && (p.installed ? btn("Remover", act(p, "remove"), { kind: "ghost sm", disabled: wait, k: "r" + p.id, "aria-label": `Remover ${p.name}` }) : !p.unavailable && btn("Instalar", act(p, "install"), { kind: "sm", disabled: wait || !S.writable, k: "i" + p.id, "aria-label": `Instalar ${p.name}` })))));
  };
  const draw = () => {
    const seen = new Set(GROUPS.flatMap(([, ids]) => ids)), rest = list.filter((p) => !seen.has(p.id));
    mount(box, list.some((p) => p.job) && note("", h("strong", "Instalação em andamento"), h("p", "Pode levar alguns minutos. Você pode sair desta tela.")), !S.writable && S.reason && note("", S.reason),
      [...GROUPS.map(([g, ids]) => [g, ids.map((i) => list.find((p) => p.id === i)).filter(Boolean)]), ["Outros", rest]].filter(([, l]) => l.length).map(([g, l]) => h("section", h("h2.group", g), h("div.pkgs", l.map(card)))));
  };
  load(box, () => api("packages"), (r) => { list = r; for (const p of r) if (p.job) jobs[p.job] = p; queueMicrotask(() => list && draw()); return ""; }, ctx.signal);
  ctx.every(2000, () => list?.some((p) => p.job) && follow().catch(() => {}));
}
