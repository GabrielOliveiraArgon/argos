// Intrusion detection.
import { h, mount, head, table, tag, empty, panel, note, kv, btn, busy, toast, helm } from "../ui.js";
import { api } from "../api.js";
import { S, canEdit, ifOpts } from "../state.js";
import { needs, tryEdit } from "../crud.js";
import { dateTime, stamp, num } from "../format.js";
import { settings } from "./dns.js";

const STATE = { off: ["Desligada", ""], waiting: ["Baixando as regras", "info", "clock"], starting: ["Iniciando", "info", "clock"], on: ["Funcionando", "good"], overloaded: ["Sobrecarregada", "bad"], down: ["Parada", "bad"] }, SEV = { 1: ["Grave", "bad"], 2: ["Média", "warn"], 3: ["Leve", ""] };
const STOPPED = { down: ["A detecção de invasões parou", "A internet continua funcionando, mas ninguém está examinando o tráfego."], overloaded: ["A detecção não acompanha o tráfego", "Parte das conexões passa sem exame. O equipamento pode ser pequeno para a velocidade do link."] };

export default function (root, ctx) {
  let st = null, alerts = null, broken = null; const body = h("div.stack"), top = h("div.stack"), list = h("div"), admin = S.session.role === "admin", on = () => S.base.packages.includes("ids");
  mount(root, head("Detecção de invasões", "Examina o tráfego da internet em busca de ataques conhecidos."), body);
  const mute = (a) => tryEdit((c) => { c.ids.disabled_sids = [...new Set([...c.ids.disabled_sids, a.sid])]; }).then(() => toast("A regra para de avisar depois de aplicar."), () => {});
  const live = () => {
    const s = st && STATE[st.state] ? st : null;
    mount(top, s && STOPPED[s.state] && h("section.panel.alarm", { role: "alert" }, helm("bad"), h("div", h("h2", STOPPED[s.state][0]), h("p", STOPPED[s.state][1]))),
      on() && panel("Situação", s ? kv([["Agora", tag(...STATE[s.state])], ["Modo", s.mode === "block" ? "Bloquear" : "Detectar"], ["Regras", num(s.rules)], s.mode === "block" && ["Regras que bloqueiam", num(s.blocking_rules)], ["Regras atualizadas", s.updated ? dateTime(s.updated) : "ainda não"], s.error && ["Última falha", s.error]]) : h("p.muted", broken ? `Situação indisponível. ${broken.message}` : "Carregando…"),
        { actions: admin && btn("Atualizar regras", (e) => busy(e.currentTarget, async () => { await api("ids/update", {}); toast("Atualização pedida."); }), { kind: "sm", ic: "refresh" }) }));
    mount(list, on() && alerts && panel("Alertas", table([{ label: "Alerta", full: true, cell: (a) => [h("strong.break", a.signature), h("span.sub", `regra ${a.sid}`)] }, { label: "Gravidade", cell: (a) => tag(...(SEV[a.severity] || [String(a.severity), ""])) }, { label: "Vezes", cell: (a) => [num(a.count), a.blocked > 0 && h("span.sub", `${num(a.blocked)} bloqueadas`)] }, { label: "De, para", cell: (a) => [h("div.break", a.src), h("div.break.muted", `${a.dst}${a.dport ? ":" + a.dport : ""}`)] }, { label: "Último", cell: (a) => stamp(a.last) },
      { label: "", cls: "act", cell: (a) => canEdit() && (S.draft.ids.disabled_sids.includes(a.sid) ? tag("Ignorada", "") : btn("É alarme falso", () => mute(a), { kind: "sm", k: "m" + a.sid, "aria-label": `Ignorar a regra ${a.sid}` })) }], alerts, { empty: empty("Nenhum alerta", "Os ataques reconhecidos aparecem aqui.") }), { flush: true, sub: "Desde que o serviço iniciou.", foot: h("span", "O histórico fica em ", h("a", { href: "#/registros/eventos" }, "Acontecimentos"), ".") }));
  };
  const get = async () => { if (!on()) return; const [a, b] = await Promise.allSettled([api("ids/status"), api("ids/alerts")]); if (ctx.signal.aborted) return; st = a.value || null; broken = a.reason || null; if (b.value) alerts = b.value; live(); };
  ctx.draw(() => { const i = S.draft.ids;
    mount(body, needs("ids", "Detecção de invasões"), top, list, settings("Como agir", null, [{ k: "mode", label: "Quando reconhecer um ataque", type: "seg", opts: [["detect", "Só avisar"], ["block", "Avisar e bloquear"]] }, { k: "tip", type: "note", if: (v) => v.mode === "block", label: note("warn", "Use primeiro “Só avisar” por alguns dias e marque os alarmes falsos. Bloquear cedo demais pode derrubar sistemas do cartório.") },
      { k: "block_severity", label: "Bloquear", type: "select", if: (v) => v.mode === "block", opts: [[1, "Só os graves"], [2, "Graves e médios"], [3, "Todos"]] }, { k: "interfaces", label: "Examinar nestas portas", type: "checks", opts: ifOpts(["wan", "lan", "opt"]), help: "Nenhuma marcada: todos os links de internet." },
      { k: "disabled_sids", label: "Regras ignoradas", type: "list", rows: 3, map: Number, check: (a) => (a.some((n) => !Number.isInteger(n) || n < 1) ? "Use só números de regras." : null), help: "Número de cada regra que dava alarme falso." }, { k: "update_hours", label: "Atualizar as regras a cada (horas)", type: "number", min: 6, max: 720, req: true, more: true }], () => i, (c, v) => { for (const k in v) if (v[k] !== undefined) c.ids[k] = v[k]; }));
    live(); });
  get(); ctx.every(10000, () => !body.contains(document.activeElement) && get());
}
