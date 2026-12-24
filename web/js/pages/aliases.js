// S05
import { h, mount, head, table, tag, sheet, empty, panel, search, note, iconBtn, busy, toast } from "../ui.js";
import { api } from "../api.js";
import { S, edit, newId, saveItem } from "../state.js";
import { actions, addBtn } from "../crud.js";
import { V, domainOf, plural, dateTime } from "../format.js";
import { ruleName } from "./rules.js";

const KIND = { address: ["IPs e redes", "net"], port: ["Portas", "swap"], country: ["Países", "globe"], url: ["Lista da internet", "links"], host: ["Nomes de sites", "globe"] };
const list = (c) => c.firewall.aliases;
const usedBy = (id) => S.draft.firewall.rules.filter((r) => [r.source, r.destination].some((e) => e.address_aliases.includes(id) || e.port_aliases.includes(id)));
const country = (() => { const d = new Intl.DisplayNames(["pt-BR"], { type: "region" }); return (c) => { try { return d.of(c); } catch { return c; } }; })();

function open(x) {
  const v = { kind: "address", update_hours: 24, ...x }; for (const k in KIND) v["v_" + k] = v.kind === k ? v.values : [];
  const field = (k, label, extra) => ({ k: "v_" + k, label, type: "list", rows: 7, req: true, if: (o) => o.kind === k, off: [], ...extra });
  const users = x ? usedBy(x.id) : [];
  sheet(x ? "Editar grupo" : "Novo grupo", [
    { k: "description", label: "Nome", req: true, len: 200, ph: "Ex.: Impressoras" },
    ...(users.length ? [] : [{ k: "kind", label: "Tipo", type: "seg", opts: Object.entries(KIND).map(([k, t]) => [k, t[0]]) }]),
    field("address", "IPs ou redes", { check: V.net, ph: "192.168.0.40\n192.168.1.0/24", help: "Um por linha. Pode colar uma lista." }), field("port", "Portas", { check: V.port, ph: "443\n5000-5100" }),
    field("country", "Países", { rows: 4, map: (s) => s.toUpperCase(), ph: "RU\nCN", check: (a) => { const b = a.find((c) => !/^[A-Z]{2}$/.test(c) || country(c) === c); return b ? `“${b}” não é uma sigla de país com duas letras.` : null; }, help: "Siglas de duas letras, uma por linha. Ex.: RU, CN, US." }),
    field("url", "Endereços das listas", { rows: 3, ph: "https://exemplo.org/lista.txt", check: (a) => { const b = a.find((u) => !/^https?:\/\/\S+$/.test(u)); return b ? `“${b}” precisa começar com https://.` : null; }, help: "Um IP ou rede por linha dentro de cada lista." }),
    field("host", "Nomes", { ph: "sistema.exemplo.com.br\n198.51.100.20", map: (s) => (V.net(s) ? domainOf(s) : s), check: (a) => (a.length > 500 ? "Use até 500 nomes." : a.some((x) => x.startsWith("*.")) ? "Não use asterisco. Escreva cada nome." : V.domain(a.filter((x) => V.net(x)))), help: "Um por linha. Pode misturar com IPs e redes. O ARGOS procura os IPs de cada nome a cada 5 minutos, e um IP antigo ainda vale por até 1 hora. Se um nome parar de responder, valem os últimos IPs conhecidos e aparece um aviso." }),
    { k: "update_hours", label: "Atualizar a cada (horas)", type: "number", min: 1, max: 720, req: true, if: (o) => ["country", "url"].includes(o.kind ?? v.kind), off: 24 },
  ], v, (o) => { const kind = o.kind ?? v.kind; return edit((c) => saveItem(list(c), { id: x?.id || newId("g"), enabled: true, description: o.description, kind, update_hours: o.update_hours, values: o["v_" + kind] })); },
  { intro: users.length > 0 && note("", `Usado em ${plural(users.length, "regra", "regras")}: ${users.map(ruleName).join(", ")}. A mudança vale para todas.`) });
}
export default function (root, ctx) {
  let q = ""; const box = h("div"), top = h("div"), bar = h("div.row", search("", (v) => { q = v.toLowerCase(); draw(); }, "Filtrar por nome ou valor"));
  mount(root, top, h("div.stack", bar, box));
  let feeds = null, broken = null; const feed = (a) => ["url", "country", "host"].includes(a.kind);
  const get = async () => { if (!list(S.draft).some(feed)) return; try { feeds = Object.fromEntries((await api("feeds/lists")).map((f) => [f.id, f])); broken = null; } catch (e) { broken = e; } if (!ctx.signal.aborted) draw(); };
  const refresh = (a) => (e) => busy(e.currentTarget, async () => { await api(`feeds/${encodeURIComponent(a.id)}/update`, {}); toast("Atualização iniciada."); await get(); });
  const state = (a) => { const f = feeds?.[a.id]; if (broken) return h("span.sub", `Situação da lista indisponível. ${broken.message}`); if (!f) return feeds && h("span.sub", a.kind === "host" ? "Os IPs aparecem depois de aplicar." : "Será baixada depois de aplicar.");
    return [h("span.sub", `${plural(f.entries, a.kind === "host" ? "endereço" : "faixa", a.kind === "host" ? "endereços" : "faixas")} · ${f.updating ? "atualizando agora" : f.updated ? `atualizada em ${dateTime(f.updated)}` : (a.kind === "host" ? "ainda sem resposta" : "ainda não baixada")}`), f.error && !f.updating && h("div", a.kind === "host" ? [tag("Um nome não responde", "warn"), h("span.sub", `Aviso: ${f.error}. ${f.updated ? "Continuam valendo os últimos IPs conhecidos." : "O grupo só começa a valer quando todos os nomes responderem."}`)] : [tag("A última atualização falhou", "bad"), h("span.sub", `${f.error} ${f.updated ? "Continua valendo a última cópia boa." : "Ainda não há uma cópia boa, então o grupo está vazio."}`)])]; };
  const label = (a, v) => (a.kind === "country" ? country(v) : v);
  const draw = () => {
    const all = list(S.draft), rows = all.filter((a) => !q || [a.description, a.id, ...a.values.map((v) => label(a, v))].join(" ").toLowerCase().includes(q)), name = (a) => a.description || a.id;
    bar.hidden = !all.length;
    mount(top, head("Grupos de IPs e portas", "Dê um nome a um conjunto e use-o em várias regras. Ao mudar o grupo, todas as regras acompanham.", addBtn("Novo grupo", () => open())));
    mount(box, panel(null, table([{ label: "Grupo", full: true, cell: (a) => h("strong", name(a)) }, { label: "Tipo", cell: (a) => tag(KIND[a.kind][0], "", KIND[a.kind][1]) },
      { label: "Conteúdo", full: true, cell: (a) => h("span.break", a.values.slice(0, 6).map((v) => label(a, v)).join(", "), a.values.length > 6 && ` e mais ${a.values.length - 6}`, feed(a) && state(a)) },
      { label: "Usado em", cell: (a) => { const n = usedBy(a.id).length; return n ? plural(n, "regra", "regras") : h("span.muted", "nenhuma regra"); } },
      { label: "", cls: "act", cell: (a) => [feed(a) && feeds?.[a.id] && S.session.role === "admin" && iconBtn("refresh", `Atualizar ${name(a)} agora`, refresh(a), { disabled: feeds[a.id].updating, k: "f" + a.id }), actions(name(a), list, a, open)] }], rows,
    { empty: q ? empty("Nenhum grupo combina com o filtro") : empty("Nenhum grupo ainda", "Exemplos úteis: Servidores, Impressoras, Computadores da recepção, países que nunca devem acessar a rede.", addBtn("Novo grupo", () => open())) }), { flush: true }));
  };
  ctx.draw(draw); get();
  ctx.every(3000, () => { if (S.base && list(S.base).some((a) => feed(a) && (!feeds?.[a.id] || feeds[a.id].updating))) get(); });
}
