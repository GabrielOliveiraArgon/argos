// The self-diagnosis: what is wrong now, why something does not work, and what was repaired. The server thinks; this only shows and proposes.
import { h, mount, head, tabs, panel, btn, tag, note, load, busy, ask, toast, toggle, form, empty, laurel, helm, icon, dialog, selecting, skeleton } from "../ui.js";
import { api } from "../api.js";
import { S, canEdit, waiting, HOLD, send, loadConfig, now, propose } from "../state.js";
import { tryEdit } from "../crud.js";
import { dateTime, duration, plural } from "../format.js";

const TABS = [["#/diagnostico", "Situação"], ["#/diagnostico/porque", "Por que não funciona?"], ["#/diagnostico/historico", "Histórico"]];
const TONE = { error: "bad", warn: "warn", info: "info" }, WORD = { error: "Problema", warn: "Atenção", info: "Dica" };
const admin = () => S.session?.role === "admin";

export default function (root, ctx) {
  const tab = ctx.params[0] || "", body = h("div.stack"), acts = h("div.row");
  mount(root, head("Autodiagnóstico", "O ARGOS confere a rede e a configuração, resolve sozinho o que é seguro e mostra como resolver o resto.", acts), tabs(TABS, "#/diagnostico" + (tab && "/" + tab), "Partes desta tela"), body);
  ({ "": now_, porque: why, historico: history }[tab] || now_)(body, ctx, acts);
}

const AUTO = { soon: ["O ARGOS vai corrigir sozinho em instantes", "info", "refresh"], failed: ["Tentei 3 vezes e não resolveu", "bad"], off: ["A correção automática está desligada", "warn"] };
function now_(body, ctx, acts) {
  let data = null, checking = false;
  const check = (b) => busy(b, async () => { checking = true; paint(); try { data = await api("diagnosis/run", {}); toast(data.items.some((f) => f.level === "error" && !f.ignored) ? "Conferência terminada. Há problemas a resolver." : "Conferência terminada."); } finally { checking = false; paint(); } });
  const button = btn("Verificar agora", (e) => check(e.currentTarget), { ic: "refresh", kind: "primary", k: "check" });
  if (admin()) mount(acts, button);
  const fix = (f, b) => busy(b, async () => {
    if (S.pending) throw new Error("Confirme ou desfaça antes a alteração em teste.");
    const before = JSON.stringify(S.draft);
    await tryEdit((c) => propose(c, f.change)).then(() => {
      if (JSON.stringify(S.draft) === before) return toast("Isso já está nas alterações que aguardam.", "warn");
      S.fixes = [...new Set([...S.fixes, f.change.label])]; toast("Correção preparada. Confira em Revisar e aplicar: nada mudou ainda.");
    }, () => {});
    paint();
  });
  const save = (path, what) => async (b) => busy(b, async () => { data = await api("diagnosis/" + path, what); paint(); });
  const card = (f) => h("article.finding." + TONE[f.level], { "aria-label": f.title },
    h("span.mark", icon(f.level === "info" ? "info" : "warn")),
    h("div.what", h("h3", h("span.sr", WORD[f.level] + ": "), f.title), f.effect && h("p", f.effect), f.how && h("p.how", h("strong", "Como resolver: "), f.how),
      f.auto && tag(...AUTO[f.auto]),
      f.symptoms.length > 0 && h("details.more", h("summary", plural(f.symptoms.length, "aviso vem desta causa", "avisos vêm desta causa")), h("ul.dots", f.symptoms.map((s) => h("li", s))))),
    h("div.row", f.change && canEdit() && btn(f.change.label, (e) => fix(f, e.currentTarget), { kind: "primary sm", k: "fix:" + f.id }), f.link && h("a.btn.sm", { href: "#/" + f.link }, "Abrir a tela"),
      admin() && S.writable && btn(f.ignored ? "Voltar a avisar" : "Ignorar", (e) => save("ignore", { id: f.id, ignore: !f.ignored })(e.currentTarget), { kind: "ghost sm", k: "ig:" + f.id, "aria-label": `${f.ignored ? "Voltar a avisar" : "Ignorar"}: ${f.title}` })));
  function paint() {
    if (!data || ctx.signal.aborted) return;
    if (!data.at) return mount(body, h("section.panel", h("div.verdict", helm(), h("div", h("h1", checking ? "Conferindo tudo…" : "Ainda não conferi nada"), h("p.muted", checking ? "Leva até meio minuto." : "A primeira conferência sai em instantes, sozinha.")))));
    const on = data.items.filter((f) => !f.ignored), quiet = data.items.filter((f) => f.ignored), real = on.filter((f) => f.level !== "info"), worst = real.some((f) => f.level === "error") ? "bad" : real.length ? "warn" : "good";
    const areas = data.areas.map((a) => { const list = real.filter((f) => f.area === a.id); return [a.label, list.length, list.some((f) => f.level === "error") ? "bad" : list.length ? "warn" : "good"]; });
    mount(body,
      h("section.panel", { "aria-label": "Situação" }, h("div.verdict", worst === "good" ? laurel() : helm(worst), h("div", h("h1", { role: "status" }, checking ? "Conferindo tudo…" : worst === "good" ? "Tudo certo" : real.length === 1 ? "1 ponto para resolver" : `${real.length} pontos para resolver`),
        h("p.muted", checking ? "Leva até meio minuto." : `Conferido há ${duration(Math.max(0, now() - data.at))}. O ARGOS confere sozinho a cada minuto.`))),
        h("ul.areas", areas.map(([label, n, tone]) => h("li." + tone, icon(tone === "good" ? "check" : "warn"), h("span", label), h("strong", n ? plural(n, "aviso", "avisos") : "Certo"))))),
      real.length > 0 && h("section.panel.findings", { "aria-label": "O que resolver" }, h("header", h("div", h("h2", "O que resolver"), h("p", "O mais grave vem primeiro."))), real.map(card)),
      on.length > real.length && h("section.panel.findings", { "aria-label": "Dicas" }, h("header", h("div", h("h2", "Dicas"), h("p", "Não atrapalham agora. Vale arrumar quando der."))), on.filter((f) => f.level === "info").map(card)),
      quiet.length > 0 && panel(null, h("details.more", h("summary", plural(quiet.length, "aviso ignorado", "avisos ignorados")), h("div.findings", quiet.map(card)))),
      h("div.cols", panel("Correção automática", h("div.stack.tight", h("div.switchline", h("div", h("strong", "Corrigir sozinho o que é seguro"), h("p.muted.small", "Religa um serviço parado, refaz um arquivo alterado e recarrega as regras. Nunca muda regra, bloqueio, IP nem acesso: isso só com o seu clique e a sua confirmação.")),
        toggle("Corrigir sozinho o que é seguro", data.auto, async (v, el) => { if (!v && !(await ask("Desligar a correção automática", "Se um serviço parar, ele só volta quando alguém resolver.", "Desligar"))) { el.checked = true; return; } save("auto", { on: v })(el).then(() => paint()); }, { disabled: !admin() || !S.writable })))),
      panel("O que foi conferido", h("div.stack.tight", h("ul.checked", data.checked.map((c) => h("li", icon("check"), c))), data.skipped.length > 0 && note("warn", `Não consegui conferir: ${data.skipped.join(", ")}.`),
        admin() && h("div", btn("Relatório para o suporte", (e) => busy(e.currentTarget, report), { ic: "save", kind: "sm", k: "report" }))))));
  }
  const get = async () => { const r = await api("diagnosis"); if (!checking) data = r; };
  load(body, async () => { await get(); if (!data.at && admin()) setTimeout(() => button.isConnected && button.click()); return data; }, () => h("div"), ctx.signal).then(() => { if (data) paint(); });
  ctx.every(15000, async () => { if (checking || selecting(body) || body.querySelector("details[open]")) return; try { await get(); paint(); } catch { /* the next one tells */ } });
}

async function report() {
  const text = JSON.stringify(await api("diagnosis/report"), null, 2);
  const d = dialog("sheet", "Relatório para o suporte", [note("", h("p", "Confira antes de enviar. Senhas não entram, e nomes, sites, IPs públicos e e-mails aparecem como \"oculto-1\", \"oculto-2\". O ARGOS não envia nada: você baixa o arquivo e manda para quem quiser.")), h("pre.report", { tabindex: "0", "aria-label": "Conteúdo do relatório" }, text)],
    [btn("Fechar", () => d.close()), btn("Baixar", () => { const url = URL.createObjectURL(new Blob([text], { type: "application/json" })); Object.assign(document.createElement("a"), { href: url, download: "argos-relatorio.json" }).click(); setTimeout(() => URL.revokeObjectURL(url), 10000); }, { kind: "primary", ic: "save" })]);
}

// ---------- why does it not work ----------
let asked = null;                                    // what was typed last, kept while the panel is open
function why(body, ctx) {
  const answer = h("div", { "aria-live": "polite" });
  if (!admin()) return mount(body, note("", "Só um administrador pode testar o caminho de um aparelho, porque a resposta mostra os sites dele."));
  const redirects = S.base.firewall.port_forwards.map((p) => [p.id, p.description || `porta ${p.external_port || p.protocol}`]);
  const inward = (v) => v.kind === "in";
  const f = form([
    { k: "kind", label: "O que não funciona", type: "seg", opts: [["out", "Um site ou sistema"], ["in", "O acesso de fora"]] },
    { k: "device", label: "Aparelho", ph: "192.168.0.50 ou Balcão 1", req: true, if: (v) => !inward(v), len: 253, help: "O IP, o MAC ou o nome do aparelho que está com o problema." },
    { k: "target", label: "Site ou endereço", ph: "www.gov.br", req: true, if: (v) => !inward(v), len: 2000, help: "Pode colar o endereço inteiro do navegador." },
    { k: "port", label: "Porta", type: "number", min: 1, max: 65535, ph: "443", more: true, if: (v) => !inward(v), help: "Vazio usa a do endereço, ou 443." },
    { k: "redirect", label: "Redirecionamento", type: "select", req: true, opts: [[null, "Escolha"], ...redirects], if: inward, help: redirects.length ? null : "Nenhum redirecionamento cadastrado." },
  ], asked || { kind: "out" });
  const ok = btn("Descobrir a causa", () => f.el.requestSubmit(), { kind: "primary", ic: "search", k: "why" });
  f.el.addEventListener("submit", (e) => {
    e.preventDefault(); if (ok.disabled) return; const v = f.read(); if (!v) return; asked = v;
    mount(answer, skeleton(4));
    busy(ok, async () => { try { const r = await api("diagnosis/why", inward(v) ? { redirect: v.redirect } : { device: v.device, target: v.target, port: v.port }); if (!ctx.signal.aborted) mount(answer, result(r)); } catch (err) { mount(answer); f.fail(err); } });
  });
  mount(body, h("div.cols.wide-r", panel("Por que não funciona?", h("div.stack", f.el, h("div", ok)), { sub: "O ARGOS segue o caminho do aparelho até o destino e aponta onde para." }), answer));
}
const STEP = { true: ["good", "check", "Certo"], false: ["bad", "x", "Parou aqui"], null: ["warn", "info", "Observação"] };
const result = (r) => h("section.panel", { "aria-label": "Resposta" }, h("div.verdict", helm({ true: "good", false: "bad", null: "warn" }[r.ok]), h("div", h("h1.answer", r.title), r.how && h("p", h("strong", "Como resolver: "), r.how), r.link && h("p", h("a", { href: "#/" + r.link }, "Abrir a tela")))),
  h("ol.path", r.steps.map((s) => { const [tone, ic, word] = STEP[s.ok]; return h("li." + tone, h("span.mark", icon(ic)), h("div", h("strong", s.title), h("span.sr", ` (${word})`), h("p", s.text))); })));

// ---------- history ----------
const HOW = { auto: ["Corrigido sozinho", "good"], note: ["Aviso", "warn"], change: ["Corrigido por você", "info"] };
function history(body, ctx) {
  const box = h("div"); mount(body, panel("O que foi encontrado e corrigido", box, { flush: true, sub: "As correções com o seu clique podem ser desfeitas enquanto forem a última alteração. As mais antigas ficam em Sistema, Histórico de alterações." }));
  const get = () => load(box, () => api("diagnosis/history"), (rows) => rows.length ? h("ul.past", rows.map((r) => { const [word, tone] = r.how === "note" && r.level === "error" ? ["Problema", "bad"] : HOW[r.how];
    return h("li", tag(word, tone), h("div", h("p.break", r.text.replace(/^(Autodiagnóstico|Corrigido sozinho): /, "")), h("p.muted.small", dateTime(r.ts), r.user && `, ${r.user}, revisão ${r.revision}`)),
      r.undo && r.revision > 1 && canEdit() && admin() && btn("Desfazer", async (e) => { const b = e.currentTarget; if (waiting()) return toast(HOLD, "warn"); if (await ask("Desfazer a correção", `A configuração volta a ser a de antes da revisão ${r.revision}. Você tem 60 segundos para confirmar.`, "Desfazer", { danger: false })) busy(b, async () => { if (await send(`revisions/${r.revision - 1}/restore`, {})) await loadConfig(); }); }, { ic: "undo", kind: "sm", k: "undo" })); })) : empty("Nada ainda", "O que o ARGOS encontrar e corrigir aparece aqui."), ctx.signal);
  get(); let pending = !!S.pending; ctx.draw(() => { if (pending !== !!S.pending) { pending = !!S.pending; get(); } });
}
