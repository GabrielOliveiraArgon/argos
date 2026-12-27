// Bring the configuration of a pfSense: choose the file, match the cards, read the report, apply.
import { h, mount, panel, table, tag, note, kv, btn, form, icon, ask, busy, toast, empty } from "../ui.js";
import { api } from "../api.js";
import { S, changes, loadConfig, gatewayNote } from "../state.js";
import { V, isIp4, plural } from "../format.js";

const v4 = (i) => Object.values(i.addresses || {})[0]?.find((a) => isIp4(a.split("/")[0]));
const waiting = () => changes().length > 0 || !!S.pending;
const SKIP = "-";      // in the list "" means not chosen yet; the server gets "" for a card that is not used
const HOLD = "Aplique ou descarte antes as alterações que estão aguardando.";

export function pfsense(body, ctx) {
  if (S.session.role !== "admin") return mount(body, panel(null, empty("Somente administradores", "O arquivo do pfSense contém senhas e chaves da rede.")));
  let text = "", cards = [], res = null, fresh = false;
  const setup = h("div"), report = h("div", { "aria-live": "polite" }), file = h("input.input", { type: "file", id: "pfxml", accept: ".xml" });
  const forget = () => { text = ""; res = null; mount(setup); mount(report); };
  file.addEventListener("change", forget);
  const open = btn("Ler arquivo", (e) => { const b = e.currentTarget, f = file.files[0]; if (!f) { file.focus(); return toast("Escolha o arquivo do pfSense.", "warn"); }
    if (f.size > 10e6) return toast("O arquivo passa de 10 MB. Faça o backup do pfSense sem os dados de gráficos (RRD).", "bad");
    busy(b, async () => { forget(); text = await f.text(); [cards, res] = await Promise.all([api("system/devices"), api("import/pfsense", { file: text, check: true })]); if (ctx.signal.aborted) return; match(); }); }, { kind: "primary", k: "read" });

  /** Cards and, when the old one was a pair, the addresses of the other firewall. */
  function match() {
    const { ports, config, notes, peers = {} } = res, pair = notes.some((n) => n.section === "Alta disponibilidade"), nets = pair ? (config?.interfaces || []).filter((i) => i.mode === "static" && v4(i) && Object.keys(i.addresses).length < 2) : [];
    const once = (k) => (v, o) => (v !== SKIP && ports.some((_, i) => `c${i}` !== k && o[`c${i}`] === v) ? "Esta placa já foi escolhida em outra linha." : null);
    const f = form([...ports.map((p, i) => ({ k: `c${i}`, label: `${p.interfaces.join(", ")} (era ${p.name})`, type: "select", req: true, check: once(`c${i}`), opts: [["", "Escolha a placa"], [SKIP, "Não usar esta placa"], ...cards.map((d) => [d.device, `${d.device} · ${d.mac} · ${d.up ? "com cabo" : "sem cabo"}`])] })),
      { k: "skipnote", type: "note", if: (o) => ports.some((_, i) => o[`c${i}`] === SKIP), label: note("warn", h("strong", "O que depende da placa não usada fica de fora"), h("p", "Isso inclui a rede dela, as regras e a VPN presa àquele link, como a do monitoramento. O relatório mostra item por item.")) },
      ...(nets.length ? [{ k: "pairnote", type: "note", label: note("warn", h("strong", "O pfSense fazia par com outro firewall"), h("p", "Com dois firewalls, informe o endereço do outro: o IP virtual continua sendo o gateway dos computadores e passa para o firewall que estiver no ar. Com um só, deixe vazio: o mesmo IP fica fixo neste.")) }] : []),
      ...nets.map((i, n) => ({ k: `p${n}`, label: `Endereço do outro firewall em ${i.description || i.id}`, req: S.draft.ha.enabled, check: V.cidr, ph: "192.168.0.3/24", help: `Este firewall usa ${v4(i)}. ${peers[i.id] ? `Sugestão: ${peers[i.id]}, que não aparece em uso no arquivo. Confira se é o do outro firewall.` : "O outro precisa ser diferente, na mesma rede."}` }))], { ...Object.fromEntries(ports.map((_, i) => [`c${i}`, ""])), ...(S.draft.ha.enabled && Object.fromEntries(nets.map((i, n) => [`p${n}`, peers[i.id] || ""]))) });
    const go = h("button.btn.primary", { type: "submit" }, "Conferir"); f.el.style.display = ""; f.el.classList.add("stack"); f.el.append(h("div", go));
    const stale = () => { if (fresh) { fresh = false; mount(report, note("", "Você mudou uma escolha. Confira de novo para ver o relatório.")); } };
    f.el.addEventListener("input", stale); f.el.addEventListener("change", stale);
    f.el.addEventListener("submit", (e) => { e.preventDefault(); const v = f.read(); if (!v) return;
      const send = { file: text, devices: Object.fromEntries(ports.map((p, i) => [p.name, v[`c${i}`] === SKIP ? "" : v[`c${i}`]])), peer: Object.fromEntries(nets.map((n, i) => [n.id, v[`p${i}`]]).filter(([, a]) => a)) };
      busy(go, async () => { fresh = false; mount(report); res = await api("import/pfsense", { ...send, check: true }); if (ctx.signal.aborted) return; fresh = true; show(send); report.scrollIntoView({ block: "start" }); }); });
    mount(setup, panel("2. Ligue as placas", f.el, { sub: "Diga qual placa deste computador faz o papel de cada placa do pfSense." }));
  }

  const lines = (list) => table([{ label: "Parte", cell: (n) => h("strong", n.section) }, { label: "O que aconteceu", full: true, cell: (n) => h("span.break", n.text) }], list);
  const section = (status, title, tone, sub) => { const l = res.notes.filter((n) => n.status === status); return l.length > 0 && panel(h("span", title, " ", tag(status === "imported" ? plural(l.length, "parte", "partes") : plural(l.length, "item", "itens"), tone)), lines(l), { flush: true, sub }); };
  const all = () => [section("skipped", "Ficou de fora", "bad", "Nada disto passa para o ARGOS. Refaça à mão o que ainda for preciso."), section("adapted", "Foi adaptado", "warn", "Passa para o ARGOS, mas funciona de um jeito diferente. Leia antes de aplicar."), section("imported", "Veio igual", "good"), section("covered", "Não precisa de nada", "", "O ARGOS já faz, ou já estava desligado no pfSense.")];

  function show(send) {
    const c = res.config, lan = (c?.interfaces || []).filter((i) => i.role === "lan").flatMap((i) => i.addresses[res.node] || []).map((a) => a.split("/")[0]), here = location.hostname, moves = isIp4(here) && !here.startsWith("127.") && lan.length > 0 && !lan.includes(here) && !(c.ha?.virtual_ips || []).some((x) => x.address.startsWith(here + "/"));
    const goto_ = `Abra https://${lan[0]}${location.port ? ":" + location.port : ""}, entre e confirme na barra em até 5 minutos.`;
    const out = h("div"), bad = res.errors.length > 0, go = btn("Importar e aplicar", async (e) => { const b = e.currentTarget; if (waiting()) return toast(HOLD, "warn");
      if (!(await ask("Importar do pfSense", `As redes, regras, VPNs e filtros deste ARGOS serão trocados pelos do arquivo. ${moves ? "Você terá 5 minutos" : "Você terá 60 segundos"} para confirmar, ou tudo volta ao que era.`, "Importar e aplicar"))) return;
      await busy(b, async () => {
        if (moves) mount(out, note("warn", h("strong", "O endereço do painel está mudando"), h("p", goto_), h("p", "Se a página nova não abrir, não faça nada: tudo volta sozinho ao que era.")));      // the answer may never arrive here
        let done; try { done = await api("import/pfsense", { ...send, check: false, base_revision: res.revision }); } catch (x) { if (moves && x.code === "offline") return; return mount(out, note("bad", h("strong", x.message), x.errors.length > 0 && h("ul", x.errors.map((y) => h("li", y.message))))); }
        fresh = false; text = ""; file.value = ""; res = { ...res, notes: done.notes }; mount(setup); if (!moves) await loadConfig();
        mount(report, h("div.stack", note("", h("strong", "Configuração importada, em teste"), h("p", `${moves ? goto_ : "Confirme na barra desta página antes do fim da contagem."} A lista abaixo some ao sair desta tela.`)), all()));
      }); }, { kind: "primary", disabled: bad || !S.writable, k: "import" });
    mount(report, h("div.stack", bad && note("bad", h("strong", "Ainda não dá para importar"), h("ul", res.errors.map((x) => h("li", x.message)))), !S.writable && S.reason && note("warn", S.reason), all(),
      panel("3. Aplicar", h("div.stack.tight", kv([["Nome deste firewall", c?.ha?.nodes?.[res.node]?.name || "–"], ["Alta disponibilidade", c?.ha?.enabled ? tag("Vai ligar", "good") : tag("Desligada", "")], ["Gateway dos computadores", [...new Set((c?.dhcp || []).map((x) => x.router).filter(Boolean))].join(", ") || "–"], ["Rede interna", lan.join(", ") || "–"]]),
        c && gatewayNote(S.base, c), moves && note("warn", h("strong", `O painel muda de endereço para ${lan[0]}`), h("p", `Você está em ${here}. Depois de aplicar, abra https://${lan[0]}${location.port ? ":" + location.port : ""} para confirmar em até 5 minutos. O seu computador precisa receber um IP novo: desligue e ligue a rede dele. Na tela do próprio firewall, use https://127.0.0.1:8443, que não muda.`)), out, h("div", go)))));
  }

  mount(body, panel("1. Escolha o arquivo", h("div.stack.tight", h("p", "No pfSense, abra Diagnostics, Backup & Restore e baixe o arquivo completo, sem senha. Nada muda até você aplicar no fim."), h("div.field", h("label", { for: "pfxml" }, "Arquivo config.xml"), file), h("div", open)), { sub: "O arquivo tem senhas e chaves. O ARGOS lê e não guarda uma cópia." }), setup, report);
}
