import { h, mount, icon, iconBtn, btn, helm, dialog, note, toast, tag, table, skeleton, failed, busy, ask, form } from "./ui.js";
import { api } from "./api.js";
import { S, on, emit, now, loadConfig, setStatus, discard, apply, confirm, rollback, changes, settled, typed, rejoin, movesTo, strayVips, gatewayNote, conflicts } from "./state.js";
import { plural } from "./format.js";
import { pauseBand } from "./pause.js";
import { loginPage, signIn } from "./pages/login.js";

// One row per screen. A new screen is one row here and one file in pages/.
const NAV = [
  ["", [["painel", "Painel", "home", "dashboard"]]],
  ["Proteção", [["regras", "Regras", "shield", "rules"], ["nat", "Redirecionamentos", "swap", "nat"], ["grupos", "Grupos de IPs e portas", "tag", "aliases"], ["sites", "Sites e DNS", "globe", "dns"], ["ids", "Detecção de invasões", "radar", "ids"]]],
  ["Rede", [["aparelhos", "Aparelhos", "device", "devices"], ["links", "Links de internet", "links", "links"], ["ha", "Alta disponibilidade", "pair", "ha"], ["rede", "Rede e DHCP", "net", "network"], ["vpn", "VPN", "key", "vpn"], ["banda", "Controle de banda", "gauge", "qos"]]],
  ["Recursos", [["portal", "Portal de visitantes", "wifi", "portal"], ["servicos", "Serviços", "bell", "services"], ["pacotes", "Pacotes", "box", "packages"]]],
  ["Acompanhamento", [["diagnostico", "Autodiagnóstico", "pulse", "diagnosis"], ["registros", "Registros", "list", "logs"], ["metricas", "Métricas", "chart", "metrics"], ["sistema", "Sistema", "gear", "system"]]],
];
const PAGES = Object.fromEntries(NAV.flatMap(([, items]) => items.map(([id, label, , file]) => [id, { label, file }])));
// Every screen is loaded on entry: the browser remembers a module that failed to load, and "try again" could not open it.
const FILES = [...new Set(Object.values(PAGES).map((p) => p.file))], MODS = Object.fromEntries(await Promise.all(FILES.map(async (f) => [f, await import(`./pages/${f}.js`)])));
const root = document.getElementById("app");
let page = null, main, bar, session = null;

const brand = () => h("a.brand", { href: "#/painel" }, helm(), "ARGOS");
const roleTag = { master: ["Principal", "info"], backup: ["Reserva", ""], standalone: ["Firewall único", ""], fault: ["Com falha", "bad"] };

function themeButton() {
  const order = ["auto", "light", "dark"], label = { auto: "Tema: igual ao sistema", light: "Tema: claro", dark: "Tema: escuro" }, ic = { auto: "auto", light: "sun", dark: "moon" };
  const b = iconBtn("auto", "", () => { const t = order[(order.indexOf(document.documentElement.dataset.theme) + 1) % 3]; document.documentElement.dataset.theme = t; localStorage.setItem("argos-theme", t); paint(); });
  const paint = () => { const t = document.documentElement.dataset.theme; b.title = label[t]; b.setAttribute("aria-label", label[t]); b.replaceChildren(icon(ic[t])); };
  paint(); return b;
}
function sideContent(current, signal) {
  const foot = h("div");
  const paint = () => {
    const s = S.status, [text] = roleTag[s?.ha_role] || ["–"];
    mount(foot, h("div", h("b", S.draft?.system.site_name || "ARGOS"), h("br"), s ? `${s.name}, ${text.toLowerCase()}` : "conectando…"));
  };
  paint(); on("status", paint, signal); on("draft", paint, signal);
  return [brand(), h("nav", { "aria-label": "Telas" }, NAV.map(([g, items]) => h("div.nav-group", g && h("p", g), items.map(([id, label, ic]) => h("a", { href: `#/${id}`, "aria-current": id === current ? "page" : null }, icon(ic), label))))),
    h("div.side-foot", foot, h("div.row", h("span", S.session.user), h("span.row", themeButton(), iconBtn("exit", "Sair", logout))))];
}
async function logout() {
  if ((changes().length || typed.size) && !(await ask("Sair do ARGOS", "As alterações que ainda não foram aplicadas serão perdidas.", "Sair mesmo assim"))) return;
  try { await api("logout", {}); } catch { /* the session may already be gone */ }
  start();
}

// ---------- change bar ----------
let timer;
function drawBar() {
  clearInterval(timer);
  if (S.pending) return drawPending();
  const list = S.draft ? changes() : [];
  if (!list.length) return mount(bar);
  mount(bar, h("section.changebar", { "aria-label": "Alterações não aplicadas" }, h("div.row", h("span.count", list.length), h("p", list.length === 1 ? "alteração aguardando" : "alterações aguardando", h("small", "Nada muda na rede até você aplicar.")), conflicts().length > 0 && tag(plural(conflicts().length, "conflito encontrado", "conflitos encontrados"), "warn")),
    h("div.row", btn("Descartar", async () => { if (await ask("Descartar alterações", `${plural(list.length, "alteração será perdida", "alterações serão perdidas")}.`, "Descartar")) discard(); }, { k: "discard" }), btn("Revisar e aplicar", review, { kind: "primary", k: "review" }))));
}
async function review() {
  await settled(); if (!S.draft || !changes().length) return;   // what is reviewed is what gets applied
  const list = changes(), f = form([{ k: "comment", label: "Comentário (opcional)", ph: "Ex.: bloqueio pedido pela recepção", len: 200, help: "Aparece no histórico de revisões." }], { comment: S.fixes.length ? `Autodiagnóstico: ${S.fixes.join("; ")}`.slice(0, 200) : "" });
  const err = h("div"), ok = btn("Aplicar agora", async () => {
    ok.disabled = true; ok.setAttribute("aria-busy", "true");
    try { if (await apply(f.read().comment)) d.close(); }
    catch (e) {
      mount(err, note("bad", h("strong", e.message), e.errors?.length > 0 && h("ul", e.errors.map((x) => h("li", x.message))),
        e.code === "stale" || e.status === 409 ? h("p", "Carregue a versão atual e refaça a sua alteração. ", btn("Carregar versão atual", (ev) => busy(ev.currentTarget, async () => { await loadConfig(); d.close(); }), { kind: "sm" })) : null));
    } finally { ok.disabled = false; ok.removeAttribute("aria-busy"); }
  }, { kind: "primary" });
  const to = movesTo(), port = S.draft.system.web_port, url = to && `${location.protocol}//${to.includes(":") ? `[${to}]` : to}${port === 443 ? "" : ":" + port}/`;
  const moved = to != null && note("warn", h("strong", to ? "O endereço deste painel vai mudar" : "Este endereço do painel vai deixar de existir"), to
    ? h("ol", h("li", "Anote o endereço novo: ", h("strong.break", url)), h("li", "Aplique. Esta página vai parar de responder."), h("li", "Tire e ponha o cabo de rede deste computador, ou desligue e ligue o Wi-Fi, para ele receber um IP novo. Se o IP dele for fixo, troque à mão."), h("li", "Abra o endereço novo, entre e confirme em até 5 minutos."))
    : h("p", "Só aplique se você souber por qual outro endereço vai entrar."), h("p", "Se você não confirmar, tudo volta sozinho ao endereço de hoje."));
  const stray = strayVips(), old = strayVips(S.base), left = stray.some((x) => !old.includes(x)) && note("warn", h("strong", "O IP virtual ficou fora da rede nova"),
    h("p", `Os computadores usam o endereço ${stray.join(", ")} para sair para a internet, e ele não é da rede nova. Antes de aplicar, troque também o IP virtual na tela Alta disponibilidade.`));
  const clash = conflicts(), clashes = clash.length > 0 && note("warn", h("strong", "Esta alteração cria um conflito"), h("ul.clash", clash.map((f) => h("li", h("strong", f.title), h("span", f.effect), h("span.muted", f.how)))), h("p", "Você pode aplicar assim mesmo, ou voltar e ajustar antes."));
  const d = dialog("sheet", "Revisar alterações", [clashes, moved, left, gatewayNote(S.base, S.draft), err, table([{ label: "Ação", cell: (c) => tag(c.verb, { Remover: "bad", Criar: "good" }[c.verb] || "info", { Remover: "trash", Criar: "plus", Reordenar: "swap", Ligar: "play", Desligar: "pause" }[c.verb] || "edit") }, { label: "Item", full: true, cell: (c) => [h("strong", c.what), c.name && h("span.sub.break", c.name)] }], list), f.el,
    note("", "Depois de aplicar, você tem 60 segundos para confirmar, ou 5 minutos se o IP do painel mudar. Se a rede parar e você perder o acesso, o ARGOS volta sozinho à configuração anterior.")], [btn("Voltar", () => d.close()), ok]);
  f.el.addEventListener("submit", (e) => { e.preventDefault(); ok.click(); });
}
function drawPending() {
  const p = S.pending, count = h("span.count"), msg = h("small", "Teste a rede. Sem confirmação, tudo volta ao que era.");
  mount(bar, h("section.changebar", { role: "alertdialog", "aria-label": "Confirmar alteração" }, h("div.row", count, h("p", `Revisão ${p.revision} em teste`, msg)),
    (S.session.role === "admin" || p.user === S.session.user) && h("div.row", btn("Desfazer agora", (e) => busy(e.currentTarget, async () => { if (await rollback()) toast("Alteração desfeita."); })), btn("Está funcionando, manter", (e) => busy(e.currentTarget, async () => { await confirm(); toast(`Revisão ${p.revision} confirmada.`); }), { kind: "primary", k: "confirm" }))));
  let asking = false;
  const tick = async () => {
    const left = Math.ceil(p.expires_at - now());
    count.textContent = `${Math.max(0, left)}s`;
    if (left > -1 || asking) return;
    asking = true;
    try { await loadConfig(); if (!S.pending && S.revision < p.revision) toast(`A revisão ${p.revision} não foi confirmada e foi desfeita.`, "warn"); }
    catch { msg.textContent = "Sem contato com o ARGOS. Ele está voltando à configuração anterior."; setTimeout(() => (asking = false), 2500); }
  };
  tick(); timer = setInterval(tick, 500);
}

// ---------- routing ----------
async function moved() {
  if (!typed.size || location.hash === page?.hash) return route();
  const to = location.hash; history.replaceState(null, "", page.hash);
  if (await ask("Sair sem guardar", "O que você mudou nesta tela ainda não foi guardado e será perdido.", "Sair sem guardar")) { typed.clear(); location.hash = to; }
}
function route() {
  let id, params;
  try { [id, ...params] = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent); } catch { /* a cut or mistyped address */ }
  if (!PAGES[id]) return location.replace("#/painel");
  const same = page?.id === id;
  page?.ac.abort();
  const ac = new AbortController(), signal = ac.signal;
  page = { id, ac, hash: location.hash };
  document.title = `${PAGES[id].label} · ARGOS`;
  const side = h("aside.side", sideContent(id, signal));
  root.querySelector(".shell > .side").replaceWith(side);
  if (!same) scrollTo(0, 0);
  const ctx = {
    params, signal,
    draw(fn) { fn(); on("draft", fn, signal); },
    every(ms, fn) { const t = setInterval(() => document.hidden || fn(), ms); signal.addEventListener("abort", () => clearInterval(t)); },
  };
  try {
    const box = h("div"); main.replaceChildren(box);
    MODS[PAGES[id].file].default(box, ctx);
    box.querySelector(".tabs [aria-current]")?.scrollIntoView({ block: "nearest", inline: "center" });
    if (!same && drawer) main.focus({ preventScroll: true });
  } catch (e) { console.error(e); if (!signal.aborted) mount(main, failed(new Error("Esta tela não abriu. Atualize a página e tente de novo."), route)); }
  drawer = false;
}
let drawer = false;
function openDrawer() {
  const ac = new AbortController();
  const d = h("dialog.drawer", { "aria-label": "Menu", onclose: () => { ac.abort(); d.remove(); }, onclick: (e) => { if (e.target === d || e.target.closest("a")) { drawer = true; d.close(); } } }, h("div.side", sideContent(page.id, ac.signal)));
  document.body.append(d); d.showModal();
}

// ---------- live data ----------
function live(signal) {
  let es, retry, rest, heard;
  const open = () => {
    es = new EventSource("/api/stream"); heard = Date.now();
    es.addEventListener("open", () => { S.live = true; emit("live"); });
    es.addEventListener("status", (e) => { heard = Date.now(); setStatus(JSON.parse(e.data)); });
    for (const k of ["event", "dns", "fw"]) es.addEventListener(k, (e) => emit("log:" + k, JSON.parse(e.data)));
    es.addEventListener("error", () => { S.live = false; emit("live"); if (es.readyState === 2) { clearTimeout(retry); retry = setTimeout(open, 5000); } });
  };
  const poll = async () => {
    // The firewall speaks every 2 s. After a sleep, or its own restart, the old connection can stay open with nobody at the other end.
    if (S.live && !document.hidden && Date.now() - heard > 15000) { stop(); emit("live"); open(); }
    if (S.live || document.hidden) return; try { setStatus(await api("status")); } catch (e) { S.statusError = e; emit("status", null); }
  };
  open(); poll(); const t = setInterval(poll, 5000);
  // The browser allows six connections to one address, and each open tab holds one: a forgotten tab gives its own back.
  const stop = () => { es.close(); clearTimeout(retry); S.live = false; };
  document.addEventListener("visibilitychange", () => {
    clearTimeout(rest);
    if (document.hidden) rest = setTimeout(stop, 60000); else if (es.readyState === 2) { clearTimeout(retry); open(); poll(); }
  }, { signal });
  // A page kept for the "back" button is frozen before that minute ends, and would hold its connection.
  addEventListener("pagehide", stop, { signal });
  addEventListener("pageshow", (e) => { if (e.persisted && es.readyState === 2) { open(); poll(); } }, { signal });
  signal.addEventListener("abort", () => { stop(); clearTimeout(rest); clearInterval(t); });
}

async function openPanel() {
  session = new AbortController(); const { signal } = session;
  mount(root, h("p.boot", { role: "status" }, "Carregando a configuração…"));
  try { await loadConfig(); } catch (e) { if (S.session?.user) mount(root, h("main", failed(e, openPanel))); return; }
  main = h("main", { id: "conteudo", tabindex: "-1" }); bar = h("div");
  mount(root, h("a.skip", { href: "#conteudo", onclick: (e) => { e.preventDefault(); main.focus(); } }, "Ir para o conteúdo"),
    h("header.top", brand(), iconBtn("menu", "Abrir menu", openDrawer)), h("div.shell", h("aside.side"), h("div.work", pauseBand(signal), main)), bar);
  on("draft", drawBar, signal); drawBar();
  addEventListener("hashchange", moved, { signal });
  addEventListener("beforeunload", (e) => { if (typed.size || (!S.pending && changes().length)) e.preventDefault(); }, { signal });
  live(signal); route();
}
export async function start() {
  session?.abort(); page?.ac.abort(); page = null; clearInterval(timer); typed.clear(); mount(root, h("p.boot", { role: "status" }, "Abrindo o ARGOS…")); S.draft = S.base = S.pending = S.status = null;
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  try { S.session = await api("session"); } catch (e) { return mount(root, h("main", failed(e, start))); }
  if (S.session.user) return openPanel();
  document.title = "Entrar · ARGOS";
  loginPage(root, start);
}
// The second half of a double click may land on a window or bar that only just appeared, or on what was under the one that closed.
// It would apply without a review, so it does nothing.
let layer;
addEventListener("click", (e) => { const now = e.target.closest?.("dialog, .changebar") || root; if (e.detail > 1 && now !== layer) { e.preventDefault(); e.stopImmediatePropagation(); } else layer = now; }, true);
/** The session ended with the panel open. The person signs in over it, and what was typed or waiting is still there. */
addEventListener("argos:expired", () => {
  const user = S.session?.user; if (!user) return;
  S.session.user = null; if (!S.draft) return start();
  const f = signIn(async () => {
    if (S.session.user !== user) return start();
    try { await rejoin(); } catch (e) { if (S.session.user) toast(e.message, "bad"); }
    d.close();
  }, "", "Sua sessão terminou. Entre de novo para continuar de onde parou."); f.el.classList.add("stack");
  const d = dialog("box", "Entrar no ARGOS", f.el); d.classList.add("again"); d.querySelector("header button").remove();
  d.addEventListener("cancel", (e) => e.preventDefault()); d.addEventListener("close", () => S.session.user || start());
  f.ctl.username.input.value = user; f.ctl.password.input.focus();
});
start();
