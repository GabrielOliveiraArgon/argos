// A clumsy person in front of the panel: random screens, double clicks, wrong values, leaving without saving, two tabs, the wrong
// file, the power cord. The panel is ARGOS's own (panel.py); only the system under it is simulated.
//   PYTHON=... node robo.mjs PORT FIRST COUNT [OUT.jsonl]     runs the seeds FIRST..FIRST+COUNT-1; one seed again: node robo.mjs 8300 77 1
// VERBOSE=1 tells every step. Same seed, same choices; what the clock decides (a double click against a slow answer) may vary, so
// each line of OUT also has the steps as they happened. Exit code 1 when something was found.
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { launch, sleep } from "./browser.mjs";
import { ROUTES as ALL } from "./routes.mjs";
const ROUTES = process.env.SCREENS?.split(",") || ALL;

const [port, first, count] = [2, 3, 4].map((i) => Number(process.argv[i])), out = process.argv[5], base = `http://127.0.0.1:${port}`, say = process.env.VERBOSE ? console.log : () => {};
const dir = mkdtempSync(join(process.env.DISK || tmpdir(), "argos-robo-")), PASSWORD = "argos-demo-1";
const rng = (a) => () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };

// ---------- the machine ----------
let proc, gone;
async function power() {
  proc = spawn(process.env.PYTHON || "python3", [fileURLToPath(new URL("panel.py", import.meta.url)), String(port), join(dir, "disk")], { stdio: ["ignore", "ignore", "inherit"], env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
  gone = new Promise((r) => proc.on("exit", r));
  for (let i = 0; i < 200; i++) { if (await fetch(base + "/robo/state").then(() => true, () => false)) return; await sleep(50); }
  throw new Error("the panel did not start");
}
async function cord() { proc.kill("SIGKILL"); await gone; await power(); }
const robo = async (what, body) => { const r = await fetch(`${base}/robo/${what}`, body && { method: "POST", body: JSON.stringify(body) }), d = await r.json(); if (!r.ok) throw new Error("engine: " + d.error); return d; };

// ---------- files somebody could pick by mistake ----------
const FILES = { "foto.jpg": Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 74, 70, 73, 70, 0]), "vazio.xml": "", "planilha.csv": "nome;valor\nAna;10\n", "cortado.xml": "<?xml version=\"1.0\"?><pfsense><version>22.9</version><interfaces><wan>", "outro.xml": "<?xml version=\"1.0\"?><nota><valor>1</valor></nota>",
  "backup-errado.argos": "ARGOS1 isto nao e um backup", "config.xml": `<?xml version="1.0"?><pfsense><version>22.9</version><system><hostname>fw</hostname><domain>exemplo.lan</domain></system><interfaces><wan><enable/><if>igb0</if><ipaddr>dhcp</ipaddr><descr>FIBRA</descr></wan><lan><enable/><if>igb1</if><ipaddr>192.168.77.1</ipaddr><subnet>24</subnet><descr>LAN</descr></lan></interfaces><dhcpd><lan><enable/><range><from>192.168.77.100</from><to>192.168.77.200</to></range></lan></dhcpd><filter><rule><type>pass</type><interface>lan</interface><source><network>lan</network></source><destination><any/></destination><descr>Saida</descr></rule></filter></pfsense>` };
for (const [name, data] of Object.entries(FILES)) writeFileSync(join(dir, name), data);

// ---------- what runs inside the page ----------
const inPage = () => {
  const real = window.fetch; window.__net = 0; window.__ends = 0;
  window.fetch = async (...a) => { window.__net++; try { return await real(...a); } finally { window.__net--; window.__ends++; } };
};
/** Everything a person could touch now, and how the page looks. */
const look = async () => {
  const seen = (e) => !e.classList.contains("skip") && e.checkVisibility({ visibilityProperty: true }) && !e.closest("[inert]"), top = [...document.querySelectorAll("dialog[open]")].at(-1), bar = document.querySelector(".changebar");
  const name = (e) => (e.getAttribute("aria-label") || (e.labels?.[0]?.textContent) || e.textContent || e.placeholder || e.type || "").replace(/\s+/g, " ").trim().slice(0, 60);
  const all = [...(top || document).querySelectorAll("button, a[href], summary, input, select, textarea")].filter((e) => seen(e) && !e.disabled && !/^https?:/.test(e.getAttribute("href") || "")), where = top ? "janela" : "tela";
  window.__all = all;
  const st = document.getElementById("app") && (await import("/js/state.js")), S = st?.S, text = document.body.innerText;
  return {
    where, controls: all.map((e, i) => ({ i, name: name(e), kind: e.tagName === "INPUT" ? (e.type === "checkbox" || e.type === "radio" ? "marca" : e.type === "file" ? "arquivo" : "campo") : e.tagName === "TEXTAREA" ? "campo" : e.tagName === "SELECT" ? "lista" : e.tagName === "A" ? "link" : "botão", type: e.type, form: !!e.closest("form"), bar: !!bar?.contains(e) })),
    title: top?.querySelector("h2")?.textContent || "", h1: document.querySelector("main h1")?.textContent || "", hash: location.hash, text, empty: text.trim().length < 5, net: window.__net,
    waiting: document.querySelectorAll("[aria-busy=true]").length, skeleton: !!document.querySelector(".skel, .boot"), draft: S?.draft ? st.changes().length : 0, live: !!S?.draft, pending: !!S?.pending, revision: S?.revision, user: S?.session?.user || null,
    size: S?.draft ? JSON.stringify(S.draft).length : 0, items: S?.draft ? (function n(x) { return Array.isArray(x) ? x.length + x.reduce((a, y) => a + n(y), 0) : x && typeof x === "object" ? Object.values(x).reduce((a, y) => a + n(y), 0) : 0; })(S.draft) : 0,
    names: S?.draft ? JSON.stringify([S.draft, S.base]) : "",
  };
};
const aim = (i) => { const e = window.__all?.[i]; if (!e?.isConnected) return null; e.scrollIntoView({ block: "center", inline: "center" }); const t = e.labels?.[0] && !e.checkVisibility({ opacityProperty: true }) ? e.labels[0] : e, r = t.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2, hit = document.elementFromPoint(x, y); return { x, y, ok: !!hit && (t.contains(hit) || hit.contains(t) && hit.closest("label,a,button") === hit || [...(e.labels || [])].some((l) => l.contains(hit))), by: hit ? `${hit.tagName}.${hit.className?.baseVal ?? hit.className}` : "", r: [r.width, r.height], over: !!hit?.closest("dialog") && !t.closest("dialog") }; };

const WRONG = ["", " ", "abc", "0", "-1", "99999", "999999999999", "1.5", "192.168.0", "192.168.0.999", "192.168.0.1", "192.168.0.1/24", "192.168.0.2/24", "10.0.0.0/8", "0.0.0.0/0", "192.168.0.10-192.168.0.5", "80", "80,443", "443-80", "70000", "22 80 443", "exemplo.com.br", "https://www.exemplo.com.br/pagina?x=1", "exemplo..com", "*.exemplo.com", "gov.br", "ação é ótima", "Impressora do balcão", "a\"b'c", "<b>x</b>", "${x}`;", "../../etc", "nome com espaço no fim ", "x".repeat(300), "😀", "3c:52:82:10:aa:01", "3C-52-82-10-AA-77", "fe80::1", "2001:db8::1/64", "08:00", "25:61", "admin", "Admin", "argos-demo-1", "senha nova", "123456", "1", "50", "100", "1000", "192.168.0.77", "192.168.0.100", "1.1.1.1", "8.8.8.8"];
const WORDS = [...new Set([PASSWORD, ...WRONG, ...WRONG.map((w) => w.trim())])];
const BAD = /\bundefined\b|\[object |\bNaN\b|\bInfinity\b|value_error|type_error|Traceback|Internal Server|\bfield required\b|valor inválido: [a-z]+ [a-z]+ [a-z]+|\bis not a valid\b|falha ao gerar os arquivos: |Invalid Date/;

// ---------- one sequence ----------
async function sequence(seed, p) {
  const r = rng(seed), pick = (l) => l[Math.floor(r() * l.length)], chance = (x) => r() < x, trace = [], found = [], tabs = [p];
  const start = pick(["par", "par", "par", "sozinho", "sozinho", "novo", "novo", "primeiro"]), role = start === "par" && chance(0.08) ? "backup" : "master", viewer = start !== "primeiro" && chance(0.06), hurry = pick([0.1, 0.3, 0.6]), phone = chance(0.12);
  let page = p, view, known, applied = 0, typed = "", cut = false, authorised = true, last = "";
  const note = (kind, what) => { if (!found.some((f) => f.kind === kind && f.what === what)) { found.push({ kind, what, step: trace.length, after: last, hash: view?.hash }); say("   !!", kind, what); } };
  const did = (x) => { trace.push(x); last = x; say(`  ${((Date.now() - t0) / 1000).toFixed(1)}`, x); };
  const calm = async (limit = 5000) => { for (const end = Date.now() + limit; Date.now() < end; await sleep(25)) { try { if (await page.eval(() => window.__net === 0 && !([...document.querySelectorAll("dialog[open]")].at(-1) || document).querySelector("[aria-busy=true]"))) { await sleep(25); return true; } } catch { /* navigating */ } } return false; };
  const see = async () => { for (let i = 0; i < 100; i++) { try { return (view = await page.eval(look)); } catch (e) { if (i === 99) throw e; await sleep(40); } } };
  const click = async (c, times = 1) => {
    let a = await page.eval(aim, c.i); for (let n = 0; n < 5 && a && !a.ok && !a.over; n++) { await sleep(300); a = await page.eval(aim, c.i); }      // something was still moving
    if (!a) return false;
    if (!a.ok && a.over) return false;      // a window opened since the last look: a person sees it and stops
    if (!a.ok) { note("coberto", `${c.kind} "${c.name}" fica atrás de ${a.by} em ${view.hash}${phone ? " (celular)" : ""}`); return false; }
    for (let n = 1; n <= times; n++) for (const type of ["mousePressed", "mouseReleased"]) page.send("Input.dispatchMouseEvent", { type, x: a.x, y: a.y, button: "left", clickCount: n }).catch(() => {});
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: a.x, y: a.y }); return true;
  };
  const write = async (c, v) => { if (!(await page.eval((i) => { const e = window.__all?.[i]; if (!e?.isConnected) return false; e.scrollIntoView({ block: "center" }); e.focus(); e.select?.(); return true; }, c.i))) return; await page.type(v); typed = v; };
  const go = async (u) => { await page.send("Page.navigate", { url: u }); await sleep(60); };

  const check = async (before, act) => {
    if (page.errors.length) { for (const e of page.errors.splice(0)) if (!(cut && /Failed to fetch dynamically/.test(e))) note("erro de tela", String(e).split("\n").slice(0, 2).join(" ").slice(0, 240)); }
    const clean = view.text.split("\n").find((l) => BAD.test(l) && !WRONG.some((w) => w.length > 3 && l.includes(w) && BAD.test(w))); if (clean) note("texto", clean.slice(0, 160));
    if (view.text.includes("Esta tela não abriu")) note("tela não abriu", view.hash);
    // Changes that wait for "apply" may go only when the person said so.
    if (before?.live && before.draft && !view.draft && !before.net && !authorised && !act.may) note("perdeu alterações sem avisar", `${before.draft > 1 ? "várias" : "uma"} depois de: ${act.what}`);
  };

  /** A step: what the person does, then a look at what came of it. */
  const step = async (act) => {
    const before = view; page.asked = 0; authorised = false; did(act.what); try { await act.run(); } catch (e) { if (!/navigated|context|closed/i.test(e.message)) throw e; }
    if (act.settle || !chance(hurry)) { if (!(await calm()) && !(await calm(12000))) note("ficou esperando", act.what); } else await sleep(r() * 60);
    if ((await see()).hash === "" && !view.controls.length && (await page.eval(() => location.protocol)) === "about:") { await go(base + "/"); await calm(); await see(); }
    if (page.asked) authorised = true;
    if (act.times > 1 && view.live && before?.live) { const grew = view.items - before.items; act.grew = grew; }
    await check(before, act);
  };
  const names = (re, list = view.controls) => list.filter((c) => re.test(c.name));
  /** Choices whose effect on the waiting changes is the person's own decision. */
  const decides = (c) => /^(Descartar|Sair mesmo assim|Carregar versão atual|Aplicar agora|Está funcionando, manter|Desfazer agora|Voltar a esta revisão|Restaurar|Importar e aplicar|Continuar mesmo assim|Desfazer)$|^(Tirar|Pausar|Bloquear|Desbloquear) /.test(c.name);

  const monkey = async () => {
    const c = view.controls; if (!c.length) return navigate();
    const dlg = view.where === "janela", main = c.filter((x) => !(x.kind === "link" && x.name.length < 40 && !dlg && chance(0.85)));
    const x = pick(main.length ? main : c);
    if (x.kind === "campo") { const v = pick(WRONG), enter = chance(0.25); return step({ what: `escreve ${JSON.stringify(v.slice(0, 30))} em "${x.name}"${enter ? " e Enter" : ""}`, run: async () => { await write(x, v); if (enter) await page.key("Enter"); }, may: view.pending || enter && view.title === "Revisar alterações" }); }
    if (x.kind === "lista") { const n = Math.floor(r() * 30); return step({ what: `escolhe a opção ${n} de "${x.name}"`, run: () => page.eval((i, n) => { const e = window.__all?.[i]; if (!e?.isConnected || !e.options.length) return; e.selectedIndex = n % e.options.length; for (const t of ["input", "change"]) e.dispatchEvent(new Event(t, { bubbles: true })); }, x.i, n) }); }
    if (x.kind === "arquivo") return file(x);
    return press(x);
  };
  const press = async (x) => {
    const times = chance(0.2) ? pick([2, 2, 3]) : 1, applies = /^(Aplicar agora|Importar e aplicar)$/.test(x.name) && (await robo("state")), before = view;
    if (decides(x)) applied++;
    await step({ what: `${times > 1 ? `clica ${times} vezes` : "clica"} em "${x.name}"${view.title ? ` (${view.title})` : ""}`, times, run: () => click(x, times), may: decides(x) || x.kind === "marca" || /^(Descer|Subir) /.test(x.name) || view.pending || view.title === "Sair do ARGOS", settle: !!applies });
    if (applies && times > 1) { const n = (await robo("state")).applies - applies.applies; if (n > 1) note("aplicou mais de uma vez", x.name); }
    if (times > 1 && /^(Nov|Adicionar|Reservar|Bloquear)/.test(before.title) && before.where === "janela" && /^(Salvar|Guardar|Criar|Bloquear|Adicionar)/.test(x.name) && view.draft - before.draft > 1) note("criou em dobro", `${before.title}: ${x.name}`);
  };
  const file = (x) => { const f = pick(Object.keys(FILES)); return step({ what: `escolhe o arquivo ${f} em "${x.name}"`, run: async () => { const { result } = await page.send("Runtime.evaluate", { expression: `window.__all[${x.i}]` }); if (result.objectId) await page.send("DOM.setFileInputFiles", { objectId: result.objectId, files: [join(dir, f)] }); } }); };
  const navigate = () => { const to = chance(0.06) ? pick(["nada", "%E0%A4%A", "regras/xx/yy", "aparelhos/ver/nao-existe", "registros/%20"]) : pick(ROUTES); return step({ what: `vai para ${to}`, run: () => page.eval((h) => { location.hash = "/" + h; }, to) }); };
  const daily = [
    ["bloqueia um site", "sites", async () => { const f = names(/^Sites bloqueados: domínio$/)[0]; const v = pick(["jogo.example", "bet.example.net", "video.example.org", "www.loja.example/oferta"]); if (f) await step({ what: `bloqueia ${v}`, run: async () => { await write(f, v); await page.key("Enter"); }, settle: true }); }],
    ["libera um site", "sites", async () => { const f = names(/^Sites liberados: domínio$/)[0]; if (f) await step({ what: "libera banco.example", run: async () => { await write(f, "banco.example"); await page.key("Enter"); }, settle: true }); }],
    ["bloqueia uma porta", "regras", async () => { const b = names(/^Bloquear porta$/)[0]; if (!b) return; await press(b); const f = names(/^Portas$/)[0]; if (f) await step({ what: "escreve a porta 3389", run: () => write(f, "3389") }); const s = view.where === "janela" && names(/^Bloquear$/)[0]; if (s) await press(s); }],
    ["mexe numa regra", "regras", async () => { const b = pick(names(/^(Editar|Descer|Subir|Remover|Desligar|Ligar|Duplicar)/)); if (b) await press(b); }],
    ["cria um grupo", "grupos", async () => { const b = names(/^Novo grupo/)[0]; if (b) await press(b); }],
    ["mexe nos aparelhos", "aparelhos", async () => { const b = pick(names(/Pausar|Bloquear|Editar|Dar nome|Abrir/)); if (b) await press(b); }],
    ["mexe na rede", "rede", async () => { const b = pick(names(/^Editar/)); if (b) await press(b); }],
    ["mexe nos usuários", "sistema/usuarios", async () => { const b = pick(names(/^(Editar|Novo|Remover)/)); if (b) await press(b); }],
    ["volta uma revisão", "sistema/revisoes", async () => { const b = pick(names(/Comparar/)); if (b) await press(b); }],
    ["instala ou tira um pacote", "pacotes", async () => { const b = pick(names(/^(Instalar|Remover)/)); if (b) await press(b); }],
    ["importa do pfSense", "sistema/pfsense", async () => { const f = view.controls.find((c) => c.kind === "arquivo"); if (f) await file(f); const b = names(/^Ler arquivo$/)[0]; if (b) await press(b); }],
    ["restaura um backup", "sistema/backup", async () => { const f = view.controls.find((c) => c.kind === "arquivo"); if (f) await file(f); const b = pick(names(/^(Restaurar|Baixar)/)); if (b) await press(b); }],
    ["pausa o filtro", "sites", async () => { const b = names(/^Pausar o filtro$/)[0]; if (b) await press(b); }],
  ];
  const finish = async () => {                     // the usual end of any change
    const b = names(/^Revisar e aplicar$/)[0]; if (b && view.where === "tela") return press(b);
    const a = names(/^(Aplicar agora|Está funcionando, manter|Salvar|Guardar alteração|Continuar mesmo assim)$/)[0]; return a ? press(a) : monkey();
  };
  const distractions = [
    [5, () => step({ what: "aperta Esc", run: () => page.key("Escape") })],
    [3, () => step({ what: "aperta Enter", run: () => page.key("Enter"), may: true })],
    [3, async () => { const n = 1 + Math.floor(r() * 6); await step({ what: `aperta Tab ${n} vezes e Espaço`, run: async () => { for (let i = 0; i < n; i++) await page.key("Tab"); await page.key(" "); }, may: view.pending || view.where === "janela" || view.draft === 1 /* the same switch again undoes the only change */ }); }],
    [4, async () => { page.leave = chance(0.5); await step({ what: `atualiza a página (${page.leave ? "aceita sair" : "desiste de sair"} se perguntar)`, run: async () => { page.send("Page.reload").catch(() => {}); await sleep(250); }, settle: true }); page.leave = true; }],
    [3, () => step({ what: "volta no navegador", run: async () => { await page.eval(() => history.back()); await sleep(80); }, settle: true })],
    [1, () => step({ what: "avança no navegador", run: async () => { await page.eval(() => history.forward()); await sleep(80); }, settle: true })],
    [3, async () => { if (tabs.length < 2) { const t = await p.tab(); await prepare(t); tabs.push(t); page = t; await step({ what: "abre outra aba", may: true, run: () => go(base + "/#/" + pick(ROUTES)), settle: true }); } else { page = tabs[1 - tabs.indexOf(page)]; await step({ what: "troca de aba", may: true, run: () => page.send("Page.bringToFront") }); } }],
    [1, async () => { await step({ what: "desliga da tomada e liga de novo", run: () => { cut = true; return cord(); }, may: view.pending, settle: true }); await step({ what: "atualiza a página", run: async () => { await go("about:blank"); await go(base + "/"); }, settle: true }); }],
    [1, () => step({ what: "a sessão vence", run: async () => { await robo("logout", {}); }, settle: false })],
    [2, async () => { const s = pick([0.5, 1.5, 5]); await step({ what: `para ${s} s para atender alguém`, run: () => sleep(s * 1000), may: view.pending }); }],
    [1, async () => { const m = pick(["firewall", "dns", "network", "ha"]); await robo("mode", { fail: m }); did(`(o módulo ${m} vai falhar na próxima aplicação)`); }],
    [1, async () => { await robo("mode", { apply_s: 1 }); did("(o equipamento fica lento para aplicar)"); }],
    [1, async () => { await robo("mode", { peer: false }); did("(o outro firewall some)"); }],
  ];
  const weight = distractions.reduce((a, [w]) => a + w, 0), distract = () => { let x = r() * weight; for (const [w, f] of distractions) if ((x -= w) < 0) return f(); };
  /** The answer to Page.close never comes: its own line closes first. */
  const shut = async () => { if (tabs[1]) { tabs[1].leave = true; tabs[1].send("Page.close").catch(() => {}); tabs.length = 1; await sleep(150); await p.send("Page.bringToFront"); } page = p; };
  const enter = async (user, word) => {
    for (let i = 0; i < 200 && !(view.live || names(/^Usuário$/).length); i++) { await sleep(100); await see(); }
    if (view.live) return true;
    const u = names(/^Usuário$/)[0]; if (!u) return false; await write(u, user); const w = view.controls.find((c) => c.type === "password"); await write(w, word); await page.key("Enter"); await calm();
    for (let i = 0; i < 60 && !(await see()).live; i++) await sleep(100);
    return view.live;
  };

  // ----- the visit -----
  say(`seed ${seed}: ${start}, ${role}${viewer ? ", consulta" : ""}${phone ? ", celular" : ""}`);
  known = await robo("reset", { start, role, confirm_s: pick([2, 3, 10]) }); p.leave = true; p.errors.length = 0;
  await p.size(phone ? 390 : 1366, phone ? 844 : 768); await p.eval(() => { try { localStorage.clear(); } catch { /* blank page */ } }); await p.send("Network.clearBrowserCookies"); await go("about:blank"); await go(base + "/#/" + pick(ROUTES)); await calm(); await see(); trace.push(`começa: ${start}, ${role}${viewer ? ", consulta" : ""}${phone ? ", celular" : ""}`);
  try {
    if (start === "primeiro") {
      for (let i = 0; i < 100 && !view.controls.some((c) => /Código de instalação/.test(c.name)); i++) { await sleep(50); await see(); }
      const f = (re) => names(re)[0]; if (chance(0.9)) { await write(f(/^Código de instalação/), "ARGOS-DEMO-TOKEN"); await write(f(/^Usuário administrador/), "admin"); const w = view.controls.filter((c) => c.type === "password"); for (const x of w) await write(x, PASSWORD); did("preenche o primeiro acesso"); await see(); }
    } else if (!(await enter(viewer ? "consulta" : "admin", PASSWORD))) note("não entrou", "com a senha certa, no começo");
    const steps = 8 + Math.floor(r() * 18);
    for (let i = 0; i < steps; i++) {
      if (!view.controls.length) { await sleep(200); await see(); }
      if (view.user === null && !view.live && start !== "primeiro" && names(/^Usuário$/).length && chance(0.8)) { did("entra de novo"); await enter(viewer ? "consulta" : "admin", PASSWORD); if (!view.live) await robo("keys", { words: [] }); continue; }
      if (start === "primeiro" && !view.live && chance(0.5)) { const b = names(/^(Continuar|Concluir instalação)$/)[0]; if (b) { await press(b); continue; } }
      const x = r();
      if (x < 0.18) await distract();
      else if (x < 0.32 && view.where === "tela" && view.live) { const [what, route, run] = pick(daily); await step({ what: `${what}: abre ${route}`, run: () => page.eval((h) => { location.hash = "/" + h; }, route), settle: true }); if (!names(/./).length) await calm(); await run(); }
      else if (x < 0.40 && view.where === "tela") await navigate();
      else if (x < 0.62 && (view.draft || view.pending || view.where === "janela")) await finish();
      else await monkey();
    }

    // ----- and then somebody needs it to work -----
    await shut();
    await robo("mode", { fail: "", apply_s: 0.05, role: "master", peer: true });
    await calm(); await sleep(300); const now = await robo("state");
    if (now.errors.length) for (const e of now.errors) note("erro interno do servidor", e);
    if (!now.whole) note("arquivos diferentes da configuração", now.pending ? "em teste" : "confirmada");
    if (viewer && now.revision !== known.revision) note("consulta alterou", `revisão ${now.revision}`);
    if (now.pending) { for (const end = Date.now() + 34000; Date.now() < end && (await robo("state")).pending; await sleep(200)); if ((await robo("state")).pending) note("não voltou sozinho", "a revisão em teste não venceu"); }
    did("— no fim: abre o painel de novo e bloqueia um site");
    await go("about:blank"); await p.send("Network.clearBrowserCookies"); await go(base + "/#/painel"); await calm(); await see();
    if (now.revision === 0) { for (let i = 0; i < 30 && !names(/Código de instalação/).length; i++) { await sleep(100); await see(); } if (!names(/Código de instalação/).length) note("sem saída", "o primeiro acesso não abre de novo"); }
    else {
      const { open } = await robo("keys", { words: WORDS });
      if (!open) note("só pelo terminal", "nenhum administrador com senha conhecida"); else if (!(await enter(...open))) note("sem saída", `não entra com ${open[0]}: ${view.text.replace(/\s+/g, " ").slice(0, 160)} ${await p.eval(() => `${location.href} ${document.readyState} ${document.body?.innerHTML.length}`)}`);
      else {
        const { config, revision } = await robo("state"), domain = `prova${seed}.example`;
        if (!config.dns.policies.length) note("sem saída", "nenhuma política de sites");
        const ok = await page.eval(async (d) => { const { edit, S } = await import("/js/state.js"); try { await edit((c) => c.dns.policies[0].blocked_domains.push(d)); return ""; } catch (e) { return `${e.message} ${(e.errors || []).map((x) => x.path + ": " + x.message).join("; ")}`; } }, domain);
        if (ok) note("sem saída", "a configuração não aceita mais mudanças: " + ok);
        else {
          for (const re of [/^Revisar e aplicar$/, /^Aplicar agora$/, /^Está funcionando, manter$/]) { let b; for (let i = 0; i < 60 && !b; i++) { await see(); b = names(re)[0]; if (!b) await sleep(100); } if (!b) { note("sem saída", `não aparece ${re.source}: ${view.text.slice(-200)}`); break; } await click(b); await calm(); if (/Aplicar/.test(re.source)) { await see(); const c = names(/^Continuar mesmo assim$/)[0]; if (c) { await click(c); await calm(); } } }
          await sleep(100); const end = await robo("state"); if (end.revision !== revision + 1 || !end.config.dns.policies[0].blocked_domains.includes(domain)) note("sem saída", "a mudança de prova não entrou"); if (!end.whole) note("arquivos diferentes da configuração", "no fim");
        }
      }
      await check(null, { what: "fim", may: true });
    }
  } catch (e) { note("robô parou", String(e.message).slice(0, 300)); if (!(await fetch(base + "/robo/state").then(() => true, () => false))) await power(); }
  await shut();
  return { seed, id: createHash("sha256").update(trace.join("\n")).digest("hex").slice(0, 16), start, steps: trace.length, found, trace };
}
async function prepare(page) {
  await page.send("Network.enable"); await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `(${inPage})()` }); await page.send("Page.setInterceptFileChooserDialog", { enabled: true }); await page.media("light");
  await page.send("Browser.setDownloadBehavior", { behavior: "deny" });
}

for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => { proc?.kill("SIGKILL"); browser?.send("Browser.close").catch(() => {}); setTimeout(() => process.exit(143), 500); });
let bad = 0, n = 0; const ids = new Set(), t0 = Date.now(); let browser;
try {
  await power(); browser = await launch(); await prepare(browser);
  for (let s = first; s < first + count; s++) {
    const x = await sequence(s, browser); n++; ids.add(x.id); if (x.found.length) bad++;
    if (out) appendFileSync(out, JSON.stringify(x) + "\n");
    for (const f of x.found) console.log(`FAIL semente ${s}: ${f.kind}: ${f.what} | passo ${f.step}: ${f.after}`);
  }
} finally { await browser?.close(); proc.kill("SIGKILL"); await gone; rmSync(dir, { recursive: true, force: true }); }
console.log(`${bad ? "FAIL" : "PASS"} robô: ${n} sequências, ${ids.size} diferentes, ${bad} com achado, ${Math.round((Date.now() - t0) / 1000)} s`); process.exitCode = bad ? 1 : 0;
