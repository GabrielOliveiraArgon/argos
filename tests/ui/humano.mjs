// What a distracted person does, one case at a time, against ARGOS's own API and engine (panel.py). robo.mjs mixes them at random.
// Names start with the complaint each one answers: U05 is item U05 of the list of complaints people have about other firewalls.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { sleep } from "./browser.mjs";
import { run } from "./harness.mjs";
import { ROUTES } from "./routes.mjs";

const port = Number(process.argv[2] || 8130), base = `http://127.0.0.1:${port}`, dir = mkdtempSync(join(process.env.DISK || tmpdir(), "argos-humano-")), PASSWORD = "argos-demo-1";
const must = (ok, why) => { if (!ok) throw new Error(why); };
let proc, gone;
async function power() {
  if (proc) { proc.kill("SIGKILL"); await gone; }
  proc = spawn(process.env.PYTHON || "python3", [fileURLToPath(new URL("panel.py", import.meta.url)), String(port), join(dir, "disk")], { stdio: ["ignore", "ignore", "inherit"], env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
  gone = new Promise((r) => proc.on("exit", r));
  for (let i = 0; i < 1200 && proc.exitCode === null; i++) { if ((await fetch(base + "/robo/state").then((r) => r.ok, () => false)) && proc.exitCode === null) return; await sleep(50); }
  proc.kill("SIGKILL"); throw new Error("the panel did not start");
}
const robo = async (what, body) => { const r = await fetch(`${base}/robo/${what}`, body && { method: "POST", body: JSON.stringify(body) }), d = await r.json(); if (!r.ok) throw new Error(d.error); return d; };
for (const s of ["SIGTERM", "SIGINT", "SIGPIPE"]) process.on(s, () => { proc?.kill("SIGKILL"); process.exit(143); });
await power();

await run("humano", port, async (p, t) => {
  if (process.env.ONLY) { const all = t.test; t.test = (what, fn) => (new RegExp(process.env.ONLY).test(what) ? all(what, fn) : null); }
  // ---------- steps ----------
  const signIn = async (user = "admin", word = PASSWORD) => { await p.fill("Usuário", user); await p.fill("Senha", word); await p.click("Entrar"); };
  const visit = async (hash = "painel", user) => { await p.goto("about:blank"); await p.send("Network.clearBrowserCookies"); await p.goto(`${base}/#/${hash}`); await p.see("Entrar no ARGOS"); await signIn(user); await p.until(() => document.querySelector("main h1")); await p.until(() => document.querySelector("aside.side nav")); };
  const start = async (kind = "sozinho", hash, more = {}) => { await robo("reset", { start: kind, confirm_s: 30, ...more }); await visit(hash); };
  const at = async (hash) => { await p.eval((h) => { location.hash = "/" + h; }, hash); await sleep(50); await p.until(() => document.querySelector("main h1")); };
  const draft = () => p.eval(async () => (await import("/js/state.js")).S.draft);
  const waits = () => p.eval(async () => (await import("/js/state.js")).changes().length);
  const change = (code) => p.eval(`async () => { const { edit } = await import("/js/state.js"); await edit((c) => { ${code}; }); }`);
  const review = () => p.click("Revisar e aplicar");
  const apply = async (keep = true) => { await review(); await p.click("Aplicar agora", "dialog"); await p.see("em teste"); if (keep) { await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar")); } };
  const text = () => p.eval(() => document.body.innerText);
  const shut = () => p.until(() => !document.querySelector("dialog[open]"));
  /** Real mouse, so that a double click is one. */
  const mouse = async (name, times = 1, scope = "") => {
    const b = await p.eval((n, s) => { const e = [...(s ? [...document.querySelectorAll(s)].at(-1) : document).querySelectorAll("button, a, summary, label")].find((x) => x.checkVisibility() && (x.getAttribute("aria-label") || x.textContent).trim() === n); if (!e) return null; e.scrollIntoView({ block: "center" }); const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }, name, scope);
    must(b, `no "${name}" to click`); for (let n = 1; n <= times; n++) for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", { type, x: b[0], y: b[1], button: "left", clickCount: n });
  };
  const until = async (fn, why, ms = 8000) => { for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) if (await fn()) return; throw new Error(why); };
  await p.send("Network.enable"); await p.size(1366, 768);

  // ---------- leaving without saving ----------
  await t.test("Esc and the X on a filled window ask first; an untouched one just closes", async () => {
    await start("sozinho", "grupos"); await p.click("Novo grupo"); await p.see("Nome"); await p.key("Escape"); await shut();
    for (const leave of [() => p.key("Escape"), () => p.click("Fechar", "dialog")]) {
      await p.click("Novo grupo"); await p.fill("Nome", "Caixas do balcão"); await leave(); await p.see("O que você preencheu aqui será perdido"); await p.click("Cancelar", "dialog");
      must(await p.eval(() => [...document.querySelectorAll("dialog input")].some((i) => i.value === "Caixas do balcão")), "the text is gone"); await leave(); await p.click("Fechar sem salvar", "dialog"); await shut();
    }
  });
  await t.test("a settings form left half way asks before another screen opens, and when the page is closed", async () => {
    await start("sozinho", "sistema"); await p.fill("Nome do cartório", "Cartório Novo"); await p.eval(() => { location.hash = "/regras"; }); await p.see("O que você mudou nesta tela ainda não foi guardado"); await p.click("Cancelar", "dialog"); await shut();
    must(await p.eval(() => location.hash === "#/sistema" && [...document.querySelectorAll("main input")].some((i) => i.value === "Cartório Novo")), "the form changed");
    p.asked = 0; p.leave = false; p.send("Page.reload").catch(() => {}); await sleep(500); must(p.asked === 1, "the page closed without asking"); p.leave = true;
    await p.eval(() => { location.hash = "/regras"; }); await p.click("Sair sem guardar", "dialog"); await p.see("Regras do firewall"); must((await waits()) === 0, "something was kept");
  });
  await t.test("changes that wait are not lost by a reload without a question", async () => {
    await start(); await change("c.dns.policies[0].blocked_domains.push('jogo.example')"); p.asked = 0; p.leave = false; p.send("Page.reload").catch(() => {}); await sleep(500); must(p.asked === 1, "no question"); must((await waits()) === 1, "lost"); p.leave = true;
  });
  await t.test("restoring a revision or a backup is refused while changes wait", async () => {
    await start("sozinho"); await change("c.system.site_name = 'Um'"); await apply(); await change("c.system.site_name = 'Dois'"); await at("sistema/revisoes"); await p.see("Comparar"); await p.eval(() => [...document.querySelectorAll("main button")].filter((b) => /Comparar/.test(b.textContent + b.ariaLabel)).at(-1).click()); await p.click("Voltar a esta revisão", "dialog"); await p.see("Aplique ou descarte antes"); must((await draft()).system.site_name === "Dois", "the change that waited is gone");
  });

  // ---------- pressing too much ----------
  await t.test("a double or triple click on Revisar e aplicar only opens the review", async () => {
    await start(); for (const n of [2, 3]) { await change(`c.dns.policies[0].blocked_domains.push('jogo${n}.example')`); await mouse("Revisar e aplicar", n); await p.see("Aplicar agora"); await sleep(400); const s = await robo("state"); must(s.applies === 0 && !s.pending, "it was applied without a review"); await p.click("Voltar", "dialog"); await shut(); }
  });
  await t.test("a double click on Aplicar agora applies once", async () => {
    await start(); await change("c.system.site_name = 'Um'"); await review(); await mouse("Aplicar agora", 2, "dialog"); await p.see("em teste"); await sleep(300); const s = await robo("state"); must(s.applies === 1 && s.pending, `${s.applies} requests`);
  });
  await t.test("a notice on the screen never takes a click", async () => {
    await start("sozinho", "sites"); await p.eval(async () => { const { toast } = await import("/js/ui.js"); toast("um aviso"); }); must(await p.eval(() => { const r = document.querySelector("#toasts > *").getBoundingClientRect(); return !document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.closest("#toasts"); }), "the notice is in the way");
  });
  await t.test("a cut or invented address opens the first screen", async () => {
    await start(); for (const h of ["%E0%A4%A", "nada", "regras/xx/yy", "aparelhos/ver/nao-existe"]) { p.errors.length = 0; await p.eval((x) => { location.hash = "/" + x; }, h); await sleep(150); must(await p.eval(() => !!document.querySelector("main h1")), `${h}: empty`); must(!p.errors.length, `${h}: ${p.errors[0]}`); }
  });
  await t.test("leaving while an edit is on its way breaks nothing", async () => {
    await start("sozinho", "sites"); p.errors.length = 0; await p.eval(async () => { const { edit } = await import("/js/state.js"), { start } = await import("/js/app.js"); edit((c) => { c.system.site_name = "Tarde"; }).catch(() => {}); await new Promise((r) => setTimeout(r)); await fetch("/api/logout", { method: "POST", headers: { "X-Argos": "1" } }); await start(); });
    await p.see("Entrar no ARGOS"); await sleep(300); must(!p.errors.length, p.errors[0]); must(!(await p.eval(async () => (await import("/js/state.js")).S.draft)), "the draft came back");
  });
  await t.test("Sair pressed twice leaves once, with no error", async () => {
    for (const waits of [false, true]) { await start(); if (waits) await change("c.system.site_name = 'Outro'"); p.errors.length = 0; await p.eval(() => { const b = document.querySelector('[aria-label="Sair"]'); b.click(); setTimeout(() => b.click(), 30); setTimeout(() => b.click(), 400); }); if (waits) await p.click("Sair mesmo assim", "dialog"); await p.see("Entrar no ARGOS"); await sleep(600); must(!p.errors.length, p.errors.join(" | ")); must(!(await p.eval(() => document.querySelector("dialog[open]"))), "a question was left over the sign in"); }
  });
  await t.test("two tabs: the second one is told, and nothing of the first is overwritten", async () => {
    await start(); const other = await p.tab(); await other.goto(base + "/#/painel"); await other.until(() => document.querySelector("main h1"));
    await change("c.system.site_name = 'Aba um'"); await other.eval(async () => { const { edit } = await import("/js/state.js"); await edit((c) => { c.system.site_name = "Aba dois"; }); }); await apply();
    await other.click("Revisar e aplicar"); await other.click("Aplicar agora", "dialog"); await other.see("Carregar versão atual"); must((await robo("state")).config.system.site_name === "Aba um", "the first change was overwritten"); other.send("Page.close").catch(() => {});
  });

  // ---------- losing the panel ----------
  await t.test("U01 a new address for the panel is shown before it changes, with what to do; without a confirmation it goes back", async () => {
    await start("sozinho", undefined, { confirm_s: 2 }); const old = (await robo("state")).config.interfaces.find((i) => i.role === "lan").addresses.a[0];
    const show = await p.eval(async () => { const { movesTo, S } = await import("/js/state.js"), b = structuredClone(S.base), lan = b.interfaces.find((i) => i.role === "lan"), node = S.status.node; lan.addresses[node] = ["127.0.0.1/24"]; const n = structuredClone(b); n.interfaces.find((i) => i.role === "lan").addresses[node] = ["192.168.50.1/24"]; const off = structuredClone(b); off.interfaces.find((i) => i.role === "lan").enabled = false; return [movesTo(b, n), movesTo(b, b), movesTo(b, off)]; });
    must(JSON.stringify(show) === '["192.168.50.1",null,""]', JSON.stringify(show));
    await p.eval(async () => { const { S } = await import("/js/state.js"), lan = (c) => c.interfaces.find((i) => i.role === "lan"); lan(S.base).addresses[S.status.node] = ["127.0.0.1/24"]; });
    await change("const l = c.interfaces.find((i) => i.role === 'lan'); l.addresses.a = ['192.168.50.1/24']; c.dhcp.length = 0"); await review(); await p.see("O endereço deste painel vai mudar"); const s = await text(); must(s.includes("192.168.50.1") && s.includes("cabo de rede") && s.includes("volta sozinho"), "no instructions");
    await p.click("Aplicar agora", "dialog"); await until(async () => (await robo("state")).pending, "not applied"); await until(async () => !(await robo("state")).pending, "it never went back"); must((await robo("state")).config.interfaces.find((i) => i.role === "lan").addresses.a[0] === old, "the address stayed");
  });
  await t.test("U01 in a pair, a virtual IP left behind by the new network is said before applying", async () => {
    await start("par"); await change("const v = c.ha.virtual_ips.find((x) => c.interfaces.find((i) => i.id === x.interface).role === 'lan'), l = c.interfaces.find((i) => i.id === v.interface); l.addresses = { a: ['10.77.0.2/24'], b: ['10.77.0.3/24'] }; c.dhcp.length = 0"); await review(); await p.see("O IP virtual ficou fora da rede nova"); await p.click("Voltar", "dialog"); await shut();
    await change("const v = c.ha.virtual_ips.find((x) => c.interfaces.find((i) => i.id === x.interface).role === 'lan'); v.address = '10.77.0.1/24'"); await review(); must(!(await text()).includes("ficou fora da rede nova"), "said for no reason");
    await p.see("Os computadores vão ficar sem internet"); const all = await text(); must(/192\.168\.0\.0\/24.*10\.77\.0\.0\/24/s.test(all) && all.includes("O endereço deste painel vai mudar") === !!(await p.eval(async () => (await import("/js/state.js")).movesTo())), "the old and the new network are not said");
    await p.click("Voltar", "dialog"); await shut(); await p.click("Descartar"); await p.click("Descartar", "dialog"); await p.until(() => !document.querySelector(".changebar"));
    await change("const v = c.ha.virtual_ips.find((x) => c.interfaces.find((i) => i.id === x.interface).role === 'lan'), l = c.interfaces.find((i) => i.id === v.interface); l.addresses = { a: ['192.168.0.12/24'], b: ['192.168.0.13/24'] }"); await review(); await p.see("Depois de aplicar"); must(!/ficar sem internet|fora da rede nova/.test(await text()), "said with the same gateway");
  });
  await t.test("the session ends with the stale warning open: loading the current version fails in words", async () => {
    await start(); await change("c.system.site_name = 'Outro'"); await review();
    await p.eval(async () => { const { S } = await import("/js/state.js"); S.revision = 0; }); await p.click("Aplicar agora", "dialog"); await p.see("Carregar versão atual"); await robo("logout", {});
    await p.click("Carregar versão atual", "dialog"); await p.see("entre para continuar"); must(!p.errors.length, p.errors.join());
  });
  await t.test("guest network on a computer and on a phone: every choice can be pressed", async () => {
    try { for (const [w, x] of [[1366, 768], [390, 844]]) { await p.size(w, x); await start("sozinho", "portal"); await p.click("Criar rede de visitantes"); await p.see("Para entrar, o visitante"); await new Promise((r) => setTimeout(r, 800));
      const bad = await p.eval(() => [...document.querySelectorAll("dialog .seg input, dialog select, dialog footer button")].filter((e) => { e.scrollIntoView({ block: "center" }); const b = e.getBoundingClientRect(), hit = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2); return b.width && !(e === hit || e.contains(hit) || e.closest("label")?.contains(hit)); }).map((e) => e.outerHTML.slice(0, 80))); must(!bad.length, `${w}: ${bad}`); } }
    finally { await p.size(1366, 768); }
  });
  await t.test("U02 wrong passwords: the wait is said and the right one still works after it", async () => {
    await start(); await p.goto("about:blank"); await p.send("Network.clearBrowserCookies"); await p.goto(base); let said = ""; for (let i = 0; i < 12 && !/aguarde|espere|tente de novo em|muitas/i.test(said); i++) { await signIn("admin", "errada" + i); await sleep(250); said = await text(); }
    must(/aguarde|espere|tente de novo em|muitas/i.test(said), "nobody says to wait: " + said.slice(0, 200)); await robo("keys", { words: [] }); await signIn(); await p.until(() => document.querySelector("aside.side nav"));
  });
  await t.test("U05 the session ends: the person signs in over the same screen, and finds what was typed and what waited", async () => {
    await start("sozinho", "grupos"); await change("c.dns.policies[0].blocked_domains.push('jogo.example')"); await p.click("Novo grupo"); await p.fill("Nome", "Caixas do balcão"); await robo("logout", {});
    await p.see("Sua sessão terminou"); await p.key("Escape"); await sleep(100); await p.fill("Senha", "errada"); await p.click("Entrar", "dialog"); await p.until(() => !document.querySelector("dialog.again [aria-busy=true]")); await p.fill("Senha", PASSWORD); await p.click("Entrar", "dialog"); await p.until(() => !document.querySelector("dialog.again"));
    must(await p.eval(() => location.hash === "#/grupos" && [...document.querySelectorAll("dialog input")].some((i) => i.value === "Caixas do balcão")), "the window is empty"); must((await waits()) === 1, "the change is gone");
    await p.eval(() => document.querySelector("dialog").close()); await apply(); must((await robo("state")).config.dns.policies[0].blocked_domains.includes("jogo.example"), "not applied");
  });
  await t.test("U05 somebody else signs in after the session ended: nothing of the first person is left", async () => {
    await start(); await change("c.system.site_name = 'Do admin'"); await robo("logout", {}); await p.eval(() => fetch("/api/config").catch(() => {})); await at("regras"); await p.eval(async () => { const { api } = await import("/js/api.js"); await api("config").catch(() => {}); });
    await p.see("Sua sessão terminou"); await p.fill("Usuário", "consulta"); await p.fill("Senha", PASSWORD); await p.click("Entrar", "dialog"); await p.until(async () => { const { S } = await import("/js/state.js"); return S.session?.user === "consulta" && S.draft; }); must((await waits()) === 0, "the draft stayed");
  });
  await t.test("the power goes in the middle of a change: the old configuration is back and the panel works", async () => {
    await start(); const before = await robo("state"); await change("c.system.site_name = 'Meio'"); await apply(false); await power(); const s = await robo("state"); must(s.revision === before.revision && !s.pending && s.whole, JSON.stringify([s.revision, s.pending, s.whole])); await visit(); await change("c.system.site_name = 'Depois'"); await apply(); must((await robo("state")).config.system.site_name === "Depois", "no change goes in");
  });

  // ---------- buttons that do what they say ----------
  const pol = (d, id = "default") => d.dns.policies.find((x) => x.id === id);
  await t.test("U04 a password with accents, spaces, $ and quotes: from the screen, after a restart, and after a restored backup", async () => {
    const word = " Ação $HOME \"x\" 'y' \\ é "; await start("sozinho", "sistema/usuarios"); await p.click("Novo usuário"); await p.fill("Usuário", "joana"); await p.click("Alterar tudo", "dialog"); await p.fill("Senha", word); await p.fill("Repita a senha", word); await p.click("Salvar", "dialog"); await shut(); await apply();
    const opens = async () => { await p.goto("about:blank"); await p.send("Network.clearBrowserCookies"); await p.goto(base); await p.see("Entrar no ARGOS"); await signIn("joana", word); await p.until(() => document.querySelector("aside.side nav")); };
    await opens(); const file = await p.eval(async (w) => { const r = await fetch("/api/backup", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: JSON.stringify({ passphrase: w }) }); return r.ok ? await r.text() : null; }, word); must(file, "no backup");
    await power(); await opens(); await robo("reset", { start: "sozinho", confirm_s: 30 }); await visit(); const code = await p.eval(async (f, w) => (await fetch("/api/backup/restore", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: JSON.stringify({ file: f, passphrase: w }) })).status, file, word); must(code === 200, "restore: " + code); await p.eval(() => fetch("/api/config/confirm", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: "{}" })); await opens();
  });
  await t.test("U06 every block and allow button does what it says, on the site screen, in the log and in the services", async () => {
    await start("sozinho", "sites"); await p.fill("Sites bloqueados: domínio", "https://www.jogo.example/x"); await p.key("Enter"); await until(async () => pol(await draft()).blocked_domains.includes("www.jogo.example"), "not blocked");
    await p.fill("Sites liberados: domínio", "www.jogo.example"); await p.key("Enter"); await until(async () => pol(await draft()).allowed_domains.includes("www.jogo.example"), "not allowed"); must(!pol(await draft()).blocked_domains.includes("www.jogo.example"), "both blocked and allowed");
    const was = pol(await draft()).blocked_services.includes("tiktok"); await p.click("TikTok"); await until(async () => pol(await draft()).blocked_services.includes("tiktok") !== was, "the service did not change"); await p.click("TikTok"); await until(async () => pol(await draft()).blocked_services.includes("tiktok") === was, "it did not go back");
    await robo("log", { dns: [["aberto.example", "allowed"], ["fechado.example", "blocked"]].map(([name, status]) => ({ client: "192.168.0.50", name, status, qtype: "A", policy: "default", reason: status === "blocked" ? "rule" : "", ms: 3 })) });
    for (const [name, button, key] of [["aberto.example", "Bloquear este site", "blocked_domains"], ["fechado.example", "Liberar em", "allowed_domains"]]) {
      await at("registros/dns/" + name); await p.see(name); await p.click("Detalhes", "main"); await p.click(button, "dialog"); await until(async () => pol(await draft())[key].includes(name), `${button}: wrong list`); const other = key[0] === "b" ? "allowed_domains" : "blocked_domains"; must(!pol(await draft())[other].includes(name), "in both lists"); await shut();
    }
    await at("aparelhos"); await p.click("Bloquear Balcão 1"); await until(async () => (await draft()).devices.known.find((d) => d.name === "Balcão 1").blocked, "device not blocked"); await p.click("Desbloquear Balcão 1"); await until(async () => !(await draft()).devices.known.find((d) => d.name === "Balcão 1").blocked, "device not released");
  });
  await t.test("U07 a list turned off, renamed or saved unchanged is never copied and keeps its other fields", async () => {
    await start("sozinho", "sites/listas"); const before = (await draft()).dns, l = before.blocklists[0];
    await p.click(`Editar ${l.name}`); await p.fill("Nome", "Nome novo"); await p.click("Salvar", "dialog"); await shut(); await p.eval(() => document.querySelector("main tbody input.switch").click()); await until(async () => (await draft()).dns.blocklists[0].enabled !== l.enabled, "not turned off");
    await p.click("Editar Nome novo"); await p.click("Salvar", "dialog"); await shut(); await p.eval(() => document.querySelector("main tbody input.switch").click()); await until(async () => (await draft()).dns.blocklists[0].enabled === l.enabled, "not turned on");
    const after = (await draft()).dns; const flat = (a) => JSON.stringify(a.map((x) => Object.entries(x).sort())); must(flat(after.blocklists) === flat([{ ...l, name: "Nome novo" }, ...before.blocklists.slice(1)]), JSON.stringify(after.blocklists)); must(JSON.stringify(after.policies) === JSON.stringify(before.policies), "the policies changed");
  });
  const paused = () => p.eval(async () => (await (await fetch("/api/status")).json()).dns_paused_until);
  await t.test("U08 the pause says its unit and ends by itself on the minute", async () => {
    await start("sozinho", "sites"); await p.click("Pausar o filtro"); for (const x of ["5 minutos", "15 minutos", "30 minutos", "1 hora"]) must((await text()).includes(x), `no "${x}"`); await p.click("Pausar agora", "dialog"); await p.see("Volta sozinho em 15 min"); let left = (await paused()) - Date.now() / 1000; must(left > 890 && left <= 900, `${left} s`);
    await p.click("Voltar a filtrar agora"); await p.until(() => !document.querySelector(".pauseband")); await p.click("Pausar o filtro"); await p.click("Outro", "dialog"); await p.fill("Minutos", "1"); await p.click("Pausar agora", "dialog"); await p.see("Volta sozinho em"); left = (await paused()) - Date.now() / 1000; must(left > 50 && left <= 60, `${left} s`); await sleep((left - 4) * 1000); must((await text()).includes("Filtro de sites pausado"), "it ended early"); await sleep(6000); must(!(await text()).includes("Filtro de sites pausado"), "it did not end");
  });
  await t.test("U09 pause and resume pressed again and again: screen and API agree", async () => {
    await start("sozinho", "sites"); for (let i = 0; i < 6; i++) { await p.click("Pausar o filtro"); await p.click("Pausar agora", "dialog"); await p.click("Voltar a filtrar agora"); } await sleep(500); must(!(await paused()) && !(await text()).includes("Filtro de sites pausado"), "still paused");
    await p.eval(() => { for (let i = 0; i < 9; i++) fetch("/api/dns/pause", { method: i % 2 ? "DELETE" : "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: i % 2 ? undefined : '{"minutes":5}' }); }); await sleep(1500); const on = !!(await paused()); await until(async () => (await text()).includes("Filtro de sites pausado") === on, `the screen does not say ${on}`);
  });
  await t.test("U10 a schedule is saved, survives a reload and can be changed again", async () => {
    await start("sozinho", "sites/politicas"); const id = (await draft()).dns.policies.find((x) => x.id !== "default" && x.filtering).id, name = pol(await draft(), id).name;
    for (const [from, to] of [["07:30", "12:15"], ["22:00", "05:00"]]) {
      await p.click(`Editar ${name}`); await p.eval(() => { const i = [...document.querySelectorAll("dialog label")].find((l) => l.textContent === "Filtrar só em certos horários"); const s = document.getElementById(i.htmlFor); if (!s.checked) s.click(); });
      await p.eval((a) => { for (const [l, v] of a) { const e = document.getElementById([...document.querySelectorAll("dialog label")].find((x) => x.textContent === l).htmlFor); e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); } }, [["Das", from], ["Até", to]]); await p.click("Salvar", "dialog"); await shut(); await apply(); await visit("sites/politicas"); const got = pol(await draft(), id).schedule; must(got.start === from && got.end === to, JSON.stringify(got)); await p.see(`${from} às ${to}`);
    }
  });
  await t.test("U11 the list was reordered in another tab: Edit opens the rule that was clicked, and saving over it is refused", async () => {
    await start("sozinho", "regras"); const other = await p.tab(); await other.goto(base + "/#/regras"); await other.until(() => document.querySelector("button.rowlink"));
    const first = await p.eval(() => document.querySelector("button.rowlink").textContent); await other.eval((n) => document.querySelector(`[aria-label="Descer a regra ${n}"]`).click(), first); await other.click("Revisar e aplicar"); await other.click("Aplicar agora", "dialog"); await other.click("Está funcionando, manter"); await other.until(() => !document.querySelector(".changebar"));
    await p.click(first); await p.see("Editar regra"); must(await p.eval((n) => [...document.querySelectorAll("dialog input")].some((i) => i.value === n), first), "another rule opened"); await p.fill("Descrição", "Trocada"); await p.click("Salvar", "dialog"); await shut(); await review(); await p.click("Aplicar agora", "dialog"); await p.see("Carregar versão atual"); must(!(await robo("state")).config.firewall.rules.some((r) => r.description === "Trocada"), "saved over the new order"); other.send("Page.close").catch(() => {});
  });
  await t.test("U12 live lines do not take away a selection, a word being typed or the place on the page", async () => {
    const line = (n) => ({ client: "192.168.0.50", name: `site${n}.example`, status: "allowed", qtype: "A", policy: "default", reason: "", ms: 3 }); await start("sozinho"); await robo("log", { dns: [...Array(90).keys()].map(line) }); await at("registros/dns"); await p.see("site89.example"); await p.see("Ao vivo");
    await p.eval(() => { const e = [...document.querySelectorAll("main strong")].find((x) => x.textContent === "site89.example"); getSelection().selectAllChildren(e); }); await robo("log", { dns: [line(500)] }); await sleep(2500); must((await p.eval(() => getSelection().toString())) === "site89.example", "the selection is gone"); await p.eval(() => getSelection().removeAllRanges()); await p.see("site500.example");
    await p.eval(() => { document.querySelector("main input").focus(); }); await p.type("site5"); await robo("log", { dns: [line(501)] }); await sleep(1500); await p.type("0"); must((await p.eval(() => document.activeElement.value)) === "site50", "typing was cut"); await p.see("site501.example");
    await at("registros/eventos"); await at("registros/dns"); await p.see("site89.example"); await p.eval(() => scrollTo(0, 1500)); const y = await p.eval(() => scrollY); await robo("log", { dns: [line(502)] }); await sleep(1500); const now = await p.eval(() => scrollY); must(y > 500 && Math.abs(now - y) < 120, `jumped from ${y} to ${now}`);
  });

  // ---------- slow or broken screens ----------
  /** Milliseconds until the screen has its content, every one of them. */
  const speed = async () => { const slow = []; let most = 0; for (const r of ROUTES) { const ms = await p.eval(async (h) => { const t0 = performance.now(); location.hash = "/" + h; await new Promise((x) => setTimeout(x)); while (performance.now() - t0 < 15000) { await new Promise((x) => setTimeout(x, 15)); if (document.querySelector("main h1") && !document.querySelector("main .skel")) break; } return performance.now() - t0; }, r); most = Math.max(most, ms); if (ms > 2000) slow.push(`${r}: ${Math.round(ms)} ms`); } if (process.env.VERBOSE) console.log(`     slowest screen: ${Math.round(most)} ms`); must(!slow.length, slow.join("; ")); };
  await t.test("U13 every screen opens in 2 s with no internet and no DNS", async () => { await start("par"); await speed(); });
  await t.test("U14 every screen opens in 2 s with 700 rules, 200 groups, 20 policies and 400 devices", async () => { await start("grande"); await speed(); });
  const ROWS = Number(process.env.ROWS || 200000);
  await t.test(`U15 U16 the same with 30 days and ${ROWS} lines in each log; searching and older pages answer too`, async () => {
    await start("sozinho"); await robo("fill", { rows: ROWS, days: 30 }); await speed();
    for (const u of ["logs/dns?limit=100", "logs/dns?q=site4999&limit=100", "logs/dns?q=nao-existe&limit=100", "logs/dns?client=192.168.0.44&limit=100", "logs/dns?status=blocked&limit=100", `logs/fw?before=${ROWS >> 1}&limit=100`, "logs/fw?q=203.0.113.7&limit=100"]) { const [ms, n] = await p.eval(async (x) => { const t0 = performance.now(), r = await (await fetch("/api/" + x)).json(); return [performance.now() - t0, r.length]; }, u); if (process.env.VERBOSE) console.log(`     ${u}: ${Math.round(ms)} ms, ${n} lines`); must(n <= 100, "no paging"); must(ms < (ROWS > 1e6 ? 15000 : 5000), `${u}: ${Math.round(ms)} ms`); }
    await at("registros/dns"); await p.click("Carregar mais antigos"); await p.until(() => document.querySelectorAll("main tbody tr").length === 200);
  });
  await t.test("U17 a chart that fails says so, and Try again brings it back", async () => {
    await start(); await p.send("Fetch.enable", { patterns: [{ urlPattern: "*/api/metrics/*" }] }); const ws = p.block; must(ws, "no interception"); ws.on = true; await at("regras"); await at("painel"); await p.see("Não foi possível carregar"); ws.on = false; await p.send("Fetch.disable"); await p.click("Tentar de novo"); await p.until(() => !document.querySelector("main .empty[role=alert]"));
  });
  await t.test("U18 a tab that was hidden, or whose connection died in silence, goes on by itself", async () => {
    await start("sozinho", "registros/eventos"); await p.see("Ao vivo"); await robo("log", { events: [["info", "wan", "Antes do sono"]] }); await p.see("Antes do sono"); 
    await p.eval(() => { for (const s of ["hidden"]) Object.defineProperty(document, s, { value: true, configurable: true }); document.dispatchEvent(new Event("visibilitychange")); }); await robo("log", { events: [["info", "wan", "Com a aba escondida"]] }); await p.eval(() => { delete document.hidden; document.dispatchEvent(new Event("visibilitychange")); }); await p.see("Com a aba escondida");
    await robo("mode", { mute: true }); await sleep(100); await robo("log", { events: [["info", "wan", "Enquanto dormia"]] }); await until(async () => (await text()).includes("Enquanto dormia"), "the open page believes it is live and shows nothing new", 25000);
  });
  await t.test("U19 the hour is the office's in every Brazilian zone, whatever the computer's: screen and CSV", async () => {
    const ts = Date.parse("2026-12-20T02:30:05Z") / 1000, want = { "America/Noronha": "00:30", "America/Sao_Paulo": "23:30", "America/Bahia": "23:30", "America/Fortaleza": "23:30", "America/Belem": "23:30", "America/Cuiaba": "22:30", "America/Campo_Grande": "22:30", "America/Manaus": "22:30", "America/Porto_Velho": "22:30", "America/Rio_Branco": "21:30" };
    await start(); await p.send("Emulation.setTimezoneOverride", { timezoneId: "Asia/Tokyo" });
    try {
      await robo("log", { dns: [{ ts, client: "192.168.0.50", name: "hora.example", status: "allowed", qtype: "A", policy: "default", reason: "", ms: 3 }] });
      for (const [zone, hour] of Object.entries(want)) {
        await change(`c.system.timezone = '${zone}'`); if (await waits()) await apply(); await at("registros/dns/hora.example"); await p.see("hora.example"); const day = hour[0] === "0" ? "20/12" : "19/12", s = await p.eval(() => document.querySelector("main tbody time").textContent); must(s.includes(day) && s.includes(hour), `${zone}: ${s}, not ${day} ${hour}`);
        const csv = await p.eval(async () => (await fetch("/api/logs/dns/export?q=hora.example")).text()); must(csv.includes(hour), `${zone}: CSV ${csv.slice(-120)}`); await at("painel");
      }
      const back = await p.eval(async () => { const { instant, day } = await import("/js/format.js"); return [instant("2026-12-20T08:00"), day(1797723005)]; }); must(back[0] === Date.parse("2026-12-20T13:00Z") / 1000, "a typed hour is not the office's");
    } finally { await p.send("Emulation.setTimezoneOverride", { timezoneId: "" }); }
  });
  await t.test("U21 on a phone no screen scrolls sideways, even with long names and big lists", async () => {
    await start("grande"); await p.size(390, 844); try { const bad = []; for (const r of ROUTES) { await at(r); await p.until(() => !document.querySelector("main .skel")); const w = await p.eval(() => document.documentElement.scrollWidth); if (w > 390) bad.push(`${r}: ${w}`); } must(!bad.length, bad.join(", ")); } finally { await p.size(1366, 768); }
  });
  await t.test("U21 on a phone the bar of waiting changes never hides the end of a screen", async () => {
    await start(); await p.size(390, 844); try { await change("c.dns.policies[0].blocked_domains.push('jogo.example')"); const bad = []; for (const step of ["waiting", "in test"]) { if (step === "in test") { await review(); await p.click("Aplicar agora", "dialog"); await p.see("Está funcionando, manter"); } for (const r of step === "waiting" ? ROUTES : ["sites", "regras", "sistema"]) { await at(r); await p.until(() => !document.querySelector("main .skel")); const over = await p.eval(async () => { for (let n = 0; ; n++) { scrollTo(0, 1e6); await new Promise((x) => setTimeout(x, 60)); const last = [...document.querySelectorAll("main button, main a, main input, main p")].filter((e) => e.checkVisibility()).map((e) => e.getBoundingClientRect().bottom), bar = document.querySelector(".changebar").getBoundingClientRect(); const over = Math.round(Math.max(...last) - bar.top); if (over <= 0 || n === 30) return over; } });      /* a panel may still be arriving: the person scrolls again */ if (over > 0) bad.push(`${step} ${r}: ${over}`); } } must(!bad.length, bad.join(", ")); } finally { await p.size(1366, 768); }
  });
  await t.test("U22 a count that can be clicked leads to that many lines", async () => {
    await start(); await robo("log", { dns: [...Array(37)].map((_, i) => ({ client: "192.168.0." + (50 + i % 3), name: "bet.example", status: i % 4 ? "blocked" : "allowed", qtype: "A", policy: "default", reason: i % 4 ? "rule" : "", ms: 3 })) }); await at("regras"); await at("painel"); await p.see("bet.example");
    const n = await p.eval(() => { const li = [...document.querySelectorAll(".bars li")].find((x) => x.textContent.includes("bet.example")); li.querySelector("a").click(); return Number(li.querySelector(".tn").textContent); }); await p.until(() => location.hash.includes("registros") && document.querySelector("main tbody tr")); const rows = await p.eval(() => document.querySelectorAll("main tbody tr").length); must(n === 27 && rows === n, `${n} on the button, ${rows} lines`);
  });

  // ---------- self-diagnosis ----------
  const TWICE = "c.firewall.rules.push({ ...structuredClone(c.firewall.rules[0]), id: 'copia', description: 'Cópia' })", FIX = 'article[aria-label*="Cópia"]';
  /** A rule written twice is in force, and the self-diagnosis shows it. */
  const twice = async (more) => { await start("sozinho", "painel", more); await change(TWICE); await apply(); await at("diagnostico"); await p.click("Verificar agora"); await p.until((q) => document.querySelector(q), FIX); };
  const fix = () => p.eval((q) => document.querySelector(q + " .btn.primary").click(), FIX);
  const on = async () => (await robo("state")).config.firewall.rules.find((r) => r.id === "copia")?.enabled;
  await t.test("D01 a conflict is told before it is applied, and it can still be applied or thrown away", async () => {
    await start("sozinho", "regras"); await change(TWICE.replace("id: 'copia'", "id: 'copia', action: 'allow'")); await p.see("1 conflito encontrado"); await review(); await p.see("Esta alteração cria um conflito"); await p.click("Voltar", "dialog"); await shut();
    must((await robo("state")).revision === 1, "applied"); await p.click("Descartar"); await p.click("Descartar", "dialog"); await p.until(() => !document.querySelector(".changebar"));
    await change("c.system.site_name = 'Outro'"); await p.see("alteração aguardando"); must(!(await text()).includes("conflito"), "the warning stayed after it was thrown away");
  });
  await t.test("D02 the correction only prepares; it is reviewed, applied, confirmed, and undone back to what it was", async () => {
    await twice(); const before = await robo("state"); await fix(); await p.see("alteração aguardando"); must((await robo("state")).revision === before.revision, "it changed the network by itself");
    await review(); await p.until(() => document.querySelector("dialog input")?.value.startsWith("Autodiagnóstico: ")); await p.click("Aplicar agora", "dialog"); await p.see("em teste"); await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar"));
    const after = await robo("state"); must(after.config.firewall.rules.find((r) => r.id === "copia").enabled === false, "not corrected"); after.config.firewall.rules.find((r) => r.id === "copia").enabled = true; must(JSON.stringify(after.config) === JSON.stringify(before.config), "it changed something else");
    await at("diagnostico"); await p.click("Verificar agora"); await p.until((q) => !document.querySelector(q), FIX);
    await at("diagnostico/historico"); await p.see("Corrigido por você"); await p.click("Desfazer"); await p.click("Desfazer", "dialog"); await p.see("em teste"); await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar"));
    const back = await robo("state"); must(JSON.stringify(back.config) === JSON.stringify(before.config) && back.whole, "undo did not go back");
  });
  await t.test("D03 pressing many times, checking many times at once and leaving in the middle prepare one single change", async () => {
    await twice(); await p.eval((q) => { for (let i = 0; i < 12; i++) document.querySelector(q + " .btn.primary").click(); }, FIX); await p.see("alteração aguardando"); await sleep(300); must(await waits() === 1, "changes: " + await waits());
    await fix(); await p.see("Isso já está nas alterações"); must(await waits() === 1, "changes after: " + await waits());
    await p.eval(() => { for (let i = 0; i < 8; i++) [...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "Verificar agora").click(); }); await at("regras"); await at("diagnostico"); await p.until((q) => document.querySelector(q), FIX); must(await waits() === 1 && await on() === true, "it lost or applied the change");
  });
  await t.test("D04 without an answer in time the correction goes back by itself", async () => {
    await twice({ confirm_s: 30 }); const before = await robo("state"); await fix(); await p.see("alteração aguardando"); await robo("mode", { confirm_s: 2 }); await apply(false); await until(async () => !(await robo("state")).pending, "still in test");
    const s = await robo("state"); must(JSON.stringify(s.config) === JSON.stringify(before.config) && s.whole, "it stayed"); await at("diagnostico"); await p.click("Verificar agora"); await p.until((q) => document.querySelector(q), FIX);
  });
  await t.test("D05 power cut in the middle of a correction: the firewall wakes up with the configuration of before, whole", async () => {
    await twice(); const before = await robo("state"); await fix(); await p.see("alteração aguardando"); await apply(false); await power(); const s = await robo("state");
    must(!s.pending && s.whole && s.revision === before.revision && JSON.stringify(s.config) === JSON.stringify(before.config), JSON.stringify([s.revision, before.revision, s.pending, s.whole]));
    await visit("diagnostico"); await p.click("Verificar agora"); await p.until((q) => document.querySelector(q), FIX);
  });
  await t.test("D06 two people correct the same thing: one change, and the second is told", async () => {
    await twice(); await fix(); await p.see("alteração aguardando"); const other = await p.tab(); await other.goto(base + "/#/diagnostico"); await other.until((q) => document.querySelector(q + " .btn.primary"), FIX);
    await other.eval((q) => document.querySelector(q + " .btn.primary").click(), FIX); await other.see("alteração aguardando"); await other.click("Revisar e aplicar"); await other.click("Aplicar agora", "dialog"); await other.see("em teste"); await other.click("Está funcionando, manter"); await other.until(() => !document.querySelector(".changebar"));
    const n = (await robo("state")).revision; await sleep(400); if (await p.eval(() => [...document.querySelectorAll("button")].some((b) => b.textContent.trim() === "Revisar e aplicar"))) { await review(); await sleep(200); if (await p.eval(() => !!document.querySelector("dialog[open]"))) { await p.click("Aplicar agora", "dialog"); await sleep(600); } }
    const s = await robo("state"); must(s.revision === n && !s.pending && await on() === false, "the second one was applied over the first: " + JSON.stringify([n, s.revision, s.pending]));
  });
  await t.test("D07 what the network shows: the causes come with their symptoms, and ignoring is undone", async () => {
    await start("sozinho", "painel", { found: [{ check: "dhcp", id: "dhcp.other:lan", kind: "dhcp.other", level: "error", title: "Há outro aparelho distribuindo IPs", effect: "Fica sem internet.", how: "Desligue o DHCP dele.", link: "rede/dhcp", change: null }] });
    await at("diagnostico"); await p.click("Verificar agora"); await p.see("Há outro aparelho distribuindo IPs"); await p.click("Ignorar: Há outro aparelho distribuindo IPs"); await p.see("1 aviso ignorado"); must(!(await p.eval(() => document.querySelector("article[aria-label^='Há outro aparelho']").checkVisibility())), "still there");
    await p.eval(() => { [...document.querySelectorAll("main details")].forEach((d) => { d.open = true; }); }); await p.click("Voltar a avisar: Há outro aparelho distribuindo IPs"); await p.until(() => document.querySelector("section[aria-label='O que resolver'] article")); must((await robo("state")).revision === 1, "ignoring changed the configuration");
  });
  await t.test("D08 why does it not work: nonsense is refused in words, and the answer names what stopped it", async () => {
    await start("sozinho", "diagnostico/porque"); await p.click("Descobrir a causa"); must(await p.eval(() => !!document.querySelector("[aria-invalid=true]")), "an empty form was sent");
    await p.fill("Aparelho", "192.168.0.50"); await p.fill("Site ou endereço", "isto não é um site"); await p.click("Descobrir a causa"); await p.until(() => document.querySelector("main [role=alert], main .err, main [aria-invalid=true]"));
    await p.fill("Aparelho", "Fantasma"); await p.fill("Site ou endereço", "www.gov.br"); await p.click("Descobrir a causa"); await p.until(() => document.querySelector(".path li.bad")); must((await text()).includes("Fantasma"), "it does not say which device");
    for (const nasty of ["<img src=x onerror=alert(1)>", "'; DROP TABLE dns;--", "a".repeat(253), "🙂"]) { await p.fill("Aparelho", nasty); await p.click("Descobrir a causa"); await sleep(250); must(await p.eval(() => !document.querySelector("main img") && !document.querySelector(".btn[aria-busy=true]")), "stuck or drawn: " + nasty); }
  });
  await t.test("D09 the support report is shown before it is downloaded and has no name of the office", async () => {
    await start("sozinho", "diagnostico"); const s = await robo("state"); await p.click("Verificar agora"); await p.see("Relatório para o suporte"); await p.click("Relatório para o suporte"); await p.until(() => document.querySelector("pre.report")); const r = await p.eval(() => document.querySelector("pre.report").textContent);
    const c = s.config, names = [c.system.site_name, ...c.devices.known.map((d) => d.name), ...c.devices.known.flatMap((d) => d.macs), ...c.firewall.rules.map((x) => x.description), ...c.dns.policies.map((x) => x.name), ...c.dns.policies.flatMap((x) => x.blocked_domains), ...c.system.users.map((u) => u.username)].filter((x) => x && x.length > 3 && x !== "admin");
    const seen = names.filter((x) => r.includes(x)); must(names.length > 15 && !seen.length, "in the report: " + seen.slice(0, 5).join(", ")); const secrets = []; JSON.stringify(c, (k, v) => { if (/password|secret|_key$|psk/.test(k) && typeof v === "string" && v.length > 3) secrets.push(v); return v; }); must(secrets.length > 3 && !secrets.some((x) => r.includes(x)), "a secret");
  });

  // ---------- understanding ----------
  await t.test("U24 U27 the everyday tasks take few clicks: block a site 4, fix an address 5, block a port 6", async () => {
    let clicks = 0; const c = async (x, s) => { clicks++; await p.click(x, s); }, end = async (most, what) => { await c("Revisar e aplicar"); await c("Aplicar agora", "dialog"); await c("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar")); if (process.env.VERBOSE) console.log(`     ${what}: ${clicks} clicks`); must(clicks <= most, `${what}: ${clicks} clicks`); clicks = 0; };
    await start(); await c("Sites e DNS", "aside"); await p.fill("Sites bloqueados: domínio", "jogo.example"); await p.key("Enter"); await p.see("alteração aguardando"); await end(4, "block a site");
    await at("rede/dhcp"); await c("Reservar IP"); await p.fill("Endereço MAC", "3C-52-82-10-AA-77"); await p.fill("IP", "192.168.0.77"); await c("Salvar", "dialog"); await shut(); await end(5, "fix an address"); must((await robo("state")).config.dhcp.some((s) => s.reservations.some((r) => r.address === "192.168.0.77" && r.mac === "3c:52:82:10:aa:77")), "not reserved");
    await at("painel"); await c("Regras", "aside"); await c("Bloquear porta"); await p.fill("Portas", "3389"); await c("Bloquear", "dialog"); await shut(); await end(6, "block a port"); must((await robo("state")).config.firewall.rules[0].destination.ports.join() === "3389", "no rule");
  });
  await t.test("U25 with the keyboard only: a site is blocked, applied and confirmed; every control has a name", async () => {
    await start("sozinho", "sites"); const to = async (re) => { for (let i = 0; i < 160; i++) { await p.key("Tab"); if (await p.eval((x) => new RegExp(x).test((document.activeElement.getAttribute("aria-label") || document.activeElement.textContent).trim()), re)) return; } throw new Error("Tab never reaches " + re); };
    await to("^Sites bloqueados: domínio$"); await p.type("teclado.example"); await p.key("Enter"); await p.see("alteração aguardando"); await to("^Revisar e aplicar$"); await p.key("Enter"); await p.see("Aplicar agora"); await to("^Aplicar agora$"); await p.key("Enter"); await p.see("em teste"); await to("^Está funcionando, manter$"); await p.key("Enter"); await until(async () => pol((await robo("state")).config).blocked_domains.includes("teclado.example"), "not confirmed");
    const nameless = new Set(); for (const r of ROUTES) { await at(r); await p.until(() => !document.querySelector("main .skel")); const { nodes } = await p.send("Accessibility.getFullAXTree"); for (const n of nodes) if (!n.ignored && /^(button|link|textbox|checkbox|switch|combobox|radio|spinbutton|searchbox)$/.test(n.role?.value) && !n.name?.value?.trim()) nameless.add(`${r}: ${n.role.value}`); } must(!nameless.size, [...nameless].slice(0, 8).join(", "));
  });
  await t.test("U26 the same thing twice is refused in Portuguese, with the reason", async () => {
    await start(); const tries = { "dois usuários iguais": "c.system.users.push({ username: 'admin', role: 'viewer', password: 'abc' })", "dois aparelhos com o mesmo MAC": "c.devices.known.push({ ...c.devices.known[0], id: 'outro' })", "duas reservas do mesmo IP": "const s = c.dhcp[0]; s.reservations.push({ ...s.reservations[0], id: 'outra', mac: '02:00:00:00:00:99' })", "IP repetido em duas portas": "const [a, b] = c.interfaces.filter((i) => i.addresses?.a?.length); (b || c.interfaces.find((i) => i.role === 'wan')).mode = 'static'; (b || c.interfaces.find((i) => i.role === 'wan')).addresses = structuredClone(a.addresses)", "faixa de DHCP fora da rede": "c.dhcp[0].range_end = '10.9.9.9'" };
    const bad = []; for (const [what, code] of Object.entries(tries)) { const e = await p.eval(`async () => { const { edit } = await import("/js/state.js"); try { await edit((c) => { ${code}; }); return null; } catch (e) { return [e.message, ...(e.errors || []).map((x) => x.message)].join(" | "); } }`); if (process.env.VERBOSE) console.log(`     ${what}: ${e}`); if (!e) { bad.push(`${what}: accepted`); await p.eval(async () => (await import("/js/state.js")).discard()); } else if (!/[ãçéíóúáêô]| já | mesm| repetid/i.test(e) || /value_error|\bfield\b|None|Error/.test(e)) bad.push(`${what}: ${e}`); } must(!bad.length, bad.join("; "));
    await at("sites/listas"); await p.click("Adicionar lista"); await p.fill("Nome", "De novo"); await p.fill("Endereço da lista", (await draft()).dns.blocklists[0].url); await p.click("Salvar", "dialog"); await p.see("Esta lista já está cadastrada, com o nome");
  });
  await t.test("U28 a user who may only look finds no way to change anything", async () => {
    await start("sozinho"); await visit("painel", "consulta"); const before = await robo("state"), bad = [];
    for (const r of ROUTES) { await at(r); await p.until(() => !document.querySelector("main .skel")); const x = await p.eval(() => [...document.querySelectorAll("main button, main input[type=checkbox]")].filter((e) => e.checkVisibility() && !e.disabled && /^(Salvar|Guardar|Remover|Editar|Nov[oa] |Adicionar|Bloquear|Liberar|Pausar |Aplicar|Instalar|Restaurar)/.test(e.getAttribute("aria-label") || e.textContent)).map((e) => e.getAttribute("aria-label") || e.textContent)); if (x.length && !r.startsWith("registros")) bad.push(`${r}: ${x.slice(0, 3)}`); }
    const code = await p.eval(async () => { const c = (await (await fetch("/api/config")).json()); c.config.system.site_name = "invadido"; return (await fetch("/api/config/apply", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: JSON.stringify({ base_revision: c.revision, config: c.config }) })).status; }); must(code === 403, "API: " + code); must((await robo("state")).revision === before.revision, "changed"); must(!bad.length, bad.join("; "));
  });
}, { base, password: PASSWORD });
proc.kill("SIGKILL"); await gone; rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
