// U20: every screen, and one change from start to end, in Firefox with a profile of its own (WebDriver BiDi, no extra program). node firefox.mjs PORT [390]
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { sleep } from "./browser.mjs";
import { ROUTES } from "./routes.mjs";

const port = Number(process.argv[2] || 8140), width = Number(process.argv[3] || 1366), base = `http://127.0.0.1:${port}`, dir = mkdtempSync(join(process.env.DISK || tmpdir(), "argos-ff-disk-"));
const profile = mkdtempSync(join(process.env.PROFILES || tmpdir(), "argos-firefox-"));      // with the snap: FIREFOX=/snap/bin/firefox PROFILES=~/snap/firefox/common
const panel = spawn(process.env.PYTHON || "python3", [fileURLToPath(new URL("panel.py", import.meta.url)), String(port), join(dir, "disk")], { stdio: ["ignore", "ignore", "ignore"], env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
const fox = spawn(process.env.FIREFOX || "firefox", ["--headless", "--no-remote", "--profile", profile, "--remote-debugging-port", String(port + 1), "about:blank"], { stdio: "ignore" });
let bad = 0, total = 0, id = 0, ws; const waiting = new Map(), errors = [];
const ok = (what, good, more = "") => { total++; if (!good) bad++; console.log(`${good ? "PASS" : "FAIL"} firefox: ${what} ${good ? "" : more}`); };
const send = (method, params) => new Promise((yes, no) => { waiting.set(++id, [yes, no]); ws.send(JSON.stringify({ id, method, params })); });
try {
  for (let i = 0; i < 200 && !(await fetch(base + "/robo/state").then((r) => r.ok, () => false)); i++) await sleep(100);
  await fetch(base + "/robo/reset", { method: "POST", body: '{"start":"sozinho","confirm_s":30}' });
  for (let i = 0; ; i++) { try { ws = new WebSocket(`ws://127.0.0.1:${port + 1}/session`); await new Promise((y, n) => { ws.onopen = y; ws.onerror = n; }); break; } catch (e) { if (i > 450) throw new Error("Firefox did not start"); await sleep(200); } }
  ws.onmessage = ({ data }) => { const m = JSON.parse(data); if (m.id) { const [y, n] = waiting.get(m.id); waiting.delete(m.id); m.type === "error" ? n(new Error(m.message)) : y(m.result); } else if (m.method === "log.entryAdded" && m.params.level === "error") errors.push(m.params.text); };
  const { capabilities } = await send("session.new", { capabilities: {} }); await send("session.subscribe", { events: ["log.entryAdded"] });
  const context = (await send("browsingContext.getTree", {})).contexts[0].context;
  await send("browsingContext.setViewport", { context, viewport: { width, height: 844 } });
  const js = async (fn, ...a) => { const r = await send("script.evaluate", { expression: `(async () => JSON.stringify(await (${fn})(...${JSON.stringify(a)}) ?? null))()`, target: { context }, awaitPromise: true }); if (r.type === "exception") throw new Error(r.exceptionDetails.text); return JSON.parse(r.result.value); };
  const until = async (fn, ...a) => { for (let i = 0; i < 200; i++) { if (await js(fn, ...a).catch(() => false)) return; await sleep(50); } throw new Error(`timed out: ${fn} ${a} | ${await js(() => document.body.innerText.slice(0, 200))}`); };
  const click = (t) => until((x) => { const b = [...document.querySelectorAll("button")].filter((e) => e.checkVisibility() && !e.disabled).findLast((e) => (e.getAttribute("aria-label") || e.textContent).trim() === x); b?.click(); return !!b; }, t);
  const fill = (l, v) => until((x, y) => { const e = [...document.querySelectorAll("input")].find((i) => i.checkVisibility() && (i.getAttribute("aria-label") || i.labels?.[0]?.textContent.trim()) === x); if (!e) return false; e.focus(); e.value = y; e.dispatchEvent(new Event("input", { bubbles: true })); return true; }, l, v);
  await send("browsingContext.navigate", { context, url: base, wait: "complete" });
  await fill("Usuário", "admin"); await fill("Senha", "argos-demo-1"); await click("Entrar"); await until(() => !!document.querySelector("main h1"));
  const wide = [], stuck = [];
  for (const r of ROUTES) { await js((x) => { location.hash = "/" + x; }, r); try { await until(() => !!document.querySelector("main h1") && !document.querySelector("main .skel, main [role=alert].empty")); } catch { stuck.push(r); } const w = await js(() => document.documentElement.scrollWidth); if (w > width) wide.push(`${r}: ${w}`); }
  ok(`U20 ${ROUTES.length} screens open in ${capabilities.browserName} ${capabilities.browserVersion}, ${width} px wide`, !stuck.length, stuck.join(", ")); ok("U21 none of them scrolls sideways", !wide.length, wide.join(", "));
  await js(() => { location.hash = "/sites"; }); await fill("Sites bloqueados: domínio", "jogo.example"); await js(() => document.activeElement.form?.requestSubmit() ?? document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
  await click("Revisar e aplicar"); await click("Aplicar agora"); await click("Está funcionando, manter"); await until(() => !document.querySelector(".changebar"));
  const done = (await (await fetch(base + "/robo/state")).json()).config.dns.policies.some((p) => p.blocked_domains.includes("jogo.example")); ok("U20 a site is blocked, applied and confirmed", done); ok("U20 no error in the console", !errors.length, errors.slice(0, 4).join(" | "));
} catch (e) { ok("runs", false, e.stack); } finally {
  // The snap refuses signals from outside, so Firefox is asked to leave.
  const left = new Promise((r) => fox.on("exit", r)); fox.on("error", () => {}); if (ws?.readyState === 1) send("browser.close", {}).catch(() => {}); else fox.kill();
  await Promise.race([left, sleep(20000)]); panel.kill("SIGKILL"); await sleep(300); for (const d of [dir, profile]) try { rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); } catch (e) { console.log("     left behind:", d); }
}
console.log(`${bad ? "FAIL" : "PASS"} firefox: ${total - bad} of ${total} checks`); process.exit(bad ? 1 : 0);
