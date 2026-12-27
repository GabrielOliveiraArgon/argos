// Minimal Chrome driver over the DevTools protocol, so the tests need nothing but node >= 22 and Chrome.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export async function launch() {
  const dir = mkdtempSync(join(tmpdir(), "argos-ui-"));
  const proc = spawn(process.env.CHROME || "google-chrome", ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "--hide-scrollbars", "--disable-extensions", ...(process.env.REAL ? ["--ignore-certificate-errors"] : []), "--disable-background-networking", "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  const url = await new Promise((ok, no) => { let s = ""; proc.stderr.on("data", (d) => { const m = /DevTools listening on (\S+)/.exec((s += d)); if (m) ok(m[1]); }); proc.on("exit", () => no(new Error("Chrome did not start: " + s))); });
  const list = await (await fetch(`http://${new URL(url).host}/json`)).json();
  const page = await attach(list.find((t) => t.type === "page").webSocketDebuggerUrl);
  page.tab = async () => attach((await (await fetch(`http://${new URL(url).host}/json/new?about:blank`, { method: "PUT" })).json()).webSocketDebuggerUrl);
  page.close = async () => { const gone = new Promise((r) => proc.on("exit", r)); page.send("Browser.close").catch(() => {}); await gone; await sleep(200); rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); };
  return page;
}
/** One tab. `page.leave` answers the browser's "leave this page?". */
async function attach(address) {
  const ws = new WebSocket(address);
  await new Promise((r) => ws.addEventListener("open", r));
  let n = 0; const calls = new Map(), errors = [];
  ws.addEventListener("message", (e) => {
    const m = JSON.parse(e.data);
    if (m.id) { const c = calls.get(m.id); calls.delete(m.id); m.error ? c.no(new Error(m.error.message)) : c.ok(m.result); return; }
    if (m.method === "Fetch.requestPaused") send(...(page.block.on ? ["Fetch.fulfillRequest", { requestId: m.params.requestId, responseCode: 500 }] : ["Fetch.continueRequest", { requestId: m.params.requestId }])).catch(() => {});
    if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === "Runtime.consoleAPICalled" && m.params.type === "error") errors.push(m.params.args.map((a) => a.description || a.value).join(" "));
    if (m.method === "Log.entryAdded" && m.params.entry.source === "security") errors.push(m.params.entry.text);
    if (m.method === "Page.javascriptDialogOpening") { page.asked = (page.asked || 0) + 1; send("Page.handleJavaScriptDialog", { accept: page.leave }).catch(() => {}); }
  });
  const send = (method, params = {}) => new Promise((ok, no) => { calls.set(++n, { ok, no }); ws.send(JSON.stringify({ id: n, method, params })); });
  for (const d of ["Page", "Runtime", "Log"]) await send(d + ".enable");
  const page = {
    errors, send, leave: true, block: {},
    async eval(fn, ...args) {
      const r = await send("Runtime.evaluate", { expression: `(${fn})(...${JSON.stringify(args)})`, awaitPromise: true, returnByValue: true, userGesture: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    },
    async until(fn, ...args) { for (let i = 0; i < 250; i++) { try { if (await page.eval(fn, ...args)) return; } catch { /* navigating */ } await sleep(60); } throw new Error(`timed out waiting for ${fn} ${JSON.stringify(args)}`); },
    size: (width, height, scale = 1) => send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: width < 700 }),
    media: (theme, reduce = true) => send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: reduce ? "reduce" : "no-preference" }] }),
    goto: async (u) => { await send("Page.navigate", { url: u }); await page.until(() => document.readyState === "complete"); },
    async key(key, mods = 0) { const code = { Tab: 9, Escape: 27, Enter: 13, ArrowLeft: 37, ArrowRight: 39, " ": 32 }[key]; const p = { key, code: key === " " ? "Space" : key, windowsVirtualKeyCode: code, modifiers: mods, text: key === "Enter" ? "\r" : key === " " ? " " : undefined }; await send("Input.dispatchKeyEvent", { type: "keyDown", ...p }); await send("Input.dispatchKeyEvent", { type: "keyUp", ...p }); },
    type: (text) => send("Input.insertText", { text }),
    /** Click the visible control whose accessible name contains the text. */
    async click(text, scope = "") {
      await page.until((t, s) => {
        const root = s ? [...document.querySelectorAll(s)].at(-1) : document; if (!root) return false;
        const all = [...root.querySelectorAll("button, a, label, summary, input.switch")].filter((e) => e.checkVisibility() && !e.disabled), name = (e) => (e.getAttribute("aria-label") || e.textContent).trim();
        const el = all.find((e) => name(e) === t) || all.find((e) => name(e).includes(t)); if (!el) return false; el.scrollIntoView({ block: "center" }); el.click(); return true;
      }, text, scope);
    },
    /** Type into the visible field with this label. */
    async fill(label, value) {
      await page.until((l) => { const lb = [...document.querySelectorAll("label")].filter((e) => e.checkVisibility() && e.htmlFor).findLast((e) => e.textContent.trim() === l) , el = lb ? document.getElementById(lb.htmlFor) : [...document.querySelectorAll(`[aria-label="${l}"]`)].find((e) => e.checkVisibility()); if (!el) return false; el.focus(); el.select?.(); return true; }, label);
      await page.type(value);
    },
    see: (text) => page.until((t) => document.body.innerText.includes(t), text),
    async shot(file, full = false) {
      const o = { format: "png" }; if (full) { const { cssContentSize: c } = await send("Page.getLayoutMetrics"); o.clip = { x: 0, y: 0, width: c.width, height: Math.min(c.height, 4000), scale: 1 }; o.captureBeyondViewport = true; }
      writeFileSync(file, Buffer.from((await send("Page.captureScreenshot", o)).data, "base64"));
    },
  };
  return page;
}
