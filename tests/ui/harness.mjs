// Starts one mock and one browser per test file, so the files can run at the same time.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { launch, sleep } from "./browser.mjs";

/** With `real` ({base, password}) the server is already up: a lab ARGOS, or panel.py. */
export async function run(name, port, body, at = process.env.REAL && { base: process.env.REAL, password: process.env.PASSWORD }) {
  // REAL=https://... PASSWORD=...: a running ARGOS in the lab instead of the mock. It has a session cookie, so requests leave from the page.
  const real = at?.base, base = real || `http://127.0.0.1:${port}`, mock = real ? null : spawn(process.env.PYTHON || "python3", [fileURLToPath(new URL("mock.py", import.meta.url)), String(port)], { stdio: ["ignore", "ignore", "inherit"], env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
  // node FILE PORT 1/2 runs every second test. Only for files whose tests do not depend on each other.
  const [part, parts] = (process.argv[3] || "1/1").split("/").map(Number);
  let up = false, bad = 0, total = 0, turn = 0, page;
  const post = (path, data, headers = {}) => fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1", ...headers }, body: JSON.stringify(data ?? {}) }).then((r) => r.json());
  const t = {
    base, post, sleep,
    ok(what, good, more = "") { total++; if (!good) bad++; if (!good || process.env.VERBOSE) console.log(`${good ? "PASS" : "FAIL"} ${name}: ${what} ${good ? "" : more}`); },
    async test(what, fn) { if (turn++ % parts !== part - 1) return; try { await fn(); t.ok(what, true); } catch (e) { t.ok(what, false, e.message + " | " + await page.eval(() => [...document.querySelectorAll("[aria-invalid=true], [aria-busy=true]")].map((e) => `<${e.textContent || e.value || e.id}> ${e.closest(".field")?.innerText || ""} `).join("") + ([...document.querySelectorAll("dialog")].at(-1) || document.querySelector("main") || document.body).innerText.replace(/\s+/g, " ").slice(0, 400)).catch(() => "")); if (process.env.SHOT) await page.shot(`${process.env.SHOT}/fail-${name}-${turn}.png`); } },
    async login(username = "admin") {
      if (!real) return post("/api/login", { username, password: "argos-demo-1" });
      await page.goto(base);
      const code = await page.eval(async (body) => (await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body })).status, JSON.stringify({ username, password: at.password }));
      if (code !== 200) throw new Error("login: " + code);
    },
    config: async () => (real ? await page.eval(async () => (await fetch("/api/config")).json()) : await (await fetch(base + "/api/config")).json()).config,
    async open(hash) { await page.goto("about:blank"); await page.goto(`${base}/#/${hash}`); await page.until(() => document.querySelector("main h1")); },
  };
  try {
    for (let i = 0; i < 80 && !up && !real; i++) { up = await fetch(base + "/api/session").then(() => true, () => false); if (!up) await sleep(100); }
    if (!up && !real) throw new Error("the mock did not start");
    page = await launch(); await page.media("light"); await body(page, t);
  } catch (e) { bad++; console.log(`FAIL ${name}: ${e.stack}`); } finally { await page?.close(); mock?.kill(); }
  console.log(`${bad ? "FAIL" : "PASS"} ${name}: ${total - bad} of ${total} checks`); process.exitCode = bad ? 1 : 0;
}
