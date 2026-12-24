// Starts one mock and one browser per test file, so the files can run at the same time.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { launch, sleep } from "./browser.mjs";

export async function run(name, port, body) {
  const base = `http://127.0.0.1:${port}`, mock = spawn(process.env.PYTHON || "python3", [fileURLToPath(new URL("mock.py", import.meta.url)), String(port)], { stdio: ["ignore", "ignore", "inherit"], env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
  // node FILE PORT 1/2 runs every second test. Only for files whose tests do not depend on each other.
  const [part, parts] = (process.argv[3] || "1/1").split("/").map(Number);
  let up = false, bad = 0, total = 0, turn = 0, page;
  const post = (path, data, headers = {}) => fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1", ...headers }, body: JSON.stringify(data ?? {}) }).then((r) => r.json());
  const t = {
    base, post, sleep,
    ok(what, good, more = "") { total++; if (!good) bad++; if (!good || process.env.VERBOSE) console.log(`${good ? "PASS" : "FAIL"} ${name}: ${what} ${good ? "" : more}`); },
    async test(what, fn) { if (turn++ % parts !== part - 1) return; try { await fn(); t.ok(what, true); } catch (e) { t.ok(what, false, e.message); if (process.env.SHOT) await page.shot(`${process.env.SHOT}/fail-${name}-${turn}.png`); } },
    login: (username = "admin") => post("/api/login", { username, password: "argos-demo-1" }),
    config: async () => (await (await fetch(base + "/api/config")).json()).config,
    async open(hash) { await page.goto("about:blank"); await page.goto(`${base}/#/${hash}`); await page.until(() => document.querySelector("main h1")); },
  };
  try {
    for (let i = 0; i < 80 && !up; i++) { up = await fetch(base + "/api/session").then(() => true, () => false); if (!up) await sleep(100); }
    if (!up) throw new Error("the mock did not start");
    page = await launch(); await page.media("light"); await body(page, t);
  } catch (e) { bad++; console.log(`FAIL ${name}: ${e.stack}`); } finally { await page?.close(); mock.kill(); }
  console.log(`${bad ? "FAIL" : "PASS"} ${name}: ${total - bad} of ${total} checks`); process.exitCode = bad ? 1 : 0;
}
