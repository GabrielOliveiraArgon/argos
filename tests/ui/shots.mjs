// node tests/ui/shots.mjs OUT_DIR [route,route] [widths] [themes]   screenshots against a running mock.py
import { mkdirSync } from "node:fs";
import { launch, sleep } from "./browser.mjs";
import { ROUTES } from "./routes.mjs";
const [out, only, widths = "1440,390", themes = "light"] = process.argv.slice(2), base = process.env.ARGOS_UI || "http://127.0.0.1:8099";

if (out) {
  mkdirSync(out, { recursive: true });
  const p = await launch();
  await fetch(base + "/api/login", { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: JSON.stringify({ username: "admin", password: "argos-demo-1" }) });
  for (const w of widths.split(",").map(Number)) for (const t of themes.split(",")) {
    await p.size(w, w < 700 ? 844 : 900, Number(process.env.SCALE || 1)); await p.media(t); await p.goto(base + "/#/painel");
    for (const r of only && only !== "all" ? only.split(",") : ROUTES) {
      await p.eval((r) => { location.hash = "/" + r; }, r); await sleep(350); await p.until(() => !document.querySelector(".skel") && document.querySelector("main h1"));
      await sleep(150); await p.shot(`${out}/${r.replaceAll("/", "-")}-${w}-${t}.png`, true);
    }
  }
  if (p.errors.length) console.log("ERRORS", [...new Set(p.errors)].join("\n"));
  await p.close();
}
