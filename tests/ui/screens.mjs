// Every screen, in the state given: node screens.mjs [full|empty|fail|viewer|real] PORT
import { run } from "./harness.mjs";
import { ROUTES } from "./routes.mjs";
const mode = process.argv[2] || "full";
const FAIL = ["status", "stream", "metrics", "logs", "top", "rules/counters", "dns/lists", "dns/services", "dns/profile", "feeds", "dhcp/leases", "system/devices", "devices", "packages", "services", "portal", "ids", "vpn", "revisions", "update", "diagnosis"];

await run("screens-" + mode, Number(process.argv[3] || 8101), async (p, t) => {
  if (mode !== "real") await t.post("/mock/reset", mode === "empty" ? { empty: true } : {});
  await t.login(mode === "viewer" ? "consulta" : "admin");
  if (mode === "fail") await t.post("/mock", { fail: FAIL });
  for (const width of [390, 1440]) for (const theme of mode === "full" ? ["light", "dark"] : ["light"]) {
    await p.size(width, width < 700 ? 844 : 900); await p.media(theme); await t.open("painel");
    for (const r of ROUTES) {
      const where = `${r} ${width} ${theme}`;
      try {
        await p.eval((r) => { location.hash = "/" + r; }, r); await t.sleep(120);
        await p.until(() => document.querySelector("main h1, main .verdict, main [role=alert]") && !document.querySelector("main .skel"));
      } catch (e) { t.ok(where + " finishes loading", false, e.message); continue; }
      const found = await p.eval(() => {
        const seen = (e) => e.checkVisibility() && !e.closest(".sr"), out = [], name = (e) => (e.getAttribute("aria-label") || (e.labels && [...e.labels].map((l) => l.textContent).join("")) || e.textContent || e.title || "").trim();
        if (document.documentElement.scrollWidth > innerWidth) { const w = [...document.querySelectorAll("main *")].find((e) => e.getBoundingClientRect().right > innerWidth + 1 && !e.closest(".tabs,.tablewrap,svg")); out.push(`scrolls sideways (${document.documentElement.scrollWidth}) at ${w?.className || w?.tagName}`); }
        for (const e of document.querySelectorAll("button, a, input, select, textarea")) if (seen(e) && !name(e)) out.push("no accessible name: " + e.outerHTML.slice(0, 90));
        const ids = [...document.querySelectorAll("[id]")].map((e) => e.id); if (new Set(ids).size !== ids.length) out.push("repeated id");
        for (const e of document.querySelectorAll("main td, main .tag, main .btn, main dd")) if (seen(e) && e.scrollWidth > e.clientWidth + 2 && getComputedStyle(e).display !== "inline" && getComputedStyle(e).overflow === "visible") out.push(`content overflows ${e.className || e.tagName}: ${e.textContent.slice(0, 40)}`);
        if (innerWidth < 700) for (const e of document.querySelectorAll("main .btn.icon, .top .btn")) { const b = e.getBoundingClientRect(); if (seen(e) && (b.width < 32 || b.height < 32)) out.push("small target " + name(e)); }
        if (/undefined|NaN|\[object|null/.test(document.querySelector("main").innerText)) out.push("raw value on screen: " + document.querySelector("main").innerText.match(/.{0,30}(undefined|NaN|\[object|null).{0,20}/)[0]);
        return out;
      });
      t.ok(where, !found.length, found.slice(0, 3).join(" | "));
    }
  }
  if (mode === "viewer") {
    await t.open("regras"); t.ok("a viewer gets no edit controls", await p.eval(() => ![...document.querySelectorAll("main button")].some((b) => /nova|bloquear|remover|subir/i.test(b.getAttribute("aria-label") || b.textContent)) && [...document.querySelectorAll("main .switch")].every((s) => s.disabled)));
    await t.open("sites"); t.ok("a viewer cannot block a site", await p.eval(() => [...document.querySelectorAll("main form.inline")].every((f) => !f.checkVisibility())));
  }
  if (mode === "viewer") {
    const who = () => p.eval(() => /192\.168\.0\.1\d\d/.test(document.querySelector("main").innerText));
    await t.open("registros/dns"); await p.see("Liberado"); await t.sleep(2600); t.ok("a viewer does not see who asked for a site", !(await who()) && await p.eval(() => !document.querySelector("main").innerText.includes("Computador")));
    await p.fill("Buscar site", "cafe"); await p.see("digite um pedaço maior"); await t.sleep(2600); t.ok("the refusal stays while live lines arrive", await p.eval(() => document.body.innerText.includes("digite um pedaço maior")));
    await t.open("painel"); await p.see("Sites mais bloqueados"); t.ok("no ranking of people", await p.eval(() => !document.body.innerText.includes("Quem mais consulta")));
    await t.login("admin"); const { config, revision } = await (await fetch(t.base + "/api/config")).json(); config.system.users.find((u) => u.username === "consulta").site_reports = true;
    await t.post("/api/config/apply", { base_revision: revision, config }); await t.post("/api/config/confirm"); await t.login("consulta");
    await t.open("registros/dns"); await p.see("Computador"); t.ok("with the permission, the computer shows", await who());
  }
  const wanted = mode === "fail" ? [] : p.errors; t.ok("no script or policy error", !wanted.length, [...new Set(wanted)].slice(0, 3).join(" | "));
});
