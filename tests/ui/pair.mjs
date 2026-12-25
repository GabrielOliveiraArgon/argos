// One firewall becomes the first of two, and two become one, on a running ARGOS. Its LAN address changes under the open panel.
// REAL=https://127.0.0.1:PORT PASSWORD=... STEP=grow|alone node pair.mjs   (lab/test_all.sh runs it, PART=solo)
import { run } from "./harness.mjs";

await run("pair", 0, async (p, t) => {
  const must = (v, msg) => { if (!v) throw new Error(msg); }, gone = () => p.until(() => !document.querySelector("dialog"));
  // A real apply takes seconds, and the panel may be unreachable for some of them.
  const patient = async (what, times = 6) => { for (let i = 1; ; i++) { try { return await what(); } catch (e) { if (i === times) throw e; } } };
  const send = async () => { await p.click("Revisar e aplicar"); await p.see("Revisar alterações"); await p.click("Aplicar agora", "dialog"); await patient(() => p.see("em teste")); };
  const keep = async () => { await p.click("Está funcionando, manter"); await patient(() => p.until(() => !document.querySelector(".changebar"))); };
  const until = async (seconds, good) => { for (const end = Date.now() + seconds * 1000; Date.now() < end; await t.sleep(1000)) if (await p.eval(async () => { const r = await (await fetch("/api/config")).json(); return !r.pending && r.config; }).then((c) => c && good(c), () => false)) return true; return false; };
  const second = async () => {
    await t.open("ha"); await p.click("Adicionar um segundo firewall"); await p.see("Os computadores continuam usando 192.168.50.1");
    await p.eval(() => { const s = [...document.querySelectorAll("dialog select")].find((x) => [...x.options].some((o) => o.value === "dev:sync0")); s.value = "dev:sync0"; s.dispatchEvent(new Event("change", { bubbles: true })); });
    await p.fill("IP do segundo firewall em Fibra", "10.10.1.3"); await p.click("Ver resumo", "dialog"); await p.see("Confira antes de guardar"); await p.click("Guardar", "dialog"); await gone();
  };
  await p.size(1440, 900); await t.login();
  if (process.env.STEP === "grow") {
    await t.test("without a confirmation, everything goes back by itself", async () => {
      await second(); await send(); const start = Date.now(); must(await until(110, (c) => !c.ha.enabled && c.interfaces.find((i) => i.role === "lan").addresses.a[0] === "192.168.50.1/24"), "still in test"); console.log(`     voltou ${Math.round((Date.now() - start) / 1000)} s depois`);
    });
    await t.test("the first of a pair, and the panel stays at the same address", async () => {
      await second(); await send(); await keep(); const c = await t.config(), at = (f) => c.interfaces.find(f).addresses, got = JSON.stringify([c.ha, c.interfaces]);
      must(c.ha.enabled && c.ha.virtual_ips.map((v) => v.address).sort().join() === "10.30.0.1/24,192.168.50.1/24", got);
      for (const [f, net] of [[(i) => i.role === "lan", "192.168.50."], [(i) => i.id === "extra", "10.30.0."]]) must(["a", "b"].every((n) => at(f)[n]?.length === 1 && at(f)[n][0].startsWith(net) && at(f)[n][0] !== net + "1/24") && at(f).a[0] !== at(f).b[0], got);
      must(at((i) => i.device === "wan0").b[0] === "10.10.1.3/24" && at((i) => i.device === "sync0").b.length === 1, got);
    });
  } else {
    await t.test("one firewall only, after the other one is gone", async () => {
      await patient(async () => { await t.open("ha"); await p.click("Usar só este firewall"); }); await p.click("Usar só este", "dialog"); await gone(); await send(); await keep();
      const c = await t.config(); must(!c.ha.enabled && !c.ha.virtual_ips.length, JSON.stringify(c.ha)); await t.open("painel"); await p.see("firewall único");
      must(!(await p.eval(() => document.body.innerText.includes("não responde"))), "still warns");
    });
  }
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
