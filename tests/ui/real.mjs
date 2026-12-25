// What only a running ARGOS can answer. REAL=https://127.0.0.1:PORT PASSWORD=... node real.mjs   (lab/test_all.sh runs it)
// The log must already have a blocked site.
import { run } from "./harness.mjs";

await run("real", 0, async (p, t) => {
  const must = (v, msg) => { if (!v) throw new Error(msg); }, gone = () => p.until(() => !document.querySelector("dialog"));
  await p.size(1440, 900); await t.login();
  await t.test("a blocked site says why in words", async () => {
    await t.open("registros/dns"); await p.click("Bloqueado", ".seg"); await t.sleep(1500); await p.click("Pausar"); await p.click("Detalhes"); await p.see("Motivo");
    const text = await p.eval(() => [...document.querySelectorAll("dialog")].at(-1).innerText), why = /Motivo\s+(.+)/.exec(text)?.[1] || "";
    must(why.length > 5 && !/^(rule|default|danger|rebind|service|list:\S+|\w+:\S+)$/.test(why), text.slice(0, 300)); console.log(`     motivo: ${why}`);
  });
  await t.test("the pause shows everywhere and ends", async () => {
    await t.open("sites"); await p.click("Pausar o filtro"); await p.click("5 minutos", "dialog"); await p.click("Pausar agora", "dialog"); await gone(); await p.see("Volta sozinho em 5 min");
    await t.open("rede"); await p.see("Volta sozinho em"); await t.open("painel"); await p.see("O filtro de sites está pausado");
    await p.click("Voltar a filtrar agora"); await p.see("voltou a funcionar"); await p.until(() => !document.body.innerText.includes("Volta sozinho em"));
  });
  await t.test("a DHCP option with a size is saved and confirmed", async () => {
    await t.open("rede/dhcp"); await p.click("Opção extra"); await p.fill("Código", "160"); await p.click("Número", "dialog"); await p.fill("Valor", "300");
    if (!(await p.eval(() => [...document.querySelectorAll("dialog label")].some((l) => l.checkVisibility() && l.textContent.trim() === "Tamanho do número")))) await p.click("Mais opções", "dialog");
    await p.eval(() => { const l = [...document.querySelectorAll("dialog label")].find((x) => x.textContent.trim() === "Tamanho do número"), s = document.getElementById(l.htmlFor); s.value = [...s.options].find((o) => o.text === "16 bits").value; s.dispatchEvent(new Event("input", { bubbles: true })); s.dispatchEvent(new Event("change", { bubbles: true })); });
    await p.click("Salvar", "dialog"); await gone(); await p.click("Revisar e aplicar"); await p.see("Revisar alterações"); await p.click("Aplicar agora", "dialog");
    for (let i = 0; i < 5; i++) { try { await p.see("em teste"); break; } catch (e) { if (i === 4) throw e; } }                    // a real apply takes seconds
    await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar"));
    const o = (await t.config()).dhcp[0].options; must(o.length === 1 && o[0].code === 160 && o[0].size === 16, JSON.stringify(o));
  });
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
