// What only a running ARGOS can answer. REAL=https://127.0.0.1:PORT PASSWORD=... node real.mjs   (lab/test_all.sh runs it)
// The log must already have a blocked site.
import { exec } from "node:child_process";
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
  const pick = (label, text) => p.until((l, x) => { const lb = [...document.querySelectorAll("dialog label")].find((e) => e.checkVisibility() && e.textContent.trim() === l), s = lb && document.getElementById(lb.htmlFor), o = s && ([...s.options].find((y) => y.text === x) || [...s.options].find((y) => y.text.startsWith(x))); if (!o) return false; s.value = o.value; s.dispatchEvent(new Event("change", { bubbles: true })); return true; }, label, text);
  const patient = async (what) => { for (let i = 1; ; i++) { try { return await what(); } catch (e) { if (i === 5) throw e; } } };
  await t.test("rules by a ready service, by protocol name and by number; the answer to the apply is lost and the cable is cut", async () => {
    await t.open("regras");
    await p.click("Nova regra"); await p.click("Recusar", "dialog"); await pick("Serviço", "HTTP: 80"); await p.click("Salvar", "dialog"); await gone();
    await p.click("Nova regra"); await p.click("Recusar", "dialog"); await pick("Serviço", "Personalizado"); await pick("Protocolo", "GRE"); await p.click("Salvar", "dialog"); await gone();
    await p.click("Nova regra"); await p.click("Recusar", "dialog"); await pick("Serviço", "Personalizado"); await pick("Protocolo", "Outro"); await p.fill("Número do protocolo", "253"); await p.click("Salvar", "dialog"); await gone(); await p.see("Protocolo 253");
    await p.eval(() => { const real = fetch; window.sent = []; window.fetch = async (u, o) => { const r = await real(u, o); if (o?.method === "POST") { window.sent.push(u); if (u.endsWith("config/apply")) throw new TypeError("Failed to fetch"); } return r; }; });
    await p.click("Revisar e aplicar"); await p.see("Revisar alterações"); await p.click("Aplicar agora", "dialog"); await patient(() => p.see("em teste"));
    const cut = process.env.CUT && new Promise((done) => exec(process.env.CUT, done)); await t.sleep(6000); await cut;
    await patient(async () => { if (await p.eval(() => !!document.querySelector(".changebar"))) await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar")); });
    const sent = await p.eval(() => window.sent.filter((u) => u.endsWith("apply")).length), rules = (await t.config()).firewall.rules; must(sent === 1, `sent ${sent} times`);
    must(["tcp", "gre", "253"].every((x) => rules.some((r) => r.protocol === x && r.enabled && r.action === "reject")), JSON.stringify(rules.slice(0, 4)));
  });
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
