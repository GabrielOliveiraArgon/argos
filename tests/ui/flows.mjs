// What people do, end to end, against the mock: node flows.mjs PORT
import { run } from "./harness.mjs";
await run("flows", Number(process.argv[2] || 8105), async (p, t) => {
  await p.size(1440, 900);
  const apply = async (keep = true) => { await p.click("Revisar e aplicar"); await p.see("Revisar alterações"); await p.click("Aplicar agora", "dialog"); await p.see("em teste"); if (keep) { await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar")); } };
  const field = (l) => p.eval((l) => document.getElementById([...document.querySelectorAll("label")].find((e) => e.textContent.trim() === l).htmlFor).value, l);
  const must = (v, msg) => { if (!v) throw new Error(msg); };

  await t.test("sign in: wrong password, then two steps", async () => {
    await t.post("/mock/reset", {}); await t.post("/mock", { totp: true }); await p.goto(t.base + "/");
    await p.fill("Usuário", "admin"); await p.fill("Senha", "errada"); await p.key("Enter"); await p.see("Usuário ou senha incorretos");
    await p.fill("Senha", "argos-demo-1"); await p.key("Enter"); await p.see("Código do aplicativo");
    await p.fill("Código do aplicativo", "123456"); await p.key("Enter"); await p.see("Tudo em ordem");
  });
  await t.login();   // the half that skips the test above needs it too
  await t.test("F01 block a port, apply and confirm", async () => {
    const told = () => p.eval(() => [...document.querySelectorAll("dialog p")].some((e) => e.checkVisibility() && e.textContent.startsWith("Vale para conexões novas")));
    await t.open("regras"); await p.click("Nova regra"); await p.see("Bloquear descarta"); must(!(await told()), "told on an allow rule"); await p.click("Bloquear", "dialog"); must(await told(), "not told on a block rule"); await p.click("Cancelar", "dialog"); await p.until(() => !document.querySelector("dialog"));
    await p.click("Bloquear porta"); must(await told(), "not told when blocking a port"); await p.fill("Portas", "99999"); await p.click("Bloquear", "dialog"); await p.see("não é uma porta");
    await p.fill("Portas", "3389, 5000-5100"); await p.click("Bloquear", "dialog"); await p.see("alteração aguardando"); await apply();
    const r = (await t.config()).firewall.rules[0]; must(r.action === "drop" && r.destination.ports.join() === "3389,5000-5100" && r.interfaces.join() === "lan" && r.out_interfaces.join() === "wan1,wan2", JSON.stringify(r));
  });
  await t.test("F02 block a site pasted as an address", async () => {
    await t.open("sites"); await p.fill("Sites bloqueados: domínio", "https://www.Cassino.example.com/jogar?x=1"); await p.key("Enter"); await p.see("www.cassino.example.com"); await apply();
    must((await t.config()).dns.policies[0].blocked_domains.includes("www.cassino.example.com"), "not saved");
  });
  await t.test("F06 an unconfirmed change goes back by itself", async () => {
    await t.post("/mock", { confirm_s: 2 }); await t.open("sites"); await p.click("Tirar apostas.example"); await p.see("aguardando"); await apply(false); await p.see("não foi confirmada");
    must((await t.config()).dns.policies[0].blocked_domains.includes("apostas.example"), "not rolled back"); await t.post("/mock", { confirm_s: 60 });
  });
  await t.test("a stale edit is refused and can be reloaded", async () => {
    await t.open("sites"); await p.click("Tirar apostas.example"); await p.see("aguardando");
    const { revision } = await (await fetch(t.base + "/api/config")).json(); await t.post("/api/config/apply", { base_revision: revision, config: await t.config() }); await t.post("/api/config/confirm");
    await p.click("Revisar e aplicar"); await p.click("Aplicar agora", "dialog"); await p.see("Outra pessoa aplicou"); await p.click("Carregar versão atual", "dialog"); await p.until(() => !document.querySelector("dialog") && !document.querySelector(".changebar"));
  });
  await t.test("rules: reorder with the keyboard keeps focus, edit keeps hidden fields", async () => {
    await t.open("regras"); const before = (await t.config()).firewall.rules;
    await p.until(() => { const b = [...document.querySelectorAll("button")].find((x) => x.getAttribute("aria-label")?.startsWith("Descer a regra Envio")); b?.focus(); return !!b; }); await p.key("Enter"); await p.see("aguardando");
    must(await p.eval(() => document.activeElement.getAttribute("aria-label")?.startsWith("Descer a regra Envio")), "focus lost");
    await p.click("Backup noturno pelo link reserva"); await p.fill("Descrição", "Backup"); await p.click("Salvar", "dialog"); await p.until(() => !document.querySelector("dialog")); await apply();
    const after = (await t.config()).firewall.rules, b = after.find((r) => r.id === "backup"), old = before.find((r) => r.id === "backup"); must(JSON.stringify({ ...b, description: "" }) === JSON.stringify({ ...old, description: "" }), "edit changed other fields: " + JSON.stringify(b));
    must(after.findIndex((r) => r.id === "sem_smtp") === before.findIndex((r) => r.id === "sem_smtp") + 1, "order"); must(after.length === before.length, "lost a rule");
  });
  await t.test("F07 why was it blocked, and allow it from there", async () => {
    await t.open("registros/dns"); await p.click("Bloqueado", ".seg"); await t.sleep(500); await p.until(() => document.querySelector("tbody tr") && !document.querySelector(".skel")); await p.click("Pausar"); await p.click("Detalhes"); await p.see("Motivo"); await p.click("Liberar em Todos", "dialog"); await p.see("aguardando"); await p.click("Descartar"); await p.click("Descartar", "dialog"); await p.until(() => !document.querySelector(".changebar"));
  });
  await t.test("notary profile: a required group asks first, restore only adds", async () => {
    await t.open("sites/cartorio"); await p.see("Governo e Justiça"); const allowed = async () => (await t.config()).dns.policies[0].allowed_domains, start = await allowed();
    must(await p.eval(() => ![...document.querySelectorAll("main .switch")].some((x) => /org\.br$/.test(x.getAttribute("aria-label")))), "a strict-only group can be switched on");
    await p.click("Liberar Governo e Justiça"); await p.see("obrigatório para o trabalho"); await p.click("Cancelar", "dialog"); await p.until(() => !document.querySelector("dialog")); must(await p.eval(() => !document.querySelector(".changebar") && document.querySelector('[aria-label="Liberar Governo e Justiça"]').checked), "cancel changed it");
    await p.click("Liberar Governo e Justiça"); await p.click("Deixar de liberar", "dialog"); await p.see("aguardando"); await apply(); must(!(await allowed()).includes("gov.br"), "still allowed");
    await t.open("sites/cartorio"); await p.click("Restaurar perfil"); await p.click("Restaurar", "dialog"); await p.see("aguardando"); await apply();
    const end = await allowed(), c = await t.config(); must(start.every((d) => end.includes(d)) && end.includes("correios.com.br") && !end.includes("org.br") && !end.includes("arpensp.org.br"), end.join()); must(c.firewall.rules[0].id === "sem_quic" && c.firewall.rules[0].interfaces.join() === "lan" && c.dns.force_dns, "blocks not restored");
  });
  await t.test("restricted mode: broad groups only there, and they leave with it", async () => {
    const pol = async (id) => (await t.config()).dns.policies.find((x) => x.id === id);
    await t.open("sites"); await p.click("Bloquear tudo, menos o liberado"); await p.see("Depois da troca"); await p.click("Trocar o modo", "dialog"); await p.see("aguardando"); await p.see("fica bloqueado");
    await p.eval(() => { location.hash = "/sites/cartorio"; }); await p.see("Todo o .org.br"); await p.click("Liberar Todo o .org.br"); await p.until(() => document.querySelector('[aria-label="Liberar Todo o .org.br"]').checked); await apply();
    let d = await pol("default"); must(d.default_action === "deny" && d.allowed_domains.includes("org.br") && d.only_resolved, JSON.stringify(d));
    await t.open("sites"); await p.click("Liberar tudo, menos o bloqueado"); await p.click("Trocar o modo", "dialog"); await p.see("aguardando"); await apply(); d = await pol("default"); must(d.default_action === "allow" && !d.allowed_domains.includes("org.br") && d.allowed_domains.includes("gov.br"), "broad domains stayed: " + d.allowed_domains);
    await t.open("sites/politicas"); await p.click("Editar Recepção"); await p.click("Liberar tudo, menos o bloqueado", "dialog"); await p.click("Salvar", "dialog"); await p.see("aguardando"); await apply(); d = await pol("recepcao"); must(d.default_action === "allow" && !d.allowed_domains.includes("org.br") && d.allowed_domains.includes("jus.br"), "form: " + d.allowed_domains);
    await t.open("sites"); await p.fill("Domínios de perigo: domínio", "golpe.gov.br"); await p.key("Enter"); await p.see("golpe.gov.br"); await apply(); must((await t.config()).dns.danger_domains.includes("golpe.gov.br"), "danger");
    await t.open("sites/politicas"); await p.click("Nova política"); await p.fill("Nome", "Balcão"); await p.fill("Computadores", "192.168.0.90"); await p.click("Salvar", "dialog"); await p.see("Balcão"); await p.click("Descartar"); await p.click("Descartar", "dialog");
  });
  await t.test("1:1 NAT: the shortcut allows only the ports given, to the internal address", async () => {
    await t.open("nat"); await p.click("Liberar entrada"); await p.click("Criar regra", "dialog"); must(await p.eval(() => !!document.querySelector("dialog")), "accepted without ports");
    await p.fill("Portas", "443"); await p.click("Criar regra", "dialog"); await p.see("Liberada por regra"); await apply(); const r = (await t.config()).firewall.rules[0]; must(r.action === "allow" && r.destination.addresses[0].startsWith("192.168.0.10") && r.destination.ports.join() === "443" && r.interfaces.join() === "wan1", JSON.stringify(r)); await p.see("Liberada por regra");
  });
  await t.test("downloaded lists: a failure says the good copy stays, and updating follows to the end", async () => {
    await t.open("grupos"); await p.see("8.421 faixas"); await p.see("Continua valendo a última cópia boa"); await p.click("Atualizar Endereços de abuso agora"); await p.see("atualizando agora"); await p.until(() => !document.body.innerText.includes("atualizando agora") && !document.body.innerText.includes("falhou"));
  });
  await t.test("outbound NAT: in automatic mode the list is for interfaces that are not WAN", async () => {
    const { config, revision } = await (await fetch(t.base + "/api/config")).json(), before = structuredClone(config);
    config.packages = ["wireguard"]; config.vpn.wireguard = [{ id: "matriz", description: "VPN da matriz", private_key: "A".repeat(43) + "=", address: "10.99.0.1/24" }]; config.firewall.outbound = [{ id: "velha", interface: "wan1", description: "Regra do modo manual" }];
    await t.post("/api/config/apply", { base_revision: revision, config }); await t.post("/api/config/confirm");
    await t.open("nat"); await p.see("valem só as regras de IPv6, de VPN"); await p.see("sem efeito no modo automático"); await p.eval(() => [...document.querySelectorAll("section.panel")].find((x) => x.querySelector("h2")?.textContent === "NAT de saída").querySelector("header button").click()); await p.see("Novo NAT de saída");
    const opts = await p.eval(() => [...document.querySelector("dialog select").options].map((o) => o.text)); must(opts[0] === "VPN da matriz" && !opts.includes("Fibra principal") && opts.includes("Rede do cartório"), opts.join());
    await p.fill("Sair com o IP", "10.99.0.1"); await p.click("Salvar", "dialog"); await p.see("aguardando"); await apply(); const r = (await t.config()).firewall.outbound; must(r.some((x) => x.interface === "vpn_matriz" && x.to === "10.99.0.1"), JSON.stringify(r));
    await t.post("/api/config/apply", { base_revision: (await (await fetch(t.base + "/api/config")).json()).revision, config: before }); await t.post("/api/config/confirm");
  });
  await t.test("a change that would cut off this computer: going back is the default, and it can go on", async () => {
    const rev = async () => { const r = await (await fetch(t.base + "/api/config")).json(); return [r.revision, !!r.pending]; };
    const back = async (label, how) => { await p.see("Este computador perderia o acesso"); await p.see("ficaria bloqueado"); must(await p.eval((l) => document.activeElement.textContent.trim() === l && document.activeElement.classList.contains("primary"), label), "going back is not in focus"); await p.size(390, 844); const out = await p.eval(() => { const d = [...document.querySelectorAll("dialog")].at(-1), r = d.getBoundingClientRect(); return [...d.querySelectorAll("button, p")].some((e) => e.getBoundingClientRect().right > r.right); }); await p.size(1440, 900); must(!out, "the question is cut on a phone"); if (how) await p.key(how); else await p.click(label, "dialog"); await p.until(() => !document.body.innerText.includes("Este computador perderia o acesso")); };
    const go = async () => { await p.see("Este computador perderia o acesso"); await p.click("Continuar mesmo assim", "dialog"); };
    const keep = async () => { await p.see("em teste"); await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar")); };
    const [start] = await rev(); await t.post("/mock", { lockout: true });
    await t.open("sistema"); await p.fill("Nome do cartório", "Outro nome"); await p.click("Guardar alteração"); await p.click("Revisar e aplicar"); await p.click("Aplicar agora", "dialog"); await back("Voltar sem aplicar", "Enter");
    must((await rev())[0] === start && await p.eval(() => document.body.innerText.includes("Revisar alterações")), "applied, or the review closed"); await p.click("Aplicar agora", "dialog"); await go(); await p.see("em teste");
    await p.click("Desfazer agora"); await back("Voltar sem desfazer"); must((await rev())[1], "undone"); await p.click("Desfazer agora"); await go(); await p.until(() => !document.querySelector(".changebar")); must((await rev()).join() === `${start},false`, "not undone");
    await t.open("sistema/revisoes"); await p.see("Comparar"); await p.eval(() => [...document.querySelectorAll("main button")].filter((b) => b.textContent.includes("Comparar")).at(-1).click()); await p.click("Voltar a esta revisão", "dialog"); await back("Voltar sem aplicar", "Escape"); must((await rev())[0] === start, "restored"); await p.click("Voltar a esta revisão", "dialog"); await go(); await keep();
    await t.open("sistema/backup"); await p.eval(() => { const d = new DataTransfer(); d.items.add(new File(["ARGOS1" + [..."senha-do-backup"].reverse().join("")], "a.backup")); document.getElementById("bkfile").files = d.files; const f = document.getElementById("bkfile").form.querySelector("input[type=password]"); f.value = "senha-do-backup"; f.dispatchEvent(new Event("input", { bubbles: true })); });
    const n = (await rev())[0]; await p.click("Restaurar", "main"); await p.click("Restaurar", "dialog"); await back("Voltar sem aplicar"); must((await rev())[0] === n, "backup restored"); await p.click("Restaurar", "main"); await p.click("Restaurar", "dialog"); await go(); await keep(); must((await rev())[0] === n + 1, "backup not restored");
    await t.post("/mock", { lockout: false });
  });
  await t.test("backup of another computer: asks for each card, refuses one card twice, then restores", async () => {
    const rev = async () => { const r = await (await fetch(t.base + "/api/config")).json(); return [r.revision, !!r.pending]; };
    await t.open("sistema/backup"); const start = (await rev())[0];
    await p.eval(() => { const d = new DataTransfer(); d.items.add(new File(["OUTRO1" + [..."senha-do-backup"].reverse().join("")], "b.backup")); document.getElementById("bkfile").files = d.files; const f = document.getElementById("bkfile").form.querySelector("input[type=password]"); f.value = "senha-do-backup"; f.dispatchEvent(new Event("input", { bubbles: true })); });
    const pick = (n, v) => p.eval((i, x) => { const s = document.querySelectorAll("main form select")[i]; s.value = x; s.dispatchEvent(new Event("change", { bubbles: true })); }, n, v), first = () => p.eval(() => document.querySelector("main form select").options[2].value);
    await p.click("Restaurar", "main"); await p.click("Restaurar", "dialog"); await p.see("Ligue as placas"); await p.see("LAN (era igb1)"); must((await rev())[0] === start, "restored without the cards");
    await pick(0, await first()); await pick(1, await first()); await p.click("Restaurar com estas placas"); await p.see("Esta placa já foi escolhida"); must((await rev())[0] === start, "one card twice");
    await pick(1, "-"); await p.click("Restaurar com estas placas"); await p.see("em teste"); must((await rev())[0] === start + 1, "not restored"); await p.click("Está funcionando, manter"); await p.until(() => !document.querySelector(".changebar"));
  });
  await t.test("automatic IPv6: off by default, WAN first, then its gateway and a part of the prefix inside", async () => {
    const pick = (label, value) => p.eval((l, v) => { const s = document.getElementById([...document.querySelectorAll("dialog label")].find((e) => e.textContent.trim() === l).htmlFor); s.value = v; s.dispatchEvent(new Event("change", { bubbles: true })); }, label, value);
    const go = (r) => p.eval((r) => { location.hash = "/" + r; }, r), close = () => p.until(() => !document.querySelector("dialog")), before = await t.config(); must(before.interfaces.every((i) => i.ipv6 === "none" && !i.ipv6_from), "on by default");
    await t.open("rede"); await p.click("Editar Rede do cartório"); await p.see("ligue antes o IPv6 automático na porta de internet"); await p.click("Cancelar", "dialog"); await close();
    await p.click("Editar Link reserva"); await p.click("Automático", "dialog fieldset:has(input[value=auto])"); await p.click("Salvar", "dialog"); await close(); await p.see("Falta o link");
    await p.click("Editar Rede do cartório"); await pick("IPv6 para os computadores", "wan2"); await p.see("inclusive os liberados do filtro"); await p.click("Salvar", "dialog"); await close(); await p.see("IPv6 de Link reserva");
    await go("links"); await p.click("Novo link"); await p.fill("Nome", "IPv6 da reserva"); await p.click("IPv6 automático", "dialog"); await p.fill("IP usado para testar o link", "9.9.9.9"); await p.click("Salvar", "dialog"); await p.see("Ligue antes o IPv6 automático desta porta"); await pick("Porta de rede", "wan2"); await p.click("Salvar", "dialog"); await p.see("Use um endereço IPv6"); await p.fill("IP usado para testar o link", "2620:fe::fe"); await p.click("Salvar", "dialog"); await close(); await p.see("gateway IPv6 automático");
    await go("rede"); await p.see("IPv6 de Link reserva"); must(await p.eval(() => !document.body.innerText.includes("Falta o link")), "still asks for the gateway"); await p.click("Editar Link reserva"); await p.click("Desligado", "dialog fieldset:has(input[value=auto])"); await p.click("Salvar", "dialog"); await p.see("Em uso. Tire antes"); await p.click("Cancelar", "dialog"); await close();
    const warned = () => p.eval(() => [...document.querySelectorAll("dialog .note")].some((e) => e.checkVisibility() && e.textContent.includes("continua saindo pelo link padrão"))), rule = async () => { await p.click("Nova regra"); await p.click("Mais opções", "dialog"); };
    await go("regras"); await rule(); must(!(await warned()), "warned without a gateway"); await pick("Usar sempre o link", "gw2"); must(await warned(), "no IPv6 warning"); await pick("Usar sempre o link", await p.eval(() => [...document.querySelectorAll("dialog option")].find((o) => o.textContent === "IPv6 da reserva").value)); must(!(await warned()), "warned on the IPv6 gateway"); await p.click("Cancelar", "dialog"); await close(); await apply();
    const c = await t.config(), i = (id) => c.interfaces.find((x) => x.id === id), g = c.gateways.at(-1); must(i("wan2").ipv6 === "auto" && i("lan").ipv6_from === "wan2" && i("lan").ipv6_subnet === 0 && !i("lan").ipv6_ra && i("wan1").ipv6 === "none" && g.address === "ra" && g.interface === "wan2" && c.gateways[0].address === "203.0.113.1", JSON.stringify([c.interfaces, g]));
    await t.post("/api/config/apply", { base_revision: (await (await fetch(t.base + "/api/config")).json()).revision, config: before }); await t.post("/api/config/confirm");
    await t.open("regras"); await rule(); await pick("Usar sempre o link", "gw2"); must(!(await warned()), "warned without automatic IPv6");
  });
  await t.test("recursive DNS warns about port 53", async () => {
    const warned = () => p.eval(() => [...document.querySelectorAll("main .note")].some((e) => e.checkVisibility() && e.textContent.includes("porta 53 TCP")));
    await t.open("sites/servidor"); await p.see("Direto na raiz"); must(!(await warned()), "warned in the default mode"); await p.click("Direto na raiz", "main"); must(await warned(), "no warning");
  });
  await t.test("an alias in use cannot vanish, and the server's reason is shown", async () => {
    await t.open("grupos"); await p.click("Remover Impressoras"); await p.click("Remover", "dialog"); await p.see("não é válida"); await p.see("impressoras"); must(!(await p.eval(() => !!document.querySelector(".changebar"))), "draft changed");
  });
  await t.test("text from the network is never markup", async () => {
    await t.open("regras"); await p.click("Nova regra"); await p.fill("Descrição", "<img src=x onerror=alert(1)>"); await p.click("Salvar", "dialog"); await p.see("<img src=x"); must(!(await p.eval(() => document.querySelector("main img"))), "injected"); await p.click("Descartar"); await p.click("Descartar", "dialog");
  });
  await t.test("users: an empty password is refused, a short one travels as password", async () => {
    await t.open("sistema/usuarios"); await p.click("Novo usuário"); await p.fill("Usuário", "Maria"); await p.click("Salvar", "dialog"); await p.see("Preencha este campo");
    await p.fill("Senha", "abc"); await p.fill("Repita a senha", "abc"); await p.click("Salvar", "dialog"); await p.see("maria"); await apply(); let c = await t.config(); must(c.system.users.some((u) => u.username === "maria") && c.system.users.every((u) => !u.site_reports), "no user, or reports given by default");
    await t.open("sistema/usuarios"); await p.click("Editar maria"); await p.click("Ver o relatório de sites por pessoa", "dialog"); await p.click("Salvar", "dialog"); await p.see("Vê sites por pessoa"); await apply(); c = await t.config(); must(c.system.users.filter((u) => u.site_reports).map((u) => u.username).join() === "maria", "reports");
  });
  await t.test("F03 pairing code, and the switchover", async () => {
    await t.post("/mock", { peer_down: true }); await t.open("ha"); await p.see("Sem contato"); await p.click("Adicionar segundo firewall"); await p.see("7KQ2-M9XD-4TPA"); await p.key("Escape"); await t.post("/mock", { peer_down: false });
    await p.see("Sincronizados"); await p.click("Passar para o reserva"); await p.click("Passar o comando", "dialog"); await p.see("Voltar a disputar"); await t.open("regras"); must(await p.eval(() => !document.body.innerText.includes("Nova regra")), "editable on the backup"); await t.post("/mock", { ha_role: "master" });
  });
  await t.test("F05 a dead link shows on the dashboard and on Links", async () => { await t.post("/mock", { gw1: false }); await t.open("painel"); await p.see("Fibra principal está fora do ar"); await t.open("links"); await p.see("Fora do ar"); await t.post("/mock", { gw1: true }); });
  await t.test("backup restore refuses a wrong password; tools answer", async () => { await t.open("sistema/ferramentas"); await p.fill("IP ou nome", "8.8.8.8"); await p.key("Enter"); await p.see("0% packet loss"); must((await t.post("/api/backup/restore", { file: "ARGOS1x", passphrase: "y" })).error, "accepted"); });
  await t.test("update: every step is named, a failed version is not offered again", async () => {
    await t.open("sistema/atualizacao"); await p.click("Procurar atualização"); await p.see("Versão 0.2.0 disponível"); await p.click("Atualizar agora"); await p.click("Atualizar", "dialog"); await p.see("Preparando a atualização"); const none = () => p.eval(() => ![...document.querySelectorAll("main button")].some((b) => b.textContent.includes("Atualizar agora"))); must(await none(), "button during the update");
    for (const [state, text] of [["waiting_peer", "A versão 0.2.0 está pronta e espera o outro firewall voltar"], ["peer", "Atualizando o outro firewall"], ["handover", "Passando o comando"], ["installing", "Instalando neste firewall"], ["undoing", "Voltando à versão anterior"]]) { await t.post("/mock", { update_state: state }); await p.see(text); must(await none(), "button in " + state); }
    await t.post("/mock", { update_state: "idle", rejected: true, update_error: "A versão 0.2.0 não respondeu a tempo." }); await p.see("não funcionou neste firewall"); await p.see("não respondeu a tempo"); must(await none(), "a rejected version is offered");
    await t.post("/mock", { update_state: "installing", rejected: false, update_error: null }); await t.open("sistema/atualizacao"); await p.see("Instalando neste firewall"); await t.post("/mock", { current: "0.2.0", update_state: "idle" }); await p.see("O ARGOS está atualizado");
  });
  await t.test("settings keep every field they do not show", async () => {
    const a = await t.config(); for (const [route, button] of [["sites/servidor"], ["sistema"], ["ha"], ["sistema/atualizacao"]]) { await t.open(route); await p.click("Guardar alteração"); await t.sleep(250); must(!(await p.eval(() => !!document.querySelector(".changebar"))), route + " changed something without an edit"); } void a;
  });
  await t.test("keyboard: skip link, dialog returns focus, chart arrows, Esc", async () => {
    await t.open("regras"); await p.key("Tab"); must(await p.eval(() => document.activeElement.className === "skip"), "skip link is not first");
    await p.eval(() => { [...document.querySelectorAll("main button")].find((b) => b.textContent.includes("Nova regra")).focus(); }); await p.key("Enter"); await p.until(() => !!document.querySelector("dialog[open]")); must(await p.eval(() => document.querySelector("dialog").contains(document.activeElement)), "focus not in dialog"); await p.key("Escape"); await p.until(() => !document.querySelector("dialog")); must(await p.eval(() => document.activeElement.textContent.includes("Nova regra")), "focus not returned");
    await t.open("links"); await p.until(() => !!document.querySelector(".chart svg")); await p.eval(() => document.querySelector(".chart svg").focus()); await p.key("ArrowLeft"); must(await p.eval(() => !document.querySelector(".chart .tip").hidden), "no reading from the keyboard");
  });
  await t.test("phone: the menu opens, navigates and closes", async () => { await p.size(390, 844); await t.open("painel"); await p.click("Abrir menu"); await p.click("Métricas", "dialog"); await p.until(() => location.hash === "#/metricas" && !document.querySelector("dialog")); await p.size(1440, 900); });
  await t.test("the session ending leads to sign in", async () => { await t.open("regras"); await t.post("/api/logout"); await p.see("Entrar no ARGOS"); });
  await t.test("first run: wizard for a pair", async () => {
    await t.post("/mock/reset", { setup: true }); await p.goto("about:blank"); await p.goto(t.base + "/"); await p.see("Primeiro acesso"); await p.fill("Código de instalação", "ARGOS-DEMO-TOKEN"); await p.fill("Usuário administrador", "admin"); await p.fill("Senha", "argos-demo-1"); await p.fill("Repita a senha", "argos-demo-1"); await p.click("Continuar");
    await p.see("O cartório e a rede interna"); await p.fill("Nome do cartório", "2º Ofício de Teste"); await p.eval(() => { const s = [...document.querySelectorAll("select")].find((x) => x.querySelector('option[value="SP"]')); s.value = "SP"; s.dispatchEvent(new Event("change", { bubbles: true })); const c = [...document.querySelectorAll("select")].find((x) => [...x.options].some((o) => o.text === "Classe 2")); c.selectedIndex = 2; c.dispatchEvent(new Event("change", { bubbles: true })); }); await p.fill("IP que os computadores usam como gateway", "10.0.5.1/24"); await p.click("Distribuir IPs automaticamente (DHCP)"); await p.click("Continuar");
    await p.see("Links de internet"); await p.click("PPPoE"); await p.fill("Usuário PPPoE", "cliente@operadora"); await p.fill("Senha PPPoE", "segredo-1"); await p.click("Continuar"); await p.see("Computadores sem filtro"); await p.fill("Computadores sem filtro (opcional)", "10.0.5.10"); await p.click("Continuar"); await p.see("Um ou dois firewalls"); must((await field("IP deste firewall na rede interna")) === "10.0.5.2/24", "node address not derived"); await p.click("Continuar"); await p.see("respostas são válidas"); await p.click("Concluir instalação"); await p.see("Tudo em ordem");
    const a = (await t.post("/mock", {})).answered, want = { site_name: "2º Ofício de Teste", node: "a", lan: { device: "eth2", address: "10.0.5.2/24" }, sync: { device: "eth3", address: "172.31.255.1/30" }, dhcp: { enabled: true, start: "10.0.5.100", end: "10.0.5.200" } };
    for (const k in want) must(JSON.stringify(a[k]) === JSON.stringify(want[k]), `${k}: ${JSON.stringify(a[k])}`); must(a.ha.lan_vip === "10.0.5.1/24" && a.ha.peer_lan === "10.0.5.3/24" && a.wans.length === 2 && a.wans[0].mode === "pppoe" && a.wans[0].pppoe_user === "cliente@operadora" && !("gateway" in a.wans[0]) && a.wans[1].mode === "dhcp" && a.state === "SP" && a.class === 2 && a.filter.mode === "deny" && a.filter.exempt.join() === "10.0.5.10", JSON.stringify(a));
  });
  await t.test("first run: the second node signs in with the first one's users", async () => {
    await t.post("/mock/reset", { setup: true }); await p.goto("about:blank"); await p.goto(t.base + "/"); await p.see("Primeiro acesso"); await p.fill("Código de instalação", "ARGOS-DEMO-TOKEN"); await p.click("o segundo, para fazer par"); await p.click("Continuar");
    await p.see("Entrar no par"); await p.fill("IP do primeiro firewall na porta SYNC", "172.31.255.1"); await p.fill("Código de pareamento", "7KQ2-M9XD-4TPA"); await p.click("Continuar"); await p.see("Conferir e concluir"); await p.click("Concluir instalação"); await p.see("Entre com um usuário do primeiro firewall");
    const a = (await t.post("/mock", {})).answered; must(a.node === "b" && a.pair.address === "172.31.255.1" && a.pair.token === "7KQ2-M9XD-4TPA", JSON.stringify(a));
    await p.fill("Usuário", "admin"); await p.fill("Senha", "argos-demo-1"); await p.key("Enter"); await p.see("Tudo em ordem");
  });
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
