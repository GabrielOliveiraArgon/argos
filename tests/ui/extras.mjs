// The extra parts (devices, packages, bandwidth, guests, services, intrusions, VPN), end to end: node extras.mjs PORT
import { run } from "./harness.mjs";
await run("extras", Number(process.argv[2] || 8106), async (p, t) => {
  await p.size(1440, 900);
  const gone = () => p.until(() => !document.querySelector("dialog")), clean = () => p.until(() => !document.querySelector(".changebar"));
  const apply = async () => { await p.click("Revisar e aplicar"); await p.see("Revisar alterações"); await p.click("Aplicar agora", "dialog"); await p.see("em teste"); await p.click("Está funcionando, manter"); await clean(); };
  const must = (v, msg) => { if (!v) throw new Error(msg); }, seen = (text) => p.eval((x) => document.body.innerText.includes(x), text);
  const start = async () => { await t.post("/mock/reset", {}); await t.login(); };

  await t.test("devices: register a new one, block it, move its group", async () => {
    await start(); await t.open("aparelhos"); await p.see("Aparelhos sem cadastro"); await p.click("Cadastrar", "table:last-of-type"); await p.fill("Nome", "Tablet da sala"); await p.click("Salvar", "dialog"); await gone(); await apply();
    let c = await t.config(), d = c.devices.known.find((x) => x.name === "Tablet da sala"); must(d?.macs.length === 1 && !d.blocked, JSON.stringify(d));
    await p.click("Bloquear Tablet da sala"); await p.see("aguardando"); await apply(); c = await t.config(); must(c.devices.known.find((x) => x.id === d.id).blocked, "not blocked");
    await t.open("aparelhos/ver/balcao1"); await p.click("Mudar de grupo"); await p.see("Grupo de sites"); await p.eval(() => { const s = document.querySelector("dialog select"); s.value = [...s.options].find((o) => o.value !== "default").value; s.dispatchEvent(new Event("change", { bubbles: true })); }); await p.click("Salvar", "dialog"); await gone(); await apply();
    c = await t.config(); const mac = c.devices.known.find((x) => x.id === "balcao1").macs[0], ip = c.dhcp.flatMap((s) => s.reservations).find((r) => r.mac === mac)?.address; must(ip && c.dns.policies.filter((x) => x.clients.includes(ip)).length === 1, "address not reserved, or in several groups");
  });
  await t.test("devices: pause works at once and can be undone", async () => {
    await start(); await t.open("aparelhos"); await p.click("Pausar Balcão 1"); await p.click("Pausar agora", "dialog"); await gone(); await p.click("Tirar Balcão 1 da pausa"); await p.see("A internet voltou"); must(!(await p.eval(() => !!document.querySelector(".changebar"))), "it became a draft");
  });
  await t.test("site report: only after the staff was told, and with a reason", async () => {
    await start(); await t.open("aparelhos/opcoes"); await p.click("Ligar relatório"); await p.click("Ligar", "dialog"); await t.sleep(200); must(await p.eval(() => !!document.querySelector("dialog")), "turned on without the confirmation");
    await p.click("O cartório já avisou a equipe", "dialog"); await p.click("Ligar", "dialog"); await gone(); await apply(); const c = await t.config(); must(c.devices.site_reports, "not on");
    await t.open("aparelhos/pessoas"); await p.see("Ana Souza"); must(!(await p.eval(() => !!document.querySelector('[aria-label^="Relatório de sites de"]'))), "shown to a user without the permission");
    c.system.users.find((u) => u.username === "admin").site_reports = true; const { revision } = await (await fetch(t.base + "/api/config")).json(); await t.post("/api/config/apply", { base_revision: revision, config: c }); await t.post("/api/config/confirm"); await t.open("aparelhos/pessoas");
    await p.click("Relatório de sites de Ana Souza"); await p.fill("Motivo da consulta", "abc"); await p.click("Abrir relatório", "dialog"); await p.see("pelo menos 5"); await p.fill("Motivo da consulta", "Apuração da direção"); await p.click("Abrir relatório", "dialog"); await p.see("Motivo: Apuração da direção"); must((await t.post("/mock", {})).reason === "Apuração da direção", "reason not sent");
  });
  await t.test("packages: install and remove, never over a draft", async () => {
    await start(); await t.open("pacotes"); await p.click("Instalar SNMP"); await p.see("Instalação em andamento"); await p.see("SNMP: instalado"); must((await t.config()).packages.includes("snmp"), "not installed");
    await p.click("Remover SNMP"); await p.click("Remover", "dialog"); await p.see("SNMP: removido"); must(!(await t.config()).packages.includes("snmp"), "not removed");
    await p.eval(() => { location.hash = "/banda"; }); await p.click("Novo limite"); await p.fill("IPs ou redes", "192.168.0.9"); await p.fill("Baixar até (Mbit/s)", "2.5"); await p.fill("Enviar até (Mbit/s)", "1"); await p.click("Salvar", "dialog"); await p.see("aguardando");
    await p.eval(() => { location.hash = "/pacotes"; }); await p.click("Instalar SNMP"); await p.see("Aplique ou descarte antes"); await apply(); const l = (await t.config()).qos.limits.at(-1); must(l.download_kbit === 2500 && l.upload_kbit === 1000, JSON.stringify(l));
  });
  await t.test("bandwidth: a link's speed can be edited and removed", async () => {
    await start(); await t.open("banda"); await p.click("Editar Fibra principal"); await p.fill("Baixar (Mbit/s)", "475"); await p.click("Salvar", "dialog"); await gone(); await apply(); must((await t.config()).qos.links[0].download_kbit === 475000, "not saved"); await p.click("Remover Fibra principal"); await p.see("aguardando"); await apply(); must(!(await t.config()).qos.links.length, "not removed");
  });
  await t.test("guests: one step makes network, addresses and rules, away from the office", async () => {
    await start(); await t.open("portal"); await p.click("Criar rede de visitantes"); await p.see("Por onde os visitantes entram"); await p.click("Uma VLAN na placa da rede", "dialog"); await p.see("O switch e o Wi-Fi também precisam"); await p.fill("Rede dos visitantes", "192.168.0.0/24"); await p.click("Criar rede", "dialog"); await p.see("Esta rede já está em uso"); await p.fill("Rede dos visitantes", "10.77.0.0/24"); await p.click("Digita um código", "dialog"); await p.click("Criar rede", "dialog"); await gone(); await apply();
    const c = await t.config(), i = c.interfaces.find((x) => x.description === "Visitantes"), rules = c.firewall.rules.filter((r) => r.interfaces.includes(i.id)), lan = c.interfaces.find((x) => x.role === "lan").id;
    must(i.vlan_parent && i.role === "opt" && c.portal.interfaces.join() === i.id && c.portal.method === "voucher", JSON.stringify(i)); must(c.dhcp.some((d) => d.interface === i.id && d.range_start === "10.77.0.50"), "no DHCP");
    must(rules[0].action === "drop" && rules[0].out_interfaces.includes(lan) && rules[1].action === "allow" && rules[1].out_interfaces.every((w) => c.interfaces.find((x) => x.id === w).role === "wan"), JSON.stringify(rules)); if (c.ha.enabled) must(i.addresses.a && i.addresses.b && c.ha.virtual_ips.some((v) => v.interface === i.id && v.address === "10.77.0.1/24"), "no shared address");
    await p.click("Criar códigos"); await p.fill("Quantos", "3"); await p.click("Criar", "dialog"); await p.see("3 códigos criados"); await p.eval(() => { window.print = () => { window.printed = document.querySelectorAll(".print code").length; }; }); await p.click("Imprimir", "dialog"); must((await p.eval(() => window.printed)) === 3, "nothing to print"); await p.eval(() => dispatchEvent(new Event("afterprint"))); must(!(await p.eval(() => !!document.querySelector(".print"))), "print copy left behind");
    await p.click("Desconectar 10.99.0.51"); await p.click("Desconectar", "dialog"); await p.see("Nenhum visitante agora");
  });
  await t.test("daily copy: asks for the password beside the switch", async () => {
    await start(); await t.open("servicos/copia"); await p.see("Sem ela a cópia não abre"); await p.fill("Senha da cópia", "curta"); await p.click("Guardar alteração"); await p.see("pelo menos 12"); await p.fill("Senha da cópia", "uma-senha-bem-longa"); await p.fill("Repita a senha", "outra-coisa-aqui"); await p.click("Guardar alteração"); await p.see("não são iguais"); await p.fill("Repita a senha", "uma-senha-bem-longa"); await p.click("Guardar alteração"); await p.see("aguardando"); await apply();
    const s = (await t.config()).services; must(s.auto_backup && s.auto_backup_passphrase && !("again" in s), JSON.stringify(s));
  });
  await t.test("services: Nagios and dynamic DNS", async () => {
    await start(); await t.open("servicos/monitoramento"); await p.fill("IP dos servidores Nagios", "192.168.0.51"); await p.click("Guardar alteração"); await p.see("aguardando"); await apply(); must((await t.config()).services.nrpe_clients.join() === "192.168.0.51/32" || (await t.config()).services.nrpe_clients.join() === "192.168.0.51", "not saved");
    await t.open("servicos/ddns"); await p.click("Novo nome"); await p.fill("Nome completo", "outro.ddns.example"); await p.fill("Usuário", "cartorio"); await p.fill("Senha ou token", "abc123"); await p.click("Salvar", "dialog"); await gone(); await apply(); const d = (await t.config()).services.ddns.at(-1); must(d.provider === "dyndns2" && d.server === "members.ddns.com.br", JSON.stringify(d));
    await p.click("Atualizar cartorio.ddns.example agora"); await p.see("Nome atualizado");
  });
  await t.test("services: open UPnP ports, routing neighbours and the Wi-Fi certificate", async () => {
    await start(); const c = await t.config(); c.packages.push("upnp", "frr", "radius"); const { revision } = await (await fetch(t.base + "/api/config")).json(); await t.post("/api/config/apply", { base_revision: revision, config: c }); await t.post("/api/config/confirm");
    await t.open("servicos/rede"); await p.see("50122 UDP"); await t.open("servicos/rotas"); await p.see("AS 65010, 4 redes recebidas"); await p.see("10.0.0.2, em eth2"); await t.open("servicos/radius"); await p.see("Baixar certificado");
  });
  await t.test("intrusions: a false alarm is ignored; a stopped service stands out", async () => {
    await start(); await t.open("ids"); await p.click("Ignorar a regra 2010935"); await p.see("aguardando"); await apply(); must((await t.config()).ids.disabled_sids.join() === "2010935", "not ignored");
    await t.post("/mock", { ids: "down" }); await t.open("ids"); await p.see("A detecção de invasões parou"); await t.post("/mock", { ids: "on" }); await p.click("Avisar e bloquear"); await p.see("Use primeiro");
  });
  await t.test("WireGuard: a tunnel and a person, then the code to scan", async () => {
    await start(); await t.open("vpn"); await p.click("Novo acesso"); await p.fill("Nome", "Celular da Carla"); await p.click("Salvar", "dialog"); await gone(); must(await p.eval(() => document.querySelector('[aria-label^="Aplique antes de baixar"]').disabled), "a file for an access that is not in force"); await apply();
    const w = (await t.config()).vpn.wireguard[0]; must(w.peers.length === 3 && w.peers[2].address === "10.99.0.4", JSON.stringify(w.peers.map((x) => x.address))); await p.click("Baixar o acesso de Celular da Carla"); await p.until(() => document.querySelector("img.qr")?.naturalWidth > 0); must(await p.eval(() => !!document.querySelector("dialog a[download]")), "no file");
    await p.click("Fechar", "dialog"); await gone(); await p.click("Remover Acesso de casa"); await p.click("Remover", "dialog"); await p.click("Nova VPN"); await p.fill("Nome", "Casa"); await p.fill("Endereço do cartório na internet", "vpn.example.org"); await p.click("Salvar", "dialog"); await gone(); await apply();
    const c = await t.config(), n = c.vpn.wireguard; must(n.length === 1 && n[0].client_networks.includes("192.168.0.0/24") && c.firewall.rules.some((r) => r.interfaces.join() === "vpn_" + n[0].id), JSON.stringify(n));
  });
  await t.test("OpenVPN server: an access can be cancelled", async () => {
    await start(); await t.open("vpn/openvpn"); await p.click("Novo servidor"); await p.fill("Nome", "Antigo"); await p.fill("Endereço do cartório na internet", "vpn.example.org"); await p.click("Salvar", "dialog"); await gone(); await p.click("Novo acesso"); await p.fill("Nome", "Notebook"); await p.click("Salvar", "dialog"); await gone(); must((await t.post("/mock", {})).client.ca_key, "the authority of a draft server was not sent"); await apply();
    await p.click("Cancelar o acesso de Notebook"); await p.click("Cancelar acesso", "dialog"); await p.see("aguardando"); await apply(); must((await t.config()).vpn.openvpn[0].clients[0].revoked, "not revoked");
  });
  await t.test("import a .ovpn: refused, summary, login, applied with confirmation", async () => {
    await start(); await t.open("vpn/conexoes"); await p.click("Importar arquivo .ovpn"); await p.until(() => document.querySelector("dialog input[type=file]")?.checkVisibility());
    await p.eval(() => { const f = document.querySelector("dialog input[type=file]"), d = new DataTransfer(); d.items.add(new File(["client\n# from a file"], "x.ovpn")); f.files = d.files; f.dispatchEvent(new Event("change")); }); await p.until(() => document.querySelector("dialog textarea").value.includes("from a file")); await p.fill("Conteúdo do arquivo", "client"); await p.fill("Nome", "Nagios central"); await p.click("Conferir arquivo", "dialog"); await p.see("não diz o endereço do servidor");
    await p.fill("Conteúdo do arquivo", "client\nremote vpn.example.org 1194\nauth-user-pass"); await p.fill("Redes do outro lado", "10.50.1.0/24"); await p.click("Conferir arquivo", "dialog"); await p.see("Ainda não dá para importar"); await p.see("10.60.0.0/24"); must(await p.eval(() => [...document.querySelectorAll("dialog button")].find((b) => b.textContent.includes("Importar e aplicar")).disabled), "could go on without the login"); await p.click("Fechar", "dialog"); await gone();
    await p.click("Importar arquivo .ovpn"); await p.fill("Conteúdo do arquivo", "client\nremote vpn.example.org 1194\nauth-user-pass"); await p.fill("Nome", "Nagios central"); await p.fill("Redes do outro lado", "10.50.1.0/24"); await p.fill("Usuário da VPN", "cartorio"); await p.fill("Senha da VPN", "segredo"); await p.click("Conferir arquivo", "dialog"); await p.click("Importar e aplicar", "dialog"); await p.see("em teste"); await p.click("Está funcionando, manter"); await clean();
    const sent = (await t.post("/mock", {})).import; must(sent.id === "nagioscen" || /^[a-z0-9]{1,10}$/.test(sent.id), sent.id); must(!sent.check && sent.username === "cartorio" && sent.base_revision > 0 && (await t.config()).vpn.openvpn_links.length === 2, JSON.stringify(sent));
  });
  await t.test("the import refuses to run over a draft", async () => {
    await start(); await t.open("vpn/conexoes"); await p.click("Monitoramento ligado"); await p.see("aguardando"); await p.click("Importar arquivo .ovpn"); await p.see("Aplique ou descarte antes"); must(!(await p.eval(() => !!document.querySelector("dialog"))), "opened");
  });
  await t.test("IPsec: tunnel with rules both ways", async () => {
    await start(); await t.open("vpn/ipsec"); await p.click("Novo túnel"); await p.fill("Nome", "Unidade centro"); await p.fill("Endereço do outro lado", "198.51.100.9"); await p.fill("Redes do outro lado", "10.20.0.0/24"); await p.click("Salvar", "dialog"); await gone(); await apply();
    const c = await t.config(), x = c.vpn.ipsec[0], v = "vpn_" + x.id; must(x.psk && c.firewall.rules.filter((r) => r.interfaces.includes(v) || r.out_interfaces.includes(v)).length === 2, JSON.stringify(x));
  });
  await t.test("from pfSense: cards, pair, report, apply with confirmation", async () => {
    await start(); const pick = (text) => p.eval((x) => { const f = document.getElementById("pfxml"), d = new DataTransfer(); d.items.add(new File([x], "config.xml")); f.files = d.files; f.dispatchEvent(new Event("change")); }, text);
    const card = (n, v) => p.eval((n, v) => { const s = document.querySelectorAll("main form select")[n]; s.value = v; s.dispatchEvent(new Event("change", { bubbles: true })); }, n, v);
    await t.open("sistema/pfsense"); await pick("<outro/>"); await p.click("Ler arquivo"); await p.see("não é um backup completo"); await pick("<pfsense></pfsense>"); await p.click("Ler arquivo"); await p.see("FIBRA (era igb0)"); await p.see("só liga se você informar"); must(!(await seen("Ainda não dá")), "complains before the cards were asked for");
    await card(0, "eth0"); await card(1, "eth0"); await card(2, "eth3"); await p.click("Conferir"); await p.see("já foi escolhida em outra linha"); await card(1, "-"); await p.click("Conferir"); await p.see("precisam de uma placa"); await p.see("a VPN presa àquele link"); await card(1, "eth2"); await card(2, "-"); await p.click("Conferir"); await p.see("SYNC: a placa não será usada"); { const d = (await t.post("/mock", {})).import.devices; must(d.igb0 === "eth0" && d.igb1 === "eth2" && d.igb2 === "", JSON.stringify(d)); }
    await card(0, "eth0"); await card(2, "eth3"); await p.click("Conferir"); await p.see("Ficou de fora"); await p.see("Ficou desligada"); await p.see("O painel muda de endereço para 192.168.50.2");
    await p.fill("Endereço do outro firewall em LAN (opcional)", "192.168.50.3/24"); await p.see("Confira de novo"); must(!(await seen("Importar e aplicar")), "an old report can be applied"); await p.click("Conferir"); await p.see("Vai ligar");
    await p.click("Importar e aplicar"); await p.click("Importar e aplicar", "dialog"); await p.see("em teste"); const sent = (await t.post("/mock", {})).import; must(sent.check === false && sent.devices.igb1 === "eth2" && sent.peer.lan === "192.168.50.3/24" && sent.base_revision > 0, JSON.stringify(sent)); await p.see("Configuração importada"); await p.click("Está funcionando, manter"); await clean(); await p.see("Ficou de fora");
  });
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
