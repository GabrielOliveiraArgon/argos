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
  const choose = (label, text) => p.eval((l, x) => { const lb = [...document.querySelectorAll("dialog label")].find((e) => e.checkVisibility() && e.textContent.trim() === l), s = document.getElementById(lb.htmlFor); s.value = [...s.options].find((o) => o.text.startsWith(x)).value; s.dispatchEvent(new Event("change", { bubbles: true })); }, label, text);
  await t.test("rules: a service by name, and any protocol by number", async () => {
    await start(); await t.open("regras"); await p.click("Nova regra"); await choose("Serviço", "HTTPS"); must(!(await p.eval(() => [...document.querySelectorAll("dialog label")].some((l) => l.checkVisibility() && l.textContent === "Protocolo"))), "protocol asked with a known service"); await p.click("Salvar", "dialog"); await gone(); await p.see("Permitir HTTPS");
    await p.click("Permitir HTTPS", "main"); must(await p.eval(() => [...document.querySelectorAll("dialog select")].some((s) => s.value === "https")), "the service is not recognised"); await p.click("Cancelar", "dialog"); await gone();
    await p.click("Nova regra"); await choose("Serviço", "Personalizado"); await p.fill("Portas de destino", "8443"); await p.click("Salvar", "dialog"); await gone(); await p.see("TCP 8443");
    await p.click("Nova regra"); await choose("Serviço", "Personalizado"); await choose("Protocolo", "Outro"); await p.fill("Número do protocolo", "300"); await p.click("Salvar", "dialog"); await p.see("Use um valor de 0 a 255"); await p.fill("Número do protocolo", "99"); await p.click("Salvar", "dialog"); await gone(); await p.see("Protocolo 99");
    await p.click("Nova regra"); await choose("Serviço", "Personalizado"); await choose("Protocolo", "Outro"); await p.fill("Número do protocolo", "6"); await p.fill("Portas de destino", "81"); await p.click("Salvar", "dialog"); await gone(); await p.see("TCP 81");
    await p.click("Bloquear porta"); await choose("Serviço", "AnyDesk"); await p.click("Bloquear", "dialog"); await gone(); await p.see("AnyDesk: 6568, 7070 bloqueada"); await apply();
    const got = (await t.config()).firewall.rules.slice(0, 5).map((r) => `${r.protocol} ${r.destination.ports.join()}`); must(got.join("|") === "tcp 6568,7070|tcp 81|99 |tcp 8443|tcp_udp 443", got.join("|"));
  });
  await t.test("redirect: GRE has no ports", async () => {
    await start(); await t.open("nat"); await p.click("Novo redirecionamento"); await p.click("GRE", "dialog"); await p.fill("Enviar para o IP interno", "192.168.0.30"); await p.click("Salvar", "dialog"); await gone(); await apply();
    const x = (await t.config()).firewall.port_forwards.at(-1); must(x.protocol === "gre" && x.external_port === null, JSON.stringify(x));
  });
  await t.test("one firewall only: the gateway address stays and the warning goes", async () => {
    await start(); await t.post("/mock", { peer_down: true }); await t.open("ha"); await p.click("Usar só este firewall"); await p.click("Usar só este", "dialog"); await gone(); await apply(); const c = await t.config();
    must(!c.ha.enabled && !c.ha.virtual_ips.length && c.interfaces.find((i) => i.id === "lan").addresses.a.join() === "192.168.0.1/24,192.168.0.2/24", JSON.stringify([c.ha, c.interfaces]));
    await t.open("ha"); await p.see("trabalha sozinho"); must(!(await seen("Sem contato")), "still warns"); await t.open("painel"); await p.see("firewall único"); must(!(await seen("não responde")), "the dashboard still warns");
  });
  await t.test("a firewall that began alone becomes the first of a pair", async () => {
    await start(); const send = async (change) => { const { revision, config } = await (await fetch(t.base + "/api/config")).json(); change(config); const r = await t.post("/api/config/apply", { base_revision: revision, config }); must(!r.error, JSON.stringify(r)); await t.post("/api/config/confirm"); };
    await send((c) => { c.ha.enabled = false; c.ha.virtual_ips = []; c.interfaces = c.interfaces.filter((i) => i.role !== "sync"); for (const i of c.interfaces) { delete i.addresses.b; if (i.id === "lan") i.addresses.a = ["192.168.0.1/24"]; } });
    await t.open("ha"); await p.click("Adicionar um segundo firewall"); await p.see("Os computadores continuam usando 192.168.0.1"); await p.fill("IP do segundo firewall em Fibra principal", "198.51.100.3"); await p.click("Ver resumo", "dialog"); await p.see("Precisa ser da mesma rede de 203.0.113.2");
    await p.fill("IP do segundo firewall em Fibra principal", "203.0.113.3"); await p.click("Ver resumo", "dialog"); await p.see("Confira antes de guardar"); await p.click("Voltar", "dialog"); await p.until(() => document.querySelectorAll("dialog").length === 1); await p.click("Ver resumo", "dialog"); await p.see("Confira antes de guardar"); if (process.env.SHOT) await p.shot(process.env.SHOT + "/grow.png");
    await p.click("Guardar", "dialog"); await gone(); await apply(); const c = await t.config(), at = (id) => c.interfaces.find((i) => i.id === id);
    must(c.ha.enabled && c.ha.sync_interface === "sync" && c.ha.virtual_ips.length === 1 && c.ha.virtual_ips[0].address === "192.168.0.1/24" && c.ha.nodes.a.sync_address === "172.31.255.1" && c.ha.nodes.b.sync_address === "172.31.255.2", JSON.stringify(c.ha));
    must(at("sync").device === "eth3" && at("sync").addresses.b[0] === "172.31.255.2/30" && at("lan").addresses.a.join() === "192.168.0.2/24" && at("lan").addresses.b.join() === "192.168.0.3/24" && at("wan1").addresses.a.join() === "203.0.113.2/29" && at("wan1").addresses.b.join() === "203.0.113.3/29", JSON.stringify(c.interfaces));
  });
  const net = (offline) => p.send("Network.emulateNetworkConditions", { offline, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  await t.test("a short loss of contact: screens open and come back by themselves", async () => {
    await start(); await p.send("Network.enable"); await t.open("painel"); await p.see("Tráfego na última hora"); await net(true);
    try { await p.eval(() => { location.hash = "#/rede"; }); await p.see("Rede do cartório"); await p.eval(() => { location.hash = "#/registros"; }); await p.see("tenta de novo sozinho"); } finally { await net(false); }
    await p.until(() => document.querySelectorAll("main tbody tr").length > 5); must(!(await seen("Não foi possível carregar")), "stuck on the error");
  });
  // Over HTTPS the browser keeps the page for the "back" button; the simulated server is HTTP, so the events are sent by hand.
  await t.test("a page left behind gives its live connection back, and takes it again on return", async () => {
    await start(); await p.eval(() => { const Real = EventSource; window.made = []; window.EventSource = class extends Real { constructor(u) { super(u); window.made.push(this); } }; });
    const turn = (type) => p.eval((x) => { dispatchEvent(new PageTransitionEvent(x, { persisted: true })); }, type);
    await turn("pagehide"); await turn("pageshow"); await p.until(() => window.made.length === 1 && window.made[0].readyState === 1);
    await turn("pagehide"); must(await p.eval(() => window.made[0].readyState === 2), "still open");
  });
  await t.test("an answer lost on the way: nothing is sent twice", async () => {
    await start(); await t.open("regras"); await p.eval(() => { const real = fetch; window.sent = []; window.fetch = async (u, o) => { const w = o?.method === "POST", r = await real(u, o); if (w) { window.sent.push(u); if (window.sent.filter((x) => x === u).length === 1) throw new TypeError("Failed to fetch"); } return r; }; });
    await p.click("Bloquear porta"); await p.fill("Portas", "3389"); await p.click("Bloquear", "dialog"); await gone(); await apply();
    const sent = (await p.eval(() => window.sent)).map((u) => u.slice(12)); must(sent.join() === "validate,validate,apply,confirm", sent.join()); must((await t.config()).firewall.rules[0].destination.ports.join() === "3389", "not applied");
  });
  await t.test("site report: only after the staff was told, and with a reason", async () => {
    await start(); await t.open("aparelhos/opcoes"); await p.click("Ligar relatório"); await p.click("Ligar", "dialog"); await t.sleep(200); must(await p.eval(() => !!document.querySelector("dialog")), "turned on without the confirmation");
    must(await p.eval(() => [...document.querySelectorAll("dialog .checks input")].every((i) => i.checked)), "a group starts out of the report"); await p.click("Recepção", "dialog"); await p.click("O cartório já avisou a equipe", "dialog"); await p.click("Ligar", "dialog"); await gone(); await apply(); const c = await t.config(); must(c.devices.site_reports && c.devices.unrecorded_policies.length === 1, "not on, or the group is not left out");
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
    await start(); await t.open("servicos/copia"); await p.see("Sem ela a cópia não abre"); await p.fill("Senha da cópia", "abc"); await p.fill("Repita a senha", "outra-coisa-aqui"); await p.click("Guardar alteração"); await p.see("não são iguais"); await p.fill("Repita a senha", "abc"); await p.click("Guardar alteração"); await p.see("aguardando"); await apply();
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
    await t.open("sistema/pfsense"); await pick("<outro/>"); await p.click("Ler arquivo"); await p.see("não é um backup completo"); await pick("<pfsense></pfsense>"); await p.click("Ler arquivo"); await p.see("FIBRA (era igb0)"); await p.see("continua sendo o gateway"); await p.see("Sugestão: 192.168.50.3/24"); must(!(await seen("Ainda não dá")), "complains before the cards were asked for");
    await card(0, "eth0"); await card(1, "eth0"); await card(2, "eth3"); await p.click("Conferir"); await p.see("já foi escolhida em outra linha"); await card(1, "-"); await p.click("Conferir"); await p.see("precisam de uma placa"); await p.see("a VPN presa àquele link"); await card(1, "eth2"); await card(2, "-"); await p.click("Conferir"); await p.see("SYNC: a placa não será usada"); { const d = (await t.post("/mock", {})).import.devices; must(d.igb0 === "eth0" && d.igb1 === "eth2" && d.igb2 === "", JSON.stringify(d)); }
    await card(0, "eth0"); await card(2, "eth3"); await p.click("Conferir"); await p.see("Ficou de fora"); await p.see("Vai ligar"); must(!(await seen("O painel muda de endereço")), "127.0.0.1 never moves");
    await p.fill("Endereço do outro firewall em LAN", "192.168.50.4/24"); await p.see("Confira de novo"); must(!(await seen("Importar e aplicar")), "an old report can be applied"); await p.click("Conferir"); await p.see("Vai ligar");
    await p.click("Importar e aplicar"); await p.click("Importar e aplicar", "dialog"); await p.see("em teste"); const sent = (await t.post("/mock", {})).import; must(sent.check === false && sent.devices.igb1 === "eth2" && sent.peer.lan === "192.168.50.4/24" && sent.base_revision > 0, JSON.stringify(sent)); await p.see("Configuração importada"); await p.click("Está funcionando, manter"); await clean(); await p.see("Ficou de fora");
  });
  const pick = (label, v) => p.eval((label, v) => { const l = [...document.querySelectorAll("dialog label")].find((x) => x.textContent === label), e = document.getElementById(l.htmlFor); e.value = v; e.dispatchEvent(new Event("change", { bubbles: true })); }, label, v), more = () => p.eval(() => { document.querySelector("dialog details").open = true; });
  await t.test("filter break: starts at once, shows on every screen, ends early", async () => {
    await start(); await t.open("sites"); await p.click("Pausar o filtro"); await p.click("Outro", "dialog"); await p.fill("Minutos", "2000"); await p.click("Pausar agora", "dialog"); await p.see("Use um valor de 1 a 1440"); await p.fill("Minutos", "20"); await p.click("Pausar agora", "dialog"); await gone(); await p.see("Volta sozinho em 20 min");
    must(!(await seen("alteração aguardando")), "it became a draft"); await t.open("rede"); await p.see("Volta sozinho em"); await t.open("painel"); await p.see("O filtro de sites está pausado"); await t.login("consulta"); await t.open("sites"); await p.see("Volta sozinho em"); must(!(await seen("Voltar a filtrar agora")), "a viewer can end it"); await t.login(); await t.post("/mock", { ha_role: "backup" }); await t.open("sites"); await p.see("Volta sozinho em"); must(!(await seen("Voltar a filtrar agora")), "offered on the reserve"); await t.post("/mock", { ha_role: "master" });
    await t.login(); await t.open("painel"); await p.click("Voltar a filtrar agora"); await p.see("voltou a funcionar"); must(!(await seen("Volta sozinho em")), "the band stayed"); await p.see("Pausar o filtro");
  });
  await t.test("rebinding: an exception from the log and in the server tab", async () => {
    await start(); await t.open("registros/dns"); await p.see("Endereço interno em nome de fora"); await p.see("Lista: Anúncios e rastreadores"); await p.eval(() => [...document.querySelectorAll("tr")].find((r) => r.textContent.includes("intranet.example.com")).querySelector("button").click()); await p.see("Isso pode ser um ataque"); must(!(await seen("Liberar em Todos")), "offers the wrong way out"); await p.click("Permitir endereço interno para este nome"); await gone(); await apply();
    must((await t.config()).dns.rebind_exceptions.join() === "intranet.example.com", "not saved"); await t.open("sites/servidor"); await p.fill("Domínios que podem responder com endereço interno", "*.nota.example.com"); await p.click("Guardar alteração", "section.panel:last-of-type"); await p.see("aguardando"); await apply(); must((await t.config()).dns.rebind_exceptions.join() === "nota.example.com", JSON.stringify((await t.config()).dns.rebind_exceptions));
  });
  await t.test("local names: text, mail and service records", async () => {
    await start(); await t.open("sites/nomes"); await p.see("servidor.lan, porta 5060"); await p.click("Novo nome"); await p.fill("Nome", "exemplo.lan"); await p.click("Texto (TXT)", "dialog"); await p.fill("Texto", "v=spf1 mx -all"); await p.click("Salvar", "dialog"); await gone();
    await p.click("Novo nome"); await p.fill("Nome", "exemplo.lan"); await p.click("E-mail (MX)", "dialog"); await p.fill("Destino", "mail.exemplo.lan"); await p.fill("Prioridade", "5"); await p.click("Salvar", "dialog"); await gone(); await p.click("Editar _sip._tcp.lan"); await p.fill("Porta do serviço", "5061"); await p.click("Valer também para todos os subdomínios", "dialog"); await p.see("o site deixa de abrir na rede"); await p.click("Salvar", "dialog"); await gone(); await apply();
    const r = (await t.config()).dns.records, txt = r.find((x) => x.type === "TXT"), mx = r.find((x) => x.type === "MX"), srv = r.find((x) => x.type === "SRV"); must(txt.value === "v=spf1 mx -all" && txt.port == null && mx.value === "mail.exemplo.lan" && mx.priority === 5 && srv.port === 5061, JSON.stringify([txt, mx, srv]));
  });
  await t.test("DHCP: extra options and network boot", async () => {
    await start(); await t.open("rede/dhcp"); await p.click("Opção extra"); await p.fill("Código", "6"); await p.fill("Valor", "x"); await p.click("Salvar", "dialog"); await p.see("O ARGOS já cuida desta opção"); await p.fill("Código", "66"); await p.click("Salvar", "dialog"); await p.see("já existe nesta faixa"); await p.fill("Código", "150"); await p.click("IP", "dialog"); await p.click("Salvar", "dialog"); await p.see("não é um endereço IPv4"); await p.fill("Valor", "192.168.0.10, 192.168.0.11"); await p.click("Salvar", "dialog"); await gone();
    await p.click("Editar a opção 66"); await p.fill("Valor", "tftp de teste"); await p.click("Salvar", "dialog"); await gone(); await p.click("Editar DHCP em Rede do cartório"); await more(); await p.fill("Boot pela rede: IP do servidor TFTP", "192.168.0.10"); await p.click("Salvar", "dialog"); await p.see("Preencha este campo"); await p.fill("Arquivo de boot", "pxelinux.0"); await p.click("Salvar", "dialog"); await gone(); await apply();
    let s = (await t.config()).dhcp[0]; must(s.options.length === 2 && s.options[0].value === "tftp de teste" && s.options[1].value === "192.168.0.10,192.168.0.11" && s.boot_file === "pxelinux.0" && s.reservations.length > 0, JSON.stringify(s)); await p.click("Remover a opção 66"); await p.click("Remover", "dialog"); await gone(); await apply(); s = (await t.config()).dhcp[0]; must(s.options.length === 1 && s.options[0].code === 150, JSON.stringify(s.options));
  });
  await t.test("groups: names and addresses together", async () => {
    await start(); await t.open("grupos"); await p.see("Sistemas do trabalho"); await p.click("Novo grupo"); await p.fill("Nome", "Bancos"); await p.click("Nomes de sites", "dialog"); await p.fill("Nomes", "*.banco.example"); await p.click("Salvar", "dialog"); await p.see("Não use asterisco"); await p.fill("Nomes", "https://banco.example/entrar\n198.51.100.0/24"); await p.click("Salvar", "dialog"); await gone(); await apply();
    const a = (await t.config()).firewall.aliases.find((x) => x.description === "Bancos"); must(a.kind === "host" && a.values.join() === "198.51.100.0/24,banco.example", JSON.stringify(a)); await p.see("11.873 endereços"); await t.post("/mock", { unresolved: true }); await t.open("grupos"); await p.see("portal.example.gov não resolve. Continuam valendo os últimos IPs");
  });
  await t.test("network port: own MAC on each firewall, and LACP", async () => {
    await start(); await t.open("rede"); await p.see("Fibra principal"); await t.sleep(300); await p.click("Editar Fibra principal"); await more(); await p.fill("Trocar o MAC em argos-a", "01-00-00-00-00-01"); await p.see("só um dos dois firewalls navega"); await p.click("Salvar", "dialog"); await p.see("não serve para uma placa"); await p.fill("Trocar o MAC em argos-a", "3C-52-82-AA-00-01"); await p.fill("Trocar o MAC em argos-b", "3c:52:82:aa:00:01"); await p.click("Salvar", "dialog"); await p.see("não podem usar o mesmo MAC"); await p.fill("Trocar o MAC em argos-b", "3c:52:82:aa:00:02"); await p.click("Salvar", "dialog"); await gone(); await apply();
    let i = (await t.config()).interfaces.find((x) => x.id === "wan1"); must(i.mac_address.a === "3c:52:82:aa:00:01" && i.mac_address.b === "3c:52:82:aa:00:02", JSON.stringify(i.mac_address));
    await p.click("Editar Link reserva"); await more(); await p.click("Portas agregadas", "dialog"); await pick("Como as portas trabalham juntas", "802.3ad"); await p.see("Configure antes o mesmo modo"); await p.click("eth1", "dialog"); await p.click("Salvar", "dialog"); await gone(); await apply(); i = (await t.config()).interfaces.find((x) => x.id === "wan2"); must(i.kind === "bond" && i.bond_mode === "802.3ad", JSON.stringify(i));
  });
  await t.test("restart: by name, and never without the other firewall", async () => {
    await start(); await t.open("sistema"); await p.click("Reiniciar"); await p.fill("Digite argos-a para confirmar", "argos-b"); await p.click("Reiniciar", "dialog footer"); await p.see("Digite exatamente argos-a"); await t.post("/mock", { peer_down: true }); await p.fill("Digite argos-a para confirmar", "argos-a"); await p.click("Reiniciar", "dialog footer"); await p.see("Use o console deste equipamento");
    await p.click("Cancelar", "dialog"); await p.see("argos-b está fora do ar"); must(await p.eval(() => [...document.querySelectorAll("main button")].filter((b) => ["Reiniciar", "Desligar"].includes(b.textContent)).every((b) => b.disabled)), "still enabled"); await t.post("/mock", { peer_down: false }); await p.until(() => ![...document.querySelectorAll("main button")].find((b) => b.textContent === "Desligar").disabled);
    await p.click("Desligar"); await p.see("apertar o botão"); await p.fill("Digite argos-a para confirmar", "argos-a"); await t.post("/mock", { slow: 0.5 }); await p.click("Desligar", "dialog footer"); await p.see("Passando o serviço para argos-b"); await t.post("/mock", { slow: 0 }); await gone(); await p.see("argos-a está desligando"); must((await t.post("/mock", {})).power === "poweroff", "not sent");
  });
  await t.test("logs: export what the screen filters, for a period", async () => {
    await start(); await t.open("registros"); await p.click("Recusado", "main"); await p.click("Exportar CSV"); await p.see("Só entram os registros que combinam"); await p.eval(() => { const [a, b] = document.querySelectorAll("dialog input[type=date]"); a.value = "2026-12-02"; b.value = "2026-12-01"; }); await p.click("Exportar", "dialog footer"); await p.see("O fim vem antes"); await p.eval(() => { document.querySelectorAll("dialog input[type=date]")[1].value = "2026-12-02"; }); await p.click("Exportar", "dialog footer"); await gone();
    const x = (await t.post("/mock", {})).export; must(x.kind === "fw" && x.status === "reject" && x.until - x.since === 86399, JSON.stringify(x));
  });
  t.ok("no script or policy error", !p.errors.length, [...new Set(p.errors)].slice(0, 3).join(" | "));
});
