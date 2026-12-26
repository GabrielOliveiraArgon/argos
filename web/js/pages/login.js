// S01: sign in, and the first-run wizard.
import { h, mount, helm, btn, form, note, kv, panel, load, tag } from "../ui.js";
import { api } from "../api.js";
import { S } from "../state.js";
import { V } from "../format.js";

/** A bronze shield: a meander around the rim, the helmet in the middle. */
function shield() {
  const at = (deg, r) => { const a = (deg * Math.PI) / 180; return `${(200 + r * Math.cos(a)).toFixed(1)} ${(200 + r * Math.sin(a)).toFixed(1)}`; };
  const n = 36, key = [[0, 156], [0, 178], [7.2, 178], [7.2, 163], [2.8, 163], [2.8, 171], [4.8, 171]];
  const ring = (r, cls) => h("circle." + cls, { cx: 200, cy: 200, r });
  return h("svg.shield", { viewBox: "0 0 400 400", "aria-hidden": "true" }, ring(196, "rim"), ring(186, "line"), ring(156, "line"), ring(148, "thin"), ring(112, "thin"),
    h("path.line", { d: Array.from({ length: n }, (_, i) => "M" + key.map(([d, r]) => at(i * (360 / n) + d, r)).join("L")).join("") }),
    h("path.rays", { d: Array.from({ length: 24 }, (_, i) => `M${at(i * 15 - 3, 118)}L${at(i * 15, 143)}L${at(i * 15 + 3, 118)}Z`).join("") }),
    h("g", { transform: "translate(200 200)" }, h("svg", { x: -58, y: -66, width: 116, height: 132, viewBox: "0 0 56 64" }, [...helm().childNodes])));
}
const gate = (root, body, line) => mount(root, h("div.gate", h("div.gate-art", h("div.brand", helm(), "ARGOS"), shield(), h("p", line)), h("main.gate-form", body)));

/** The sign-in form. done() runs after S.session is the new one. */
export function signIn(done, title, text, notice) {
  let totp = false;
  const f = form([
    { k: "username", label: "Usuário", req: true, auto: "username", map: (v) => v.toLowerCase() },
    { k: "password", label: "Senha", type: "password", req: true, auto: "current-password" },
    { k: "totp", label: "Código do aplicativo", if: () => totp, req: true, auto: "one-time-code", ph: "000000", help: "Seis números do seu aplicativo de autenticação.", check: (v) => (/^\d{6}$/.test(v) ? null : "São seis números.") },
  ], {});
  const ok = h("button.btn.primary", { type: "submit" }, "Entrar");
  f.el.style.display = "";
  f.el.prepend(h("div", title && h("h1", title), h("p.muted", text)), ...(notice ? [note("", notice)] : []));
  f.el.append(ok);
  f.el.addEventListener("submit", async (e) => {
    e.preventDefault(); const v = f.read(); if (!v || ok.disabled) return;
    ok.disabled = true; ok.setAttribute("aria-busy", "true");
    try { S.session = await api("login", v); done(); }
    catch (err) {
      if (err.code === "totp_required" && !totp) { totp = true; f.ctl.totp.wrap.hidden = false; f.el.dispatchEvent(new Event("change")); f.ctl.totp.input.focus(); } else f.fail(err);
    } finally { ok.disabled = false; ok.removeAttribute("aria-busy"); }
  });
  return f;
}
export function loginPage(root, done, notice) {
  if (S.session.setup_needed) return wizard(root, done);
  const f = signIn(done, "Entrar no ARGOS", "Use a conta criada pelo administrador deste firewall.", notice);
  gate(root, f.el, "O guardião da rede: portas, sites, links e o par de firewalls em um só lugar.");
  f.ctl.username.input.focus();
}

// ---------- wizard ----------
const UF = "AC AL AM AP BA CE DF ES GO MA MG MS MT PA PB PE PI PR RJ RN RO RR RS SC SE SP TO".split(" ");
const split = (cidr) => { const [ip, p] = cidr.split("/"); return [ip.split(".").map(Number), p]; };
/** The address `n` places after `cidr`, same prefix. */
const next = (cidr, n) => { const [o, p] = split(cidr); return `${o[0]}.${o[1]}.${o[2]}.${(o[3] + n) % 256}/${p}`; };
const host = (cidr, n) => { const [o] = split(cidr); return `${o[0]}.${o[1]}.${o[2]}.${n}`; };

function wizard(root, done) {
  const a = { token: "", username: "", password: "", site_name: "", second: false, state: "", office_class: null, filter: "deny", exempt: [], ha: true, lan_ip: "192.168.0.1/24", dhcp: false, wans: 2 };
  let devices = [], step = 0;
  const devOpts = () => devices.map((d) => [d.device, `${d.device} (${d.mac}) ${d.up ? "com cabo" : "sem cabo"}${d.addresses.length ? `, ${d.addresses[0]}` : ""}`]);
  const distinct = (keys) => (v, out) => { const others = keys.map((k) => out[k]).filter(Boolean); return others.includes(v) ? "Esta porta já foi escolhida para outra função." : null; };
  const wan = (n) => [
    { k: `w${n}_dev`, label: `Porta do link ${n}`, type: "select", opts: devOpts(), req: true, check: distinct(["lan_dev", "sync_dev", ...(n > 1 ? ["w1_dev"] : [])]) },
    { k: `w${n}_name`, label: "Nome do link", ph: "Ex.: Fibra da operadora", len: 60 },
    { k: `w${n}_mode`, label: "Como recebe o IP", type: "seg", opts: [["dhcp", "Automático"], ["static", "IP fixo"], ["pppoe", "PPPoE"], ["keep", "Manter o atual"]] },
    { k: `w${n}_addr`, label: "IP fixo deste firewall", ph: "203.0.113.2/29", req: true, check: V.cidr, if: (v) => v[`w${n}_mode`] === "static" },
    { k: `w${n}_gw`, label: "Gateway da operadora", ph: "203.0.113.1", req: true, check: V.ip, if: (v) => ["static", "keep"].includes(v[`w${n}_mode`]) },
    { k: `w${n}_user`, label: "Usuário PPPoE", req: true, auto: "off", if: (v) => v[`w${n}_mode`] === "pppoe" }, { k: `w${n}_pass`, label: "Senha PPPoE", type: "password", req: true, auto: "off", if: (v) => v[`w${n}_mode`] === "pppoe" },
    { k: `w${n}_mon`, label: "IP usado para testar o link", req: true, check: V.ip, help: "O ARGOS envia um ping por este link para saber se ele está funcionando." },
  ];
  const STEPS = [
    { title: "Primeiro acesso", text: "O instalador mostrou um código no terminal. Ele prova que você está instalando este firewall.", fields: () => [
      { k: "token", label: "Código de instalação", req: true },
      { k: "second", label: "Este é", type: "seg", opts: [[false, "o primeiro firewall"], [true, "o segundo, para fazer par"]] },
      { k: "username", label: "Usuário administrador", req: true, auto: "username", if: (v) => !v.second, map: (v) => v.toLowerCase(), check: (v) => (/^[a-z][a-z0-9._-]{0,31}$/.test(v) ? null : "Comece com letra e use só letras sem acento, números, ponto, hífen ou _.") },
      { k: "password", label: "Senha", type: "password", req: true, auto: "new-password", if: (v) => !v.second, },
      { k: "password2", label: "Repita a senha", type: "password", req: true, auto: "new-password", if: (v) => !v.second, check: (v, o) => (v === o.password ? null : "As senhas são diferentes.") }],
      async leave() { devices = await api("system/devices", undefined, { headers: { "X-Argos-Token": a.token } }); devices.forEach((d, i) => { a[["w1_dev", "w2_dev", "lan_dev", "sync_dev"][i]] ??= d.device; }); } },
    { title: "O cartório e a rede interna", text: "Estes dados mudam de um cartório para outro.", skip: () => a.second, fields: () => [
      { k: "site_name", label: "Nome do cartório", req: true, len: 80, ph: "Ex.: 1º Ofício de Notas" },
      { k: "state", label: "Estado", type: "select", opts: [["", "Escolha"], ...UF.map((u) => [u, u])], req: true, help: "Libera os sites das centrais do estado." },
      { k: "office_class", label: "Classe do cartório no CNJ (opcional)", type: "select", opts: [[null, "Não informar"], [1, "Classe 1"], [2, "Classe 2"], [3, "Classe 3"]], help: "Só muda as recomendações do painel." },
      { k: "lan_dev", label: "Porta da rede interna (LAN)", type: "select", opts: devOpts(), req: true },
      { k: "lan_ip", label: "IP que os computadores usam como gateway", req: true, check: V.cidr, help: "Com o prefixo da rede. Ex.: 192.168.0.1/24." },
      { k: "dhcp", label: "Distribuir IPs automaticamente (DHCP)", type: "switch", help: "Deixe desligado se outro equipamento já faz isso." },
      { k: "dhcp_start", label: "Primeiro IP da faixa", check: V.ip4, if: (v) => v.dhcp, ph: "automático: final .100" },
      { k: "dhcp_end", label: "Último IP da faixa", check: V.ip4, if: (v) => v.dhcp, ph: "automático: final .200" }] },
    { title: "Links de internet", text: "O link 1 é o principal. O link 2 assume quando ele cai.", skip: () => a.second, fields: () => [
      { k: "wans", label: "Quantos links", type: "seg", opts: [[1, "Um"], [2, "Dois"]] },
      ...wan(1), ...wan(2).map((f) => ({ ...f, if: (v) => v.wans === 2 && (!f.if || f.if(v)) }))], init: () => { a.w1_mode ??= "dhcp"; a.w2_mode ??= "dhcp"; a.w1_mon ??= "1.1.1.1"; a.w2_mon ??= "9.9.9.9"; } },
    { title: "Sites", text: "O perfil de cartório já libera governo, Justiça, centrais dos cartórios e certificado digital.", skip: () => a.second, fields: () => [
      { k: "filter", label: "Navegação dos computadores", type: "seg", opts: [["deny", "Bloquear tudo, menos o liberado"], ["allow", "Liberar tudo, menos o bloqueado"]], help: "O primeiro modo é o mais seguro. Dá para liberar outros sites depois, no painel." },
      { k: "exempt", label: "Computadores sem filtro (opcional)", type: "list", rows: 2, check: V.ip4, ph: "192.168.0.10", help: "Por exemplo, o servidor. Um IP por linha." }] },
    { title: "Um ou dois firewalls", text: "Com dois, um assume o lugar do outro sem trocar o gateway dos computadores.", skip: () => a.second, fields: () => [
      { k: "ha", label: "Este cartório terá", type: "seg", opts: [[false, "Só este firewall"], [true, "Dois firewalls"]], help: "Dá para adicionar o segundo depois, no painel." },
      { k: "sync_dev", label: "Porta de sincronização (SYNC)", type: "select", opts: devOpts(), req: true, if: (v) => v.ha, help: "Ligue um cabo direto entre os dois firewalls.", check: (v) => ([a.lan_dev, a.w1_dev, a.wans === 2 && a.w2_dev].includes(v) ? "Esta porta já foi escolhida para outra função." : null) },
      { k: "node_a", label: "IP deste firewall na rede interna", req: true, check: V.cidr, if: (v) => v.ha }, { k: "node_b", label: "IP do segundo firewall na rede interna", req: true, check: V.cidr, if: (v) => v.ha },
      { k: "vip1", label: "IP virtual no link 1 (opcional)", check: V.cidr, nul: true, if: (v) => v.ha && a.w1_mode === "static", help: "IP público que acompanha o firewall ativo." },
      { k: "peer1", label: "IP do segundo firewall no link 1", req: true, check: V.cidr, if: (v) => v.ha && a.w1_mode === "static" },
      { k: "vip2", label: "IP virtual no link 2 (opcional)", check: V.cidr, nul: true, if: (v) => v.ha && a.wans === 2 && a.w2_mode === "static" },
      { k: "peer2", label: "IP do segundo firewall no link 2", req: true, check: V.cidr, if: (v) => v.ha && a.wans === 2 && a.w2_mode === "static" }],
      init: () => { a.node_a ??= next(a.lan_ip, 1); a.node_b ??= next(a.lan_ip, 2); } },
    { title: "Entrar no par", text: "Todo o resto é copiado do primeiro firewall.", skip: () => !a.second, fields: () => [
      { k: "lan_dev", label: "Porta da rede interna (LAN)", type: "select", opts: devOpts(), req: true }, { k: "sync_dev", label: "Porta de sincronização (SYNC)", type: "select", opts: devOpts(), req: true, check: distinct(["lan_dev"]) },
      { k: "peer", label: "IP do primeiro firewall na porta SYNC", req: true, check: V.ip, ph: "172.31.255.1" }, { k: "code", label: "Código de pareamento", req: true, help: "No primeiro firewall: Alta disponibilidade, Adicionar segundo firewall." }] },
    { title: "Conferir e concluir", review: true },
  ];
  const answers = () => {
    if (a.second) return { node: "b", lan: { device: a.lan_dev }, sync: { device: a.sync_dev }, pair: { address: a.peer, token: a.code } };
    const w = (n) => ({ device: a[`w${n}_dev`], mode: a[`w${n}_mode`], name: a[`w${n}_name`] || `Link ${n}`, monitor: a[`w${n}_mon`], ...(a[`w${n}_mode`] === "static" ? { address: a[`w${n}_addr`] } : {}), ...(["static", "keep"].includes(a[`w${n}_mode`]) ? { gateway: a[`w${n}_gw`] } : {}), ...(a[`w${n}_mode`] === "pppoe" ? { pppoe_user: a[`w${n}_user`], pppoe_password: a[`w${n}_pass`] } : {}) });
    const wans = a.wans === 2 ? [w(1), w(2)] : [w(1)];
    return { site_name: a.site_name, node: "a", state: a.state, ...(a.office_class ? { class: a.office_class } : {}), filter: { mode: a.filter, exempt: a.exempt }, lan: { device: a.lan_dev, address: a.ha ? a.node_a : a.lan_ip }, wans,
      sync: a.ha ? { device: a.sync_dev, address: "172.31.255.1/30" } : null,
      dhcp: { enabled: a.dhcp, start: a.dhcp_start || host(a.lan_ip, 100), end: a.dhcp_end || host(a.lan_ip, 200) },
      ha: a.ha ? { enabled: true, lan_vip: a.lan_ip, peer_lan: a.node_b, peer_sync: "172.31.255.2/30", wans: wans.map((_, i) => ({ vip: a[`vip${i + 1}`] || null, peer_address: a[`peer${i + 1}`] || null })) } : null };
  };
  const active = () => STEPS.filter((s) => !s.skip?.());
  const summary = () => {
    if (a.second) return [["Função", "Segundo firewall do par"], ["LAN", a.lan_dev], ["SYNC", a.sync_dev], ["Primeiro firewall", a.peer]];
    const x = answers();
    return [["Cartório", `${x.site_name}, ${x.state}`], ["Gateway da rede", a.lan_ip], ["Este firewall", `${x.lan.address} em ${x.lan.device}`], a.ha && ["Segundo firewall", x.ha.peer_lan], a.ha && ["Sincronização", x.sync.device],
      ...x.wans.map((w, i) => [`Link ${i + 1}`, `${w.name}, ${w.device}, ${w.mode === "dhcp" ? "IP automático" : w.mode === "pppoe" ? "PPPoE" : w.mode === "keep" ? "IP atual mantido" : w.address}`]), ["Sites", (a.filter === "deny" ? "só o que está liberado" : "tudo, menos o bloqueado") + (a.exempt.length ? `, sem filtro em ${a.exempt.join(", ")}` : "")], ["DHCP", x.dhcp.enabled ? `${x.dhcp.start} a ${x.dhcp.end}` : "desligado"], ["Administrador", a.username]];
  };
  const box = h("div.wiz");
  const draw = () => {
    const list = active(), s = list[step]; s.init?.();
    const top = [h("ol.wiz-steps", { "aria-label": `Etapa ${step + 1} de ${list.length}` }, list.map((_, i) => h(i <= step ? "li.done" : "li"))), h("div", h("h1", { tabindex: "-1" }, s.title), s.text && h("p.muted", s.text))];
    const back = step > 0 && btn("Voltar", () => { step--; draw(); });
    if (s.review) {
      const check = h("div"), err = h("div");
      const ok = btn("Concluir instalação", async () => {
        ok.disabled = true; ok.setAttribute("aria-busy", "true");
        try { S.session = await api("setup", { token: a.token, ...(a.second ? {} : { username: a.username, password: a.password }), answers: answers() }); S.session.user ? done() : loginPage(root, done, "Par formado. Entre com um usuário do primeiro firewall: as contas são as mesmas nos dois."); }
        catch (e) { mount(err, note("bad", e.message)); ok.disabled = false; ok.removeAttribute("aria-busy"); }
      }, { kind: "primary" });
      ok.disabled = !a.second;
      mount(box, top, panel(null, [kv(summary()), a.second ? null : check, err]), h("div.row.between", back, ok));
      if (!a.second) load(check, () => api("setup/preview", { token: a.token, answers: answers() }), (r) => { ok.disabled = !r.ok; return r.ok ? tag("O ARGOS conferiu e estas respostas são válidas", "good") : note("bad", h("strong", "Volte e corrija:"), h("ul", r.errors.map((e) => h("li", e.message)))); });
    } else {
      const f = form(s.fields(), a), ok = btn("Continuar", () => f.el.requestSubmit(), { kind: "primary" });
      f.el.addEventListener("submit", async (e) => {
        e.preventDefault(); const v = f.read(); if (!v || ok.disabled) return;
        const moved = v.lan_ip && v.lan_ip !== a.lan_ip; Object.assign(a, v); if (moved) a.node_a = a.node_b = undefined;
        ok.disabled = true; ok.setAttribute("aria-busy", "true");
        try { await s.leave?.(); step++; draw(); } catch (x) { f.fail(x); ok.disabled = false; ok.removeAttribute("aria-busy"); }
      });
      mount(box, top, panel(null, f.el), h("div.row.between", back || h("span"), ok));
    }
    if (step) box.querySelector("h1").focus();
  };
  gate(root, box, "Poucas perguntas e o firewall do cartório está no ar. Tudo pode ser mudado depois no painel.");
  draw();
}
