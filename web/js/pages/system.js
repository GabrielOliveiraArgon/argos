// S12
import { h, mount, head, table, tag, tabs, sheet, empty, panel, load, btn, iconBtn, note, kv, ask, busy, toast, form, dialog, icon } from "../ui.js";
import { api, download } from "../api.js";
import { S, on, edit, send, canEdit, changes, waiting, HOLD, loadConfig, ifOpts } from "../state.js";
import { addBtn, tryEdit } from "../crud.js";
import { V, dateTime, day } from "../format.js";
import { settings } from "./dns.js";
import { pfsense } from "./pfsense.js";

const TABS = [["#/sistema", "Geral"], ["#/sistema/usuarios", "Usuários"], ["#/sistema/atualizacao", "Atualização"], ["#/sistema/backup", "Backup"], ["#/sistema/pfsense", "Trazer do pfSense"], ["#/sistema/revisoes", "Histórico de alterações"], ["#/sistema/ferramentas", "Ferramentas"]];
export default function (root, ctx) {
  const tab = ctx.params[0] || "", body = h("div.stack"), acts = h("div.row");
  mount(root, head("Sistema", null, acts), tabs(TABS, "#/sistema" + (tab && "/" + tab), "Partes desta tela"), body);
  ({ "": general, usuarios: users, atualizacao: update, backup, pfsense, revisoes: revisions, ferramentas: tools }[tab] || general)(body, ctx, acts);
}

function general(body, ctx) {
  const zones = Intl.supportedValuesOf("timeZone").filter((z) => z.startsWith("America/")); const tz = S.draft.system.timezone; if (!zones.includes(tz)) zones.unshift(tz);
  const keys = ["site_name", "office_class", "timezone", "web_port", "web_interfaces", "ssh_port", "log_retention_days", "metrics_retention_days", "audit_retention_days", "syslog_remote"];
  const machine = S.session.role === "admin" && power(ctx);
  ctx.draw(() => mount(body, settings("Geral", null, [{ k: "site_name", label: "Nome do cartório", len: 80 }, { k: "office_class", label: "Classe do cartório no CNJ", type: "select", opts: [[null, "Não informar"], [1, "Classe 1"], [2, "Classe 2"], [3, "Classe 3"]], help: "Só muda as recomendações que o painel mostra." }, { k: "timezone", label: "Fuso horário", type: "select", opts: zones.map((z) => [z, z.replace("America/", "").replace("Sao_Paulo", "São Paulo (Brasília)").replace(/_/g, " ").replace(/\//g, ", ")]) },
    { k: "web_interfaces", label: "Abrir o painel a partir de", type: "checks", opts: ifOpts(), help: "Nenhuma marcada: rede interna e SYNC. Evite liberar pela internet, prefira a VPN." }, { k: "log_retention_days", label: "Guardar registros por (dias)", type: "number", min: 1, max: 3650, req: true }, { k: "metrics_retention_days", label: "Guardar métricas por (dias)", type: "number", min: 1, max: 3650, req: true },
    { k: "audit_retention_days", label: "Guardar a auditoria por (dias)", type: "number", min: 30, max: 3650, req: true, help: "Quem alterou a configuração, quem entrou no painel e quem abriu relatórios." },
    { k: "web_port", label: "Porta do painel", type: "number", min: 1, max: 65535, req: true, more: true }, { k: "ssh_port", label: "Porta do SSH", type: "number", min: 1, max: 65535, req: true, more: true, help: "Precisa ser a mesma configurada no Debian." },
    { k: "syslog_remote", label: "Enviar registros para outro servidor", nul: true, ph: "192.168.0.10:514", more: true, check: (v) => { const [ip, p, x] = v.split(":"); return x === undefined && !V.ip4(ip) && p && !V.port(p) ? null : "Use IP e porta, como 192.168.0.10:514."; } }], () => S.draft.system, (c, v) => { for (const k of keys) c.system[k] = v[k]; }), machine));
}
/** Restart or power off the firewall that serves this page. The server refuses it too, for the same reasons. */
function power(ctx) {
  const el = h("div"); let sent = null, last;
  const paint = () => {
    const s = S.status; if (sent && s && (s.node !== sent.node || s.uptime_s < sent.uptime_s)) sent = null;
    const down = s?.peer && !s.peer.reachable, wait = S.pending ? "Confirme ou desfaça antes a alteração em teste." : s?.peer && !down && !s.peer.in_sync ? "Os dois firewalls ainda estão com configurações diferentes. Espere sincronizar." : null;
    const key = [s?.name, down, wait, sent?.action].join(); if (key === last) return; last = key;
    const run = (action, title, text) => sheet(title, [{ k: "confirm", label: `Digite ${s.name} para confirmar`, req: true, check: (v) => (v === s.name ? null : `Digite exatamente ${s.name}.`) }], {}, async (v) => { await api("system/power", { action, confirm: v.confirm }); sent = { action, node: s.node, uptime_s: S.status.uptime_s }; paint(); },
      { label: title, waiting: s.ha_role === "master" && s.peer ? `Passando o serviço para ${s.peer.name}. Pode levar 20 segundos.` : "Enviando o pedido…", intro: note("warn", h("p", s.peer ? `${s.peer.name} assume a rede enquanto isso. As conexões abertas continuam.` : "A rede inteira fica sem internet enquanto este firewall estiver parado."), text && h("p", text)) });
    mount(el, panel("Reiniciar ou desligar", h("div.stack.tight", sent && note("warn", sent.action === "restart" ? `${s.name} está reiniciando. Esta página volta sozinha em alguns minutos.` : `${s.name} está desligando.`),
      down && note("bad", h("strong", `${s.peer.name} está fora do ar`), h("p", "Se este firewall parar agora, a rede fica sem nenhum. Por isso o ARGOS recusa reiniciar ou desligar por aqui. Se for mesmo preciso, use o console: teclado e monitor ligados neste equipamento.")), wait && note("warn", wait),
      h("div.row", btn("Reiniciar", () => run("restart", "Reiniciar"), { ic: "refresh", k: "restart", disabled: !s || !!sent || down || !!wait }), btn("Desligar", () => run("poweroff", "Desligar", "Para ligar de novo, alguém precisa apertar o botão do equipamento."), { kind: "danger", k: "poweroff", disabled: !s || !!sent || down || !!wait }))), { sub: s && `Vale só para ${s.name}, o firewall que mostra esta página.` }));
  };
  on("status", paint, ctx.signal); on("draft", paint, ctx.signal); paint(); return el;
}

// ---------- users ----------
const AREAS = { dns: "Sites e DNS", dhcp: "DHCP", firewall: "Regras, redirecionamentos e grupos", devices: "Aparelhos", vpn: "VPN", qos: "Controle de banda", portal: "Portal de visitantes" };
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function userForm(x) {
  const admins = S.draft.system.users.filter((u) => u.role === "admin").length, secret = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => B32[b % 32]).join(""), had = !!x?.totp_secret;
  const uri = `otpauth://totp/ARGOS:${encodeURIComponent(x?.username || "usuario")}?secret=${secret}&issuer=ARGOS`;
  sheet(x ? `Usuário ${x.username}` : "Novo usuário", [
    ...(x ? [] : [{ k: "username", label: "Usuário", req: true, map: (v) => v.toLowerCase(), check: (v) => (!/^[a-z][a-z0-9._-]{0,31}$/.test(v) ? "Comece com letra e use só letras sem acento, números, ponto, hífen ou _." : S.draft.system.users.some((u) => u.username === v) ? "Este usuário já existe." : null) }]),
    { k: "role", label: "Pode", type: "seg", opts: [["admin", "Alterar tudo"], ["editor", "Alterar algumas áreas"], ["viewer", "Só consultar"]], check: (v) => (x?.role === "admin" && v !== "admin" && admins === 1 ? "Este é o único administrador." : null) },
    { k: "areas", label: "Áreas que pode alterar", type: "checks", req: true, opts: Object.entries(AREAS), if: (v) => v.role === "editor", off: [], help: "O resto do painel fica só para consulta. Quem altera regras ou VPN pode abrir a rede: escolha com cuidado." },
    { k: "site_reports", label: "Ver o relatório de sites por pessoa", type: "switch", help: "Permissão à parte: nem o administrador tem por padrão. Cada abertura pede um motivo e fica registrada." },
    { k: "password", label: x ? "Nova senha" : "Senha", type: "password", req: !x, auto: "new-password", help: x ? "Vazio mantém a atual." : null }, { k: "password2", label: "Repita a senha", type: "password", auto: "new-password", if: (v) => !!v.password, req: true, check: (v, o) => (v === o.password ? null : "As senhas são diferentes.") },
    { k: "totp", label: "Pedir código do celular ao entrar", type: "switch", help: "Protege a conta mesmo que a senha vaze." },
    { k: "key", type: "note", if: (v) => v.totp && !had, label: note("", h("p", "No aplicativo de autenticação, adicione uma conta com esta chave:"), h("p.break.tn", h("strong", { style: { userSelect: "all" } }, secret.match(/.{4}/g).join(" "))), h("p", h("a", { href: uri }, "Abrir no aplicativo deste aparelho"))) },
    { k: "totp_code", label: "Código que o aplicativo mostra", req: true, ph: "000000", auto: "one-time-code", if: (v) => v.totp && !had, check: (v) => (/^\d{6}$/.test(v) ? null : "São seis números."), help: "O código muda a cada 30 segundos. Aplique logo depois de salvar." },
  ], { role: x?.role || "viewer", areas: x?.areas || [], site_reports: !!x?.site_reports, totp: had }, (v) => edit((c) => {
    const u = c.system.users.find((y) => y.username === x?.username) || { username: v.username }; u.role = v.role; u.areas = v.areas; u.site_reports = v.site_reports;
    if (v.password) u.password = v.password; if (!v.totp) { u.totp_secret = null; delete u.totp_code; } else if (!had) { u.totp_secret = secret; u.totp_code = v.totp_code; }
    if (!x) c.system.users.push(u);
  }));
}
function users(body, ctx, acts) {
  ctx.draw(() => { const all = S.draft.system.users, admins = all.filter((u) => u.role === "admin").length; mount(acts, addBtn("Novo usuário", () => userForm()));
    mount(body, panel(null, table([{ label: "Usuário", cell: (u) => [h("strong", u.username), u.username === S.session.user && h("span.sub", "você")] }, { label: "Permissão", cell: (u) => [u.role === "admin" ? "Altera tudo" : u.role === "editor" ? "Altera algumas áreas" : "Só consulta", u.role === "editor" && h("span.sub", u.areas.map((k) => AREAS[k]).join(", ")), u.site_reports && h("span.sub", "Vê sites por pessoa")] }, { label: "Segunda etapa", cell: (u) => (u.totp_secret ? tag("Ligada", "good") : tag("Desligada", u.role === "admin" ? "warn" : "")) },
      { label: "", cls: "act", cell: (u) => canEdit() && [iconBtn("edit", `Editar ${u.username}`, () => userForm(u)), iconBtn("trash", `Remover ${u.username}`, async () => { if (await ask("Remover usuário", `${u.username} perde o acesso ao painel quando você aplicar.`, "Remover")) tryEdit((c) => { c.system.users = c.system.users.filter((y) => y.username !== u.username); }).catch(() => {}); }, { disabled: u.username === S.session.user || (u.role === "admin" && admins === 1) })] }], all), { flush: true })); });
}

// ---------- updates ----------
const STEP = { waiting_peer: ["", "A dupla só atualiza com os dois firewalls no ar, para a rede não ficar sem reserva."], preparing: ["Preparando a atualização", "Baixando e conferindo a versão nova."], peer: ["Atualizando o outro firewall", "O reserva atualiza primeiro. Este continua cuidando da rede."], handover: ["Passando o comando", "O outro firewall, já atualizado, assume a rede antes de este ser atualizado."], installing: ["Instalando neste firewall", "O painel pode sair do ar por alguns segundos e volta sozinho."], undoing: ["Voltando à versão anterior", "A versão nova não funcionou. Sua configuração continua a mesma."] };
function update(body, ctx) {
  const box = h("div"), conf = h("div"); let last = null; mount(body, box, conf);
  const put = (u) => { last = u; mount(box, show(u)); };
  const show = (u) => {
    const step = STEP[u.state], fresh = u.latest && u.latest !== u.current, waiting = u.state === "waiting_peer", title = waiting ? `A versão ${u.latest} está pronta e espera o outro firewall voltar` : step ? step[0] : !fresh ? "O ARGOS está atualizado" : u.rejected ? `A versão ${u.latest} não funcionou neste firewall` : `Versão ${u.latest} disponível`;
    return panel(null, h("div.stack.tight", { style: { paddingTop: "14px" } }, h("div.row", { role: "status" }, h("h2", title), waiting ? tag("Esperando", "warn", "clock") : step ? tag("Em andamento", "info", "clock") : u.error ? tag("Falhou", "bad") : fresh ? tag(u.rejected ? "Não instalada" : "Nova", u.rejected ? "warn" : "info") : tag("Em dia", "good")), step && h("p", step[1], waiting && (S.base.system.update.automatic ? " Quando ele voltar, ela segue sozinha no horário marcado." : " Quando ele voltar, o botão para atualizar aparece aqui.")), u.error && note("bad", u.error),
      !step && u.rejected && note("warn", "Ela foi instalada, falhou, e a versão anterior voltou. O ARGOS não tenta de novo com ela: espera a próxima versão."),
      kv([["Versão instalada", u.current], ["Última verificação", dateTime(u.checked_at)], fresh && u.notes && ["O que muda", u.notes]]),
      h("p.muted.prose", "A atualização troca só o programa. A configuração, os registros e os usuários continuam como estão, e o bloqueio não para durante a troca. Se a versão nova não funcionar em 90 segundos, a anterior volta sozinha."),
      S.session.role === "admin" && !step && h("div.row", fresh && !u.rejected && btn("Atualizar agora", async (e) => { const b = e.currentTarget; if (await ask("Atualizar o ARGOS", "O painel fica fora do ar por alguns segundos. A internet continua funcionando.", "Atualizar", { danger: false })) busy(b, async () => { await api("update/install", {}); put({ ...u, state: "preparing", error: null }); }); }, { kind: "primary" }), btn("Procurar atualização", (e) => busy(e.currentTarget, async () => put(await api("update/check", {}))), { ic: "refresh" }))));
  };
  load(box, () => api("update"), (u) => { last = u; return show(u); }, ctx.signal);
  ctx.every(3000, async () => {
    if (!STEP[last?.state]) return;
    let u; try { u = await api("update"); } catch { return; }   // the panel restarts in the middle: keep the last step on screen
    if (ctx.signal.aborted) return;
    if (u.current !== last.current) location.reload(); else if (u.state !== last.state || u.error !== last.error) put(u);
  });
  ctx.draw(() => mount(conf, settings("Atualização automática", null, [{ k: "automatic", label: "Atualizar sozinho", type: "switch", help: "Só versões publicadas e assinadas são instaladas." }, { k: "days", label: "Dias", type: "checks", req: true, opts: ["seg", "ter", "qua", "qui", "sex", "sáb", "dom"].map((d, i) => [i, d]), if: (v) => v.automatic }, { k: "hour", label: "Hora", type: "select", opts: Array.from({ length: 24 }, (_, i) => [i, `${String(i).padStart(2, "0")}:00`]), if: (v) => v.automatic, help: "Em um par, o reserva atualiza primeiro." }], () => S.draft.system.update, (c, v) => { Object.assign(c.system.update, v); })));
}

// ---------- backup ----------
const phrase = (k, extra) => ({ k, label: "Senha do arquivo", type: "password", req: true, auto: "off", ...extra });
function backup(body) {
  if (S.session.role !== "admin") return mount(body, panel(null, empty("Somente administradores", "O backup contém senhas e chaves da rede.")));
  const out = form([phrase("passphrase", { auto: "new-password", help: "Sem ela, ninguém abre o arquivo, nem o suporte." }), phrase("again", { label: "Repita a senha", auto: "new-password", check: (v, o) => (v === o.passphrase ? null : "As senhas são diferentes.") })], {}), save = h("button.btn.primary", { type: "submit" }, icon("save"), "Baixar backup");
  out.el.style.display = ""; out.el.classList.add("stack"); out.el.append(h("div", save));
  out.el.addEventListener("submit", async (e) => { e.preventDefault(); const v = out.read(); if (v) await busy(save, async () => {
    await download("backup", { passphrase: v.passphrase }, `argos-${day(Date.now() / 1000)}.backup`); out.el.reset(); toast("Backup baixado. Guarde a senha em lugar seguro.");
  }); });
  const file = h("input.input", { type: "file", id: "bkfile", accept: ".backup,.argos" }), back = form([phrase("passphrase")], {}), go = h("button.btn", { type: "submit" }, icon("undo"), "Restaurar"), pick = h("div", { "aria-live": "polite" });
  back.el.style.display = ""; back.el.classList.add("stack"); back.el.prepend(h("div.field", h("label", { for: "bkfile" }, "Arquivo de backup"), file)); back.el.append(h("div", go));
  back.el.addEventListener("submit", async (e) => { e.preventDefault(); const f = file.files[0]; if (!f) { file.focus(); return toast("Escolha o arquivo de backup.", "warn"); } if (waiting()) return toast(HOLD, "warn"); const v = back.read(); if (!v || !(await ask("Restaurar backup", `Toda a configuração atual será trocada pela do arquivo ${f.name}. Você terá 60 segundos para confirmar.`, "Restaurar"))) return;
    await busy(go, () => restore({ file: f, passphrase: v.passphrase })); });
  /** On another computer the cards have other names: ask which is which before anything changes. */
  async function restore(x) {
    x.file = typeof x.file === "string" ? x.file : await x.file.text(); mount(pick);
    try { if (await send("backup/restore", x)) { file.value = ""; back.el.reset(); await loadConfig(); } }
    catch (e) {
      const lacks = (e.errors || []).filter((y) => y.path.startsWith("devices.")); if (!lacks.length) throw e;
      const cards = await api("system/devices"), f = form([...lacks.map((y, i) => ({ k: `c${i}`, label: y.message[0].toUpperCase() + y.message.slice(1), type: "select", req: true, opts: [["", "Escolha a placa"], ["-", "Não usar: a rede fica desligada"], ...cards.map((d) => [d.device, `${d.device} · ${d.mac} · ${d.up ? "com cabo" : "sem cabo"}`])], check: (v, o) => (v !== "-" && lacks.some((_, j) => j !== i && o[`c${j}`] === v) ? "Esta placa já foi escolhida em outra linha." : null) }))], Object.fromEntries(lacks.map((_, i) => [`c${i}`, ""]))), ok = h("button.btn.primary", { type: "submit" }, "Restaurar com estas placas");
      f.el.style.display = ""; f.el.classList.add("stack"); f.el.append(h("div", ok));
      f.el.addEventListener("submit", (ev) => { ev.preventDefault(); const v = f.read(); if (v) busy(ok, () => restore({ ...x, devices: { ...x.devices, ...Object.fromEntries(lacks.map((y, i) => [y.path.slice(8), v[`c${i}`] === "-" ? "" : v[`c${i}`]])) } })); });
      mount(pick, panel("Ligue as placas", f.el, { sub: "O backup é de um computador com outras placas de rede. Nada mudou ainda." })); pick.scrollIntoView({ block: "start" });
    }
  }
  mount(body, h("div.cols", panel("Fazer backup", out.el, { sub: "Um arquivo cifrado com toda a configuração, inclusive usuários, senhas e chaves." }), panel("Restaurar", back.el, { sub: "Os usuários e as senhas do painel também passam a ser os do arquivo." })), pick);
}

// ---------- revisions ----------
function revisions(body, ctx) {
  const box = h("div"); mount(body, panel(null, box, { flush: true, sub: null, foot: "Cada alteração confirmada vira uma revisão. Voltar a uma delas também pede confirmação em 60 segundos." }));
  const view = async (r, b) => busy(b, async () => { const { config } = await api(`revisions/${r.revision}`), list = changes(S.base, config);
    const d = dialog("sheet", `Revisão ${r.revision}`, [kv([["Quando", dateTime(r.ts)], ["Quem", r.user], ["Comentário", r.comment || "–"]]), h("h3", "O que muda se você voltar a ela"), list.length ? table([{ label: "Ação", cell: (c) => tag(c.verb, "info", "edit") }, { label: "Item", full: true, cell: (c) => [h("strong", c.what), c.name && h("span.sub.break", c.name)] }], list) : h("p.muted", "Nada. É igual à configuração atual.")],
      [btn("Fechar", () => d.close()), canEdit() && list.length > 0 && btn("Voltar a esta revisão", (e) => busy(e.currentTarget, async () => { if (waiting()) return toast(HOLD, "warn"); if (!(await send(`revisions/${r.revision}/restore`, {}))) return; d.close(); await loadConfig(); }), { kind: "primary", ic: "undo" })]); });
  const get = () => load(box, () => api("revisions"), (rows) => table([{ label: "Revisão", cell: (r) => [h("strong", r.revision), r.revision === S.revision && [" ", tag("Em uso", "good")]] }, { label: "Quando", cell: (r) => dateTime(r.ts) }, { label: "Quem", cell: (r) => r.user }, { label: "Comentário", full: true, cell: (r) => r.comment || "–" }, { label: "", cls: "act", cell: (r) => btn("Comparar", (e) => view(r, e.currentTarget), { kind: "ghost sm" }) }], rows, { empty: empty("Nenhuma revisão ainda") }), ctx.signal);
  let last; ctx.draw(() => { const k = `${S.revision}${!!S.pending}`; if (k !== last) { last = k; get(); } });
}

// ---------- tools ----------
const isHost = (v) => (!V.ip(v) || !V.domain(v) ? null : "Informe um IP ou um nome, sem espaços.");
const TOOLS = {
  ping: ["Ping", "8.8.8.8"], traceroute: ["Caminho até o destino", "exemplo.com.br"], dns: ["Resolver nome", "exemplo.com.br"], port: ["Testar porta", "192.168.0.10"], speed: ["Velocidade até um computador", "192.168.0.10"], connections: ["Conexões abertas", "192.168.0.104"], wol: ["Ligar computador"], capture: ["Capturar tráfego"],
};
function tools(body, ctx) {
  if (S.session.role !== "admin") return mount(body, panel(null, empty("Somente administradores", "Peça a um administrador para executar os testes de rede.")));
  const out = h("div", { "aria-live": "polite" }, h("p.muted", "Escolha um teste e execute. A resposta aparece aqui.")), is = (...t) => (v) => t.includes(v.tool), cap = is("capture"), onIf = is("wol", "capture");
  const f = form([{ k: "tool", label: "Teste", type: "select", opts: Object.entries(TOOLS).map(([k, t]) => [k, t[0]]) },
    { k: "target", label: "IP ou nome", req: true, ph: TOOLS.ping[1], check: isHost, if: (v) => !onIf(v) }, { k: "speed_note", type: "note", if: is("speed"), label: note("", "Abra antes o programa iperf3 no outro computador, com o comando iperf3 -s. O teste leva uns 10 segundos.") }, { k: "interface", label: "Porta de rede", type: "select", opts: ifOpts(), req: true, if: onIf },
    { k: "port", label: "Porta", type: "number", min: 1, max: 65535, req: true, if: is("port") }, { k: "mac", label: "Endereço MAC do computador", req: true, check: V.mac, ph: "3c:52:82:10:aa:01", if: is("wol") },
    { k: "host", label: "Só deste IP (opcional)", check: V.ip, if: cap }, { k: "cport", label: "Só desta porta (opcional)", type: "number", min: 1, max: 65535, if: cap }, { k: "protocol", label: "Protocolo", type: "select", opts: [[null, "Todos"], ["tcp", "TCP"], ["udp", "UDP"], ["icmp", "ICMP"]], if: cap },
    { k: "seconds", label: "Durante (segundos)", type: "number", min: 1, max: 60, req: true, if: cap }, { k: "packets", label: "Até (pacotes)", type: "number", min: 1, max: 10000, req: true, if: cap, help: "O arquivo .pcap abre no Wireshark." }], { tool: "ping", interface: ifOpts(["lan"])[0]?.[0], seconds: 10, packets: 1000 });
  const go = h("button.btn.primary", { type: "submit" }, "Executar"); f.el.style.display = ""; f.el.classList.add("stack"); f.el.append(h("div", go));
  f.el.addEventListener("change", () => { f.ctl.target.input.placeholder = TOOLS[f.ctl.tool.read()][1] || ""; });
  f.el.addEventListener("submit", async (e) => {
    e.preventDefault(); const v = f.read(); if (!v || go.disabled) return;
    const send = Object.fromEntries({ port: ["target", "port"], wol: ["interface", "mac"], capture: ["interface", "host", "protocol", "seconds", "packets"] }[v.tool]?.map((k) => [k, v[k]]).filter(([, x]) => x) || [["target", v.target]]);
    if (v.tool === "capture") { if (v.cport) send.port = v.cport; return busy(go, async () => { mount(out, note("", `Capturando por até ${v.seconds} segundos…`)); try { await download("tools/capture", send, "captura.pcap"); mount(out, tag("Captura baixada", "good")); } catch (x) { mount(out, note("bad", x.message)); } }); }
    await busy(go, () => load(out, () => api(`tools/${v.tool}`, send), (r) => h("div.stack.tight", tag(r.ok ? "Concluído" : "Sem resposta", r.ok ? "good" : "warn"), h("pre.break", { style: { margin: 0, whiteSpace: "pre-wrap", fontSize: ".8125rem" }, tabindex: 0 }, r.output || "Nada encontrado.")), ctx.signal));
  });
  mount(body, h("div.cols", panel("Testar a rede", f.el, { sub: "O teste parte do próprio ARGOS." }), panel("Resultado", out)));
}
