// The configuration as a draft: every edit is validated by the server, then waits in the change bar.
import { api, ApiError } from "./api.js";
import { h, btn, dialog, note } from "./ui.js";
import { isIp4, setZone } from "./format.js";

export const S = { session: null, base: null, draft: null, revision: 0, pending: null, writable: false, reason: "", status: null, statusError: null, skew: 0, live: false, warnings: [], fixes: [] };
const bus = new EventTarget();
export const emit = (name, detail) => bus.dispatchEvent(new CustomEvent(name, { detail }));
export const on = (name, fn, signal) => bus.addEventListener(name, (e) => fn(e.detail), { signal });
export const now = () => Date.now() / 1000 + S.skew;
/** What an editor changes on the screen that is open. The server decides; this only hides what it would refuse. */
const AREA = { regras: "firewall", nat: "firewall", grupos: "firewall", sites: "dns", aparelhos: "devices", "rede/dhcp": "dhcp", "rede/aparelhos": "dhcp", vpn: "vpn", banda: "qos", portal: "portal" };
const mine = () => { const [a, b] = location.hash.replace(/^#\/?/, "").split("/"), u = S.base?.system.users.find((x) => x.username === S.session.user); return u?.role === "editor" && u.areas.includes(AREA[a] || AREA[`${a}/${b}`]); };
export const canEdit = () => S.writable && !S.pending && (S.session?.role === "admin" || S.session?.role === "editor" && mine());

/** May this user see which computer asked for each site? The server decides; this only avoids asking in vain. */
export const seesClients = () => S.session?.role === "admin" || !!S.base?.system.users.find((u) => u.username === S.session?.user)?.site_reports;

export async function loadConfig() {
  const r = await api("config"); setZone(r.config.system.timezone);
  Object.assign(S, { base: r.config, draft: structuredClone(r.config), revision: r.revision, pending: r.pending, writable: r.writable, reason: r.writable_reason, warnings: [], fixes: [] });
  emit("draft");
}
/** What the draft would bring that is wrong or contradictory, as argos/analysis.py sees it. Tips are left for the self-diagnosis. */
export const conflicts = () => (S.draft && changes().length ? S.warnings.filter((f) => f.level !== "info") : []);
/** What the screens that replace the whole configuration say while something waits. */
export const HOLD = "Aplique ou descarte antes as alterações que estão aguardando.";
export const waiting = () => changes().length > 0 || !!S.pending;
/** Typed in a settings form and not saved yet, by form: {v: the values, start: what they were}. It outlives a redraw of the screen, and leaving asks first. */
export const typed = new Map();
/** The same person signed in again: what was waiting stays. If somebody applied something meanwhile, applying says so. */
export async function rejoin() {
  if (!changes().length) return loadConfig();
  const r = await api("config"); Object.assign(S, { pending: r.pending, writable: r.writable, reason: r.writable_reason }); emit("draft");
}
export function setStatus(s) { S.status = s; S.statusError = null; if (s.time) S.skew = s.time - Date.now() / 1000; emit("status", s); }

/** A new item may name only what it sets; the screens read every list the model has. */
const complete = (r) => { r.interfaces ??= []; r.out_interfaces ??= []; for (const k of ["source", "destination"]) r[k] = { addresses: [], address_aliases: [], ports: [], port_aliases: [], invert: false, ...r[k] }; };
/** Change the draft. Throws ApiError with the server's reasons and keeps the old draft when invalid. */
let queue = Promise.resolve();
export function edit(change) {
  const run = queue.then(async () => {
    if (!canEdit()) throw new ApiError(S.pending ? "Confirme ou desfaça a alteração em teste antes de editar." : S.reason || "Seu usuário só pode consultar.");
    const next = structuredClone(S.draft), base = S.base;
    change(next); next.firewall.rules.forEach(complete); for (const p of next.dns.policies) for (const k of ["clients", "blocklists", "blocked_domains", "allowed_domains", "blocked_patterns", "blocked_services", "allowed_addresses"]) p[k] ??= [];
    const r = await api("config/validate", { config: next }, { again: true });
    if (!r.ok) throw new ApiError("Esta alteração não é válida.", { errors: r.errors });
    if (!S.base) return;                             // signed out meanwhile
    if (S.base !== base) throw new ApiError("A configuração mudou enquanto você editava. Confira e faça de novo.");
    S.draft = next; S.warnings = r.warnings || []; emit("draft");
  });
  queue = run.catch(() => {});
  return run;
}
/** Put a proposal of the server in the draft. The same steps in argos/analysis.py: set, before, drop, put, path. */
export function propose(c, change) {
  const at = (path) => path.split(".").reduce((x, k) => x[k], c);
  for (const op of change.ops) {
    if (op.path) { const keys = op.path.split("."), last = keys.pop(); keys.reduce((x, k) => x[k], c)[last] = op.value; continue; }
    const list = at(op.list);
    if (op.put) { if (!list.some((x) => x.id === op.put.id)) list.push(op.put); continue; }
    const i = list.findIndex((x) => x.id === op.id); if (i < 0) throw new ApiError("Esse item não existe mais. Verifique de novo.");
    if (op.set) Object.assign(list[i], op.set);
    if (op.drop) for (const [k, gone] of Object.entries(op.drop)) list[i][k] = list[i][k].filter((v) => !gone.includes(v));
    if (op.before) { const to = list.findIndex((x) => x.id === op.before); if (to < 0) throw new ApiError("Esse item não existe mais. Verifique de novo."); if (to < i) list.splice(to, 0, ...list.splice(i, 1)); }
  }
}
/** Resolves when every edit already started is in the draft (or refused). */
export const settled = () => queue;
/** Where this very panel will answer after the draft is applied: null while the address stays, "" when it leaves with no other in its place. */
export function movesTo(a = S.base, b = S.draft) {
  const node = S.status?.node, ip = (x) => (x || "").split("/")[0], here = location.hostname.replace(/^\[|\]$/g, "");
  const all = (c) => [...(c.ha.enabled ? c.ha.virtual_ips : []).map((v) => ({ id: "vip " + v.id, ips: [ip(v.address)] })), ...c.interfaces.filter((i) => i.enabled).map((i) => ({ id: i.id, ips: (i.addresses?.[node] || []).map(ip) }))];
  const old = all(a).find((x) => x.ips.includes(here)); if (!old || all(b).some((x) => x.ips.includes(here))) return null;
  return all(b).find((x) => x.id === old.id)?.ips[0] || "";
}
/** Virtual IPs of the pair left out of the network of their own port. Computers with an address of the new network would find no way out. */
export function strayVips(c = S.draft) {
  const num = (a) => a.split(".").reduce((n, x) => n * 256 + Number(x), 0), v4 = (a) => !a.includes(":");
  return !c.ha.enabled ? [] : c.ha.virtual_ips.filter((v) => {
    const i = c.interfaces.find((x) => x.id === v.interface), nets = Object.values(i?.addresses || {}).flat().filter(v4), ip = v.address.split("/")[0];
    return v.enabled && v4(ip) && ["lan", "opt"].includes(i?.role) && nets.length > 0 && !nets.some((n) => { const [a, bits] = n.split("/"), size = 2 ** (32 - bits); return Math.floor(num(a) / size) === Math.floor(num(ip) / size); });
  }).map((v) => v.address.split("/")[0]);
}
export function discard() { S.draft = structuredClone(S.base); S.warnings = []; S.fixes = []; emit("draft"); }
/** Send a change of the whole configuration. When it would cut off this very computer the person decides; null means they went back. */
export async function send(path, body, back = "Voltar sem aplicar") {
  try { return await api(path, body); }
  catch (e) {
    if (e.code !== "self_lockout") throw e;
    const yes = await new Promise((done) => {
      let go = false;
      const d = dialog("box", "Este computador perderia o acesso", [h("p", e.message), h("p.muted", "Nada mudou ainda.")], [btn("Continuar mesmo assim", () => { go = true; d.close(); }), btn(back, () => d.close(), { kind: "primary", k: "back" })]);
      d.querySelector('[data-k="back"]').focus();
      d.addEventListener("close", () => done(go));
    });
    return yes ? api(path + "?allow_lockout=true", body) : null;
  }
}
/** Applying can cut the very connection that carries the answer. Ask what is in test instead of sending it twice. */
async function arrived() {
  for (let i = 0; i < 5; i++) {
    const p = await api("config").then((c) => c.pending, () => null);
    if (p?.revision > S.revision) return { revision: p.revision, confirm_by: p.expires_at };
    await new Promise((done) => setTimeout(done, 1500));
  }
  return null;
}
/** False when the person went back. */
export async function apply(comment) {
  let r;
  try { r = await send("config/apply", { base_revision: S.revision, config: S.draft, comment }); } catch (e) { r = e.code === "offline" && (await arrived()); if (!r) throw e; }
  if (!r) return false;
  await loadConfig();
  S.pending ||= { revision: r.revision, expires_at: r.confirm_by }; emit("draft"); return true;
}
export async function confirm() {
  const { revision } = S.pending;
  try { await api("config/confirm", {}); }
  catch (e) {
    if (e.code !== "offline") throw e;
    const c = await api("config");
    if (c.pending?.revision === revision) await api("config/confirm", {});
    else if (c.revision < revision) { await loadConfig(); throw new ApiError(`A revisão ${revision} não foi confirmada a tempo e foi desfeita.`); }
  }
  await loadConfig();
}
export async function rollback() { if (!(await send("config/rollback", {}, "Voltar sem desfazer"))) return false; await loadConfig(); return true; }

export const newId = (p) => p + "_" + [...crypto.getRandomValues(new Uint8Array(4))].map((b) => b.toString(16).padStart(2, "0")).join("");
export const saveItem = (list, item) => { const i = list.findIndex((x) => x.id === item.id); i < 0 ? list.push(item) : (list[i] = item); };
export const dropItem = (list, id) => { const i = list.findIndex((x) => x.id === id); if (i >= 0) list.splice(i, 1); };

const ROLE = { lan: "Rede interna", wan: "Internet", sync: "Sincronização", opt: "Rede extra", vpn: "VPN" };
export const roleName = (r) => ROLE[r];
/** The declared interfaces plus one per VPN whose package is installed, as Config.all_interfaces() does. */
export const allIfs = (c = S.draft) => [...c.interfaces, ...[["wireguard", c.vpn?.wireguard], ["openvpn", c.vpn?.openvpn], ["openvpn", c.vpn?.openvpn_links || []], ["ipsec", c.vpn?.ipsec]]
  .flatMap(([pkg, list]) => (c.packages?.includes(pkg) ? list : []).map((t) => ({ id: `vpn_${t.id}`, role: "vpn", enabled: t.enabled, description: t.description || `VPN ${t.id}`, addresses: {} })))];
export const ifName = (id, c = S.draft) => { const i = allIfs(c).find((x) => x.id === id); return i ? i.description || i.id.toUpperCase() : id; };
export const gwName = (id, c = S.draft) => { const g = c.gateways.find((x) => x.id === id); return g ? g.description || g.id : id; };
export const ifOpts = (roles) => allIfs().filter((i) => !roles || roles.includes(i.role)).map((i) => [i.id, ifName(i.id)]);

const LISTS = [
  ["interfaces", "Interface", (x) => x.description || x.id], ["gateways", "Link", (x) => x.description || x.id], ["static_routes", "Rota", (x) => x.network],
  ["firewall.aliases", "Grupo", (x) => x.description || x.id], ["firewall.rules", "Regra", (x) => x.description || x.id], ["firewall.port_forwards", "Redirecionamento", (x) => x.description || (x.external_port ? `porta ${x.external_port}` : x.protocol.toUpperCase())],
  ["firewall.outbound", "NAT de saída", (x) => x.description || x.id], ["dns.blocklists", "Lista de bloqueio", (x) => x.name], ["dns.policies", "Política de sites", (x) => x.name],
  ["dns.records", "Nome local", (x) => x.name], ["dhcp", "Faixa DHCP", (x) => `${x.range_start} a ${x.range_end}`], ["dhcp_relays", "Repasse de DHCP", (x) => x.servers.join(", ")], ["ha.virtual_ips", "IP virtual", (x) => x.address], ["system.users", "Usuário", (x) => x.username],
  ["firewall.one_to_one", "NAT um para um", (x) => x.description || x.external], ["dns.forward_zones", "Domínio encaminhado", (x) => x.domain],
  ["vpn.wireguard", "VPN WireGuard", (x) => x.description || x.id], ["vpn.openvpn", "VPN OpenVPN", (x) => x.description || x.id], ["vpn.openvpn_links", "Conexão OpenVPN", (x) => x.description || x.id], ["vpn.ipsec", "VPN IPsec", (x) => x.description || x.id],
  ["qos.classes", "Classe de banda", (x) => x.description || x.id], ["qos.limits", "Limite de banda", (x) => x.description || x.clients.join(", ")],
  ["devices.known", "Aparelho", (x) => x.name], ["devices.people", "Pessoa", (x) => x.name],
  ["services.ddns", "DNS dinâmico", (x) => x.hostname], ["services.load_balancers", "Balanceador", (x) => x.description || x.id],
];
const SECTIONS = { packages: "Pacotes", devices: "Opções de aparelhos", firewall: "Opções do firewall", dns: "Opções do DNS", vpn: "VPN", qos: "Controle de banda", ids: "Detecção de intrusão", portal: "Portal de visitantes", services: "Serviços", routing: "Roteamento e acesso", ha: "Alta disponibilidade", system: "Opções do sistema" };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const dig = (o, p) => p.split(".").reduce((x, k) => x[k], o);
const key = (x) => x.id ?? x.username;

/** What differs between two configurations, for people: [{verb, what, name}] */
export function changes(a = S.base, b = S.draft) {
  const out = []; if (!a || !b) return out;            // signed out meanwhile
  for (const [path, what, name] of LISTS) {
    const A = dig(a, path), B = dig(b, path), old = new Map(A.map((x) => [key(x), x])), cur = new Set(B.map(key));
    for (const x of B) {
      const o = old.get(key(x));
      if (!o) out.push({ verb: "Criar", what, name: name(x) });
      else if (!same(o, x)) {
        const more = path === "dns.policies" ? ["blocked_domains", "allowed_domains"].flatMap((k) => { const s = new Set(o[k]), t = new Set(x[k]), add = x[k].filter((d) => !s.has(d)), del = o[k].filter((d) => !t.has(d)), v = k[0] === "b" ? "bloquear" : "liberar"; return [add.length && `${v} ${add.slice(0, 3).join(", ")}${add.length > 3 ? ` e mais ${add.length - 3}` : ""}`, del.length && `parar de ${v} ${del.slice(0, 3).join(", ")}${del.length > 3 ? ` e mais ${del.length - 3}` : ""}`]; }).filter(Boolean).join("; ") : "";
        out.push({ verb: "enabled" in x && o.enabled !== x.enabled && same({ ...o, enabled: 0 }, { ...x, enabled: 0 }) ? (x.enabled ? "Ligar" : "Desligar") : "Alterar", what, name: name(x) + (more && ` (${more})`) });
      }
    }
    for (const x of A) if (!cur.has(key(x))) out.push({ verb: "Remover", what, name: name(x) });
    const keep = A.filter((x) => cur.has(key(x))).map(key);
    if (!same(keep, B.filter((x) => old.has(key(x))).map(key))) out.push({ verb: "Reordenar", what, name: "nova ordem de avaliação" });
  }
  for (const [s, label] of Object.entries(SECTIONS)) {
    const strip = (c) => Array.isArray(c[s]) ? c[s] : Object.fromEntries(Object.entries(c[s]).filter(([k]) => !LISTS.some(([p]) => p === `${s}.${k}`)));
    if (!same(strip(a), strip(b))) out.push({ verb: "Alterar", what: label, name: "" });
  }
  return out;
}

/** The networks whose gateway changes address: every computer there loses the internet until it gets a new one. null: none does. */
export function gatewayNote(before, after) {
  const gate = (c, i) => { const v = c.ha.enabled ? c.ha.virtual_ips.filter((x) => x.interface === i.id).map((x) => x.address) : []; return (v.length ? v : i.addresses.a || []).filter((a) => isIp4(a.split("/")[0])); };
  const range = (a) => { const [ip, bits] = a.split("/"), n = ip.split(".").reduce((x, p) => x * 256 + +p, 0), size = 2 ** (32 - bits), net = n - n % size; return `${[24, 16, 8, 0].map((s) => Math.floor(net / 2 ** s) % 256).join(".")}/${bits} (gateway ${ip})`; };
  const list = before.interfaces.filter((i) => i.enabled && ["lan", "opt"].includes(i.role)).flatMap((i) => {
    const j = after.interfaces.find((x) => x.id === i.id) || after.interfaces.find((x) => x.device === i.device), a = gate(before, i), b = j ? gate(after, j) : [];
    return a.length && b.length && !a.some((x) => b.includes(x)) ? [`${ifName(i.id, before)}: da faixa ${a.map(range).join(", ")} para ${b.map(range).join(", ")}`] : [];
  });
  return list.length ? note("warn", h("strong", "Os computadores vão ficar sem internet até pegar um IP novo"), h("ul", list.map((x) => h("li", x))),
    h("p", "Faça fora do expediente. Depois, desligue e ligue a rede de cada computador. Os que têm IP fixo precisam ser mudados à mão.")) : null;
}
