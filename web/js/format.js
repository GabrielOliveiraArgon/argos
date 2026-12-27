// Formatting and field checks. The server validates everything again; these only answer faster.
const nf = new Intl.NumberFormat("pt-BR", { maximumFractionDigits: 1 });
export const num = (n) => (n == null ? "–" : nf.format(n));
export const compact = (n) => (n == null ? "–" : new Intl.NumberFormat("pt-BR", { notation: "compact", maximumFractionDigits: 1 }).format(n));
export const pct = (n) => (n == null ? "–" : `${nf.format(n)}%`);
export const ms = (n) => (n == null ? "–" : `${n < 10 ? nf.format(n) : Math.round(n)} ms`);
const scaled = (n, base, units) => {
  if (n == null) return "–";
  let i = 0;
  while (Math.abs(n) >= base && i < units.length - 1) { n /= base; i++; }
  return `${n >= 100 ? Math.round(n) : nf.format(n)} ${units[i]}`;
};
export const bps = (n) => scaled(n, 1000, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]);
export const bytes = (n) => scaled(n, 1024, ["B", "KiB", "MiB", "GiB", "TiB"]);
export const data = (n) => scaled(n, 1000, ["B", "kB", "MB", "GB", "TB"]);
/** Every time on the screen is the office's, wherever the computer that shows it thinks it is. */
let zone;
export const setZone = (z) => { try { new Date().toLocaleString("pt-BR", { timeZone: z }); zone = z; } catch { zone = undefined; } };
const date = (ts, opt) => (ts ? new Date(ts * 1000).toLocaleString("pt-BR", { timeZone: zone, ...opt }) : "–");
const wall = (ts) => new Date(ts * 1000).toLocaleString("sv", { timeZone: zone }).replace(" ", "T");   // sv writes AAAA-MM-DD HH:MM:SS
export const day = (ts) => wall(ts).slice(0, 10);
/** The instant of an office date and time, "2026-12-26T08:00". */
export const instant = (v) => { const t = Date.parse(v + "Z") / 1000; return t - (Date.parse(wall(t) + "Z") / 1000 - t); };
export const tick = (ts, long) => date(ts, long ? { day: "2-digit", month: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
export const time = (ts) => date(ts, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
export const dateTime = (ts) => date(ts, { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
export const stamp = (ts) => (day(ts) === day(Date.now() / 1000) ? time(ts) : date(ts, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }));
export function duration(s) {
  if (s == null) return "–";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : m ? `${m} min` : `${Math.floor(s)} s`;
}
export const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;

export const isIp4 = (v) => /^(\d{1,3})(\.\d{1,3}){3}$/.test(v) && v.split(".").every((x) => +x <= 255 && String(+x) === x);
export const isIp6 = (v) => { if (!/^[0-9a-f:.]+$/i.test(v) || !v.includes(":")) return false; try { return !!new URL(`http://[${v}]/`); } catch { return false; } };
export const isIp = (v) => isIp4(v) || isIp6(v);
const isPrefixed = (v) => { const [a, p, x] = v.split("/"); return x === undefined && /^\d{1,3}$/.test(p ?? "") && ((isIp4(a) && +p <= 32) || (isIp6(a) && +p <= 128)); };
export const isPort = (v) => { const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(v); return !!m && +m[1] >= 1 && +(m[2] ?? m[1]) <= 65535 && +m[1] <= +(m[2] ?? m[1]); };
const DOMAIN = /^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/;
// Accepts what people paste: a whole address, a trailing dot, capitals, accents.
export function domainOf(v) {
  v = v.trim().toLowerCase();
  try { if (/^[a-z]+:\/\//.test(v)) v = new URL(v).hostname; else if (/[^\x00-\x7f]/.test(v)) v = new URL(`http://${v.replace(/^\*\./, "")}`).hostname; } catch { /* checked below */ }
  return v.replace(/[/?#].*$/, "").replace(/\.$/, "");
}
export const isDomain = (v) => v.length <= 253 && DOMAIN.test(v);

const isMac = (v) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v);
const each = (test, msg) => (v) => { const bad = [].concat(v).find((x) => x && !test(x)); return bad ? `“${bad}” ${msg}` : null; };
/** "08:00 às 12:00 e 13:00 às 18:00" */
export const hours = (s) => [`${s.start}-${s.end}`, ...(s.also || [])].map((x) => x.replace("-", " às ")).join(" e ");
export const V = {
  ip: each(isIp, "não é um endereço IP."),
  ip4: each(isIp4, "não é um endereço IPv4."),
  net: each((v) => isIp(v) || isPrefixed(v), "não é um IP nem uma rede (ex.: 192.168.0.0/24)."),
  who: each((v) => isIp(v) || isPrefixed(v) || isMac(v), "não é um IP, uma rede nem um MAC (ex.: 3c:52:82:10:aa:01)."),
  spans: each((v) => /^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$/.test(v), "não é um horário (ex.: 13:00-18:00)."),
  cidr: each(isPrefixed, "precisa do prefixo (ex.: 192.168.0.1/24)."),
  port: each(isPort, "não é uma porta nem uma faixa (ex.: 443 ou 5000-5100)."),
  domain: each((v) => isDomain(domainOf(v)), "não é um domínio válido."),
  mac: each(isMac, "não é um endereço MAC (ex.: 3c:52:82:10:aa:01)."),
};
