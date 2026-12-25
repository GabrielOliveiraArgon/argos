export class ApiError extends Error {
  constructor(message, { status = 0, code = "", errors = [] } = {}) { super(message); Object.assign(this, { status, code, errors }); }
}
const FALLBACK = { 403: "Seu usuário não tem permissão para isso.", 404: "Não encontrado.", 409: "A configuração mudou em outro lugar.", 429: "Muitas tentativas. Espere um pouco e tente de novo." };

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
/** A read that gets no answer is repeated by itself. A write never is, unless `again` says it changes nothing: the first one may have arrived. */
export async function api(path, body, { method, headers, again } = {}) {
  const write = body !== undefined || method === "POST", repeat = again || (!write && !method);
  for (const pause of [600, 2000]) {
    try { return await once(path, body, { method, headers, write, repeat }); } catch (e) { if (!repeat || e.code !== "offline" || e.slow) throw e; }
    await wait(pause);
  }
  return once(path, body, { method, headers, write, repeat });
}
async function once(path, body, { method, headers, write, repeat }) {
  let r, data;
  try {
    r = await fetch("/api/" + path, {
      method: method || (write ? "POST" : "GET"), credentials: "same-origin", cache: "no-store",
      headers: { ...(write ? { "Content-Type": "application/json", "X-Argos": "1" } : {}), ...headers },
      body: write ? JSON.stringify(body ?? {}) : undefined, signal: repeat ? AbortSignal.timeout(30000) : undefined,
    });
    data = await r.json().catch((e) => { if (r.ok && repeat) throw e; return null; });
  } catch (e) {
    throw Object.assign(new ApiError(repeat ? "O ARGOS não respondeu. Verifique se este computador ainda alcança o firewall." : "O ARGOS não respondeu, e não dá para saber se o pedido chegou. Confira a situação antes de repetir.", { code: "offline" }), { slow: e.name === "TimeoutError" });
  }
  if (r.ok) return data;
  const e = data?.error || {};
  const err = new ApiError(e.message || FALLBACK[r.status] || `O ARGOS respondeu com o erro ${r.status}.`, { status: r.status, code: e.code, errors: e.errors || data?.errors || [] });
  if (r.status === 401 && !/^(login|setup)/.test(path)) dispatchEvent(new CustomEvent("argos:expired"));
  throw err;
}
export const qs = (o) => { const p = new URLSearchParams(Object.entries(o).filter(([, v]) => v != null && v !== "")); return p.size ? `?${p}` : ""; };
/** Save the file a route answers with. With a body it is a POST. */
export async function download(path, body, name) {
  const r = await fetch("/api/" + path, { credentials: "same-origin", ...(body && { method: "POST", headers: { "Content-Type": "application/json", "X-Argos": "1" }, body: JSON.stringify(body) }) }).catch(() => null);
  if (!r?.ok) throw new Error((await r?.json().catch(() => null))?.error?.message || "O ARGOS não respondeu. Tente de novo.");
  const url = URL.createObjectURL(await r.blob()); Object.assign(document.createElement("a"), { href: url, download: name }).click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
}
