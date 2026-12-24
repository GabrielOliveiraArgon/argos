export class ApiError extends Error {
  constructor(message, { status = 0, code = "", errors = [] } = {}) { super(message); Object.assign(this, { status, code, errors }); }
}
const FALLBACK = { 403: "Seu usuário não tem permissão para isso.", 404: "Não encontrado.", 409: "A configuração mudou em outro lugar.", 429: "Muitas tentativas. Espere um pouco e tente de novo." };

export async function api(path, body, { method, headers } = {}) {
  const write = body !== undefined || method === "POST";
  let r;
  try {
    r = await fetch("/api/" + path, {
      method: method || (write ? "POST" : "GET"), credentials: "same-origin", cache: "no-store",
      headers: { ...(write ? { "Content-Type": "application/json", "X-Argos": "1" } : {}), ...headers },
      body: write ? JSON.stringify(body ?? {}) : undefined,
    });
  } catch { throw new ApiError("O ARGOS não respondeu. Verifique se este computador ainda alcança o firewall.", { code: "offline" }); }
  const data = await r.json().catch(() => null);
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
