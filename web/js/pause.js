// The break of the site filter: the band every screen shows while it lasts, and the button that starts it.
import { h, mount, btn, icon, sheet, note, busy, toast } from "./ui.js";
import { api } from "./api.js";
import { S, on, now, setStatus } from "./state.js";
import { duration } from "./format.js";

const left = () => (S.status?.dns_paused_until || 0) - now();
const mine = () => S.session?.role === "admin" && !["backup", "fault"].includes(S.status?.ha_role);   // the server takes it only on the main firewall
const refresh = async () => setStatus(await api("status"));

/** A band with the time left. It lives outside the pages, so no screen can hide it. */
export function pauseBand(signal) {
  const el = h("div"), time = h("strong.tn"); let shown = "";
  const resume = (e) => busy(e.currentTarget, async () => { await api("dns/pause", undefined, { method: "DELETE", headers: { "X-Argos": "1" } }); await refresh(); toast("O filtro de sites voltou a funcionar."); });
  const tick = () => {
    const s = left(), show = s > 0 && (mine() ? "mine" : "seen");
    if (show) time.textContent = duration(s >= 60 ? Math.ceil(s / 60) * 60 : s);
    if (show !== shown) mount(el, show && h("section.pauseband", { "aria-label": "Filtro de sites pausado" }, icon("pause"), h("p", "Filtro de sites pausado para toda a rede. Volta sozinho em ", time, "."), mine() && btn("Voltar a filtrar agora", resume, { kind: "sm", k: "resume" })));
    shown = show;
  };
  on("status", tick, signal); const t = setInterval(tick, 1000); signal.addEventListener("abort", () => clearInterval(t));
  return el;
}

/** "Pausar o filtro", for as long as there is a filter to pause. */
export function pauseButton(signal) {
  const el = h("div"); let shown = null;
  const paint = () => { const show = mine() && S.base.dns.enabled && !(left() > 0); if (show !== shown) mount(el, show && btn("Pausar o filtro", open, { ic: "pause", k: "pause" })); shown = show; };
  on("status", paint, signal); on("draft", paint, signal); paint();
  return el;
}
const open = () => sheet("Pausar o filtro de sites", [
  { k: "minutes", label: "Por quanto tempo", type: "seg", opts: [[5, "5 minutos"], [15, "15 minutos"], [30, "30 minutos"], [60, "1 hora"], [0, "Outro"]] },
  { k: "other", label: "Minutos", type: "number", min: 1, max: 1440, req: true, if: (v) => v.minutes === 0, help: "Até 1440, que são 24 horas." },
], { minutes: 15 }, async (v) => { await api("dns/pause", { minutes: v.minutes || v.other }); await refresh(); }, { label: "Pausar agora",
  intro: note("warn", h("strong", "Vale para toda a rede, na hora"), h("p", "Todos os grupos passam a abrir sites bloqueados, inclusive quem só acessa os liberados. Golpes e vírus continuam bloqueados, e os aparelhos bloqueados também. O filtro volta sozinho no fim do prazo.")) });
