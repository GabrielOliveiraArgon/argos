// Shared by the screens that edit lists of the configuration.
import { h, ask, btn, iconBtn, note, toast, toggle } from "./ui.js";
import { S, edit, canEdit, dropItem } from "./state.js";

export const tryEdit = (change) => edit(change).catch((e) => { toast([e.message, ...(e.errors || []).map((x) => x.message)].join(" "), "bad"); throw e; });
/** Ask, then drop an item. list: (config) => array */
export async function removeItem(what, list, id) {
  if (await ask("Remover", `${what} será removido quando você aplicar as alterações.`, "Remover")) tryEdit((c) => dropItem(list(c), id)).catch(() => {});
}
/** On/off switch for the item with this id. */
export const onOff = (what, list, item) => toggle(`${what} ligado`, item.enabled, (on, el) => tryEdit((c) => { list(c).find((x) => x.id === item.id).enabled = on; }).catch(() => { el.checked = !on; }), { disabled: !canEdit(), "data-k": "sw" + item.id });
/** The last column: edit and remove. */
export const actions = (what, list, item, open) => canEdit() && [iconBtn("edit", `Editar ${what}`, () => open(item), { k: "e" + item.id }), iconBtn("trash", `Remover ${what}`, () => removeItem(what, list, item.id), { k: "x" + item.id })];
export const addBtn = (label, run, kind = "primary") => canEdit() && btn(label, run, { kind, ic: "plus", k: "add:" + label });
/** What to show above settings that do nothing until their package is here. */
export const needs = (id, name) => !S.base.packages.includes(id) && note("warn", h("strong", `Instale o pacote ${name} para usar esta parte`), h("p", "Você já pode preencher. Nada funciona até a instalação terminar. ", h("a", { href: "#/pacotes" }, "Abrir Pacotes")));
