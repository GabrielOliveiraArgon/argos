// WCAG AA over the colour tokens of web/css/app.css, in both themes.
import { readFileSync } from "node:fs";
const css = readFileSync(new URL("../../web/css/app.css", import.meta.url), "utf8"), T = [{}, {}];
for (const [, name, value] of css.matchAll(/--([\w-]+): ([^;]+);/g)) { const m = /^light-dark\((#\w{6}), (#\w{6})\)$/.exec(value), one = /^#\w{6}$/.exec(value); if (m || one) { T[0][name] = m ? m[1] : value; T[1][name] = m ? m[2] : value; } }
const lum = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((s, c, i) => s + c * [0.2126, 0.7152, 0.0722][i], 0);
const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const text = [...["bg", "surface", "raised", "hover", "accent-soft"].flatMap((b) => [["text", b], ["muted", b]]), ...["bg", "surface", "raised", "accent-soft"].map((b) => ["accent", b]), ["on-accent", "accent"], ["on-accent", "accent-hover"], ["side-text", "side"], ["side-muted", "side"], ["side-text", "side-active"], ...["good", "warn", "bad"].flatMap((c) => [[c, "surface"], [c, "bg"], [c, c + "-soft"]]), ["text", "warn-soft"], ["text", "bad-soft"]];
const shape = [["border-input", "surface"], ["border-input", "bg"], ["accent", "bg"], ["s1", "surface"], ["s2", "surface"], ["s3", "surface"], ["bronze", "side"], ["good", "surface"]];
let bad = 0, n = 0;
for (const [pairs, min] of [[text, 4.5], [shape, 3]]) for (const [f, b] of pairs) T.forEach((t, i) => { n++; const r = ratio(t[f], t[b]); if (!(r >= min)) { bad++; console.log(`FAIL contrast ${["light", "dark"][i]}: ${f} on ${b} is ${r.toFixed(2)}, needs ${min}`); } });
T.forEach((t) => { n++; if (ratio("#ffffff", t["bad-fill"]) < 4.5) { bad++; console.log("FAIL contrast: white on bad-fill"); } });
console.log(`${bad ? "FAIL" : "PASS"} contrast: ${n - bad} of ${n} pairs`); process.exitCode = bad ? 1 : 0;
