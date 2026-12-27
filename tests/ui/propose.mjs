// The button "Corrigir" is written twice: here in state.js, and in test_analysis.py, whose tests prove what each correction does.
// This compares the two on generated offices: python tests/ui/proposals.py START COUNT | node propose.mjs
import { createInterface } from "node:readline";
import { propose } from "../../web/js/state.js";
let n = 0, bad = 0;
const sorted = (x) => JSON.stringify(x, (_, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v));
for await (const line of createInterface({ input: process.stdin })) {
  const { id, before, change, after } = JSON.parse(line), twice = () => propose(before, change);
  n++; twice(); const once = sorted(before); twice();
  if (once !== sorted(after) || sorted(before) !== once) { bad++; console.log("FAIL", id); }
}
console.log(`${bad || !n ? "FAIL" : "PASS"} propose: ${n - bad} of ${n} corrections`); process.exitCode = bad || !n ? 1 : 0;
