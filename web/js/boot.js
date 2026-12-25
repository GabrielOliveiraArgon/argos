// A file lost on the way must not leave the person on a page that never opens.
import("./app.js").catch((e) => {
  console.error(e);
  document.querySelector("#app").replaceChildren(Object.assign(document.createElement("p"), { className: "boot", textContent: "O painel não carregou inteiro. Tentando de novo…" }));
  setTimeout(() => location.reload(), 4000);
});
