"use strict";
for (const scan of document.querySelectorAll(".scan")) {
  const body = scan.querySelector(".hosts tbody");
  if (!body) continue;
  const rows = [...body.querySelectorAll("tr.row")];
  const detail = new Map(rows.map((r) => [r, r.nextElementSibling]));
  const field = (name) => scan.querySelector(`[name=${name}]`);
  const count = scan.querySelector(".count");
  const empty = scan.querySelector(".empty");

  const filter = () => {
    const words = field("q").value.toLowerCase().split(/\s+/).filter(Boolean);
    const pri = field("priority").value, web = field("web").value, fresh = field("new");
    let shown = 0;
    for (const r of rows) {
      const d = r.dataset;
      const ok = words.every((w) => d.text.includes(w)) && (!pri || d.priority === pri) &&
        (!web || (web === "any" ? d.code !== "0" : web === "none" ? d.code === "0" : d.code[0] === web)) &&
        (!fresh || !fresh.checked || d.new === "true");
      r.hidden = !ok;
      detail.get(r).hidden = !ok || r.querySelector("button").getAttribute("aria-expanded") !== "true";
      if (ok) shown++;
    }
    count.textContent = shown === rows.length ? `${shown} hosts` : `${shown} of ${rows.length} hosts`;
    empty.hidden = shown > 0;
  };
  scan.querySelector(".filters").addEventListener("input", filter);
  scan.querySelector(".filters").addEventListener("submit", (e) => e.preventDefault());

  body.addEventListener("click", (e) => {
    const b = e.target.closest(".host button");
    if (!b) return;
    const open = b.getAttribute("aria-expanded") !== "true";
    b.setAttribute("aria-expanded", open);
    detail.get(b.closest("tr")).hidden = !open;
  });

  for (const b of scan.querySelectorAll(".hosts th button")) {
    b.addEventListener("click", () => {
      const th = b.closest("th"), key = b.dataset.key, number = b.dataset.number === "1";
      const first = number ? "descending" : "ascending", second = number ? "ascending" : "descending";
      const dir = th.getAttribute("aria-sort") === first ? second : first;
      for (const x of scan.querySelectorAll(".hosts th")) x.removeAttribute("aria-sort");
      th.setAttribute("aria-sort", dir);
      const sign = dir === "ascending" ? 1 : -1;
      rows.sort((x, y) => sign * (number ? x.dataset[key] - y.dataset[key] : x.dataset[key].localeCompare(y.dataset[key])));
      for (const r of rows) body.append(r, detail.get(r));
    });
  }
  filter();
}
