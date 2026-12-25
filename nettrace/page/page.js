"use strict";
/* Everything on the page can be read without this script. It adds zoom, the time line, search and the puzzle. */
const all = (s, root = document) => [...root.querySelectorAll(s)];
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;

for (const box of all(".lanes")) {
  const t0 = +box.dataset.from, tracks = all("svg.track", box), times = all(".times span", box), axis = box.querySelector(".times");
  let view = [0, +box.dataset.total], frame;
  const clock = (s, exact) => new Date((t0 + s) * 1000).toISOString().slice(11, exact ? 19 : 16);
  const draw = () => {
    for (const t of tracks) t.setAttribute("viewBox", `${view[0]} 0 ${view[1] - view[0]} 22`);
    times.forEach((el, i) => { el.textContent = clock(view[0] + (view[1] - view[0]) * i / 2, view[1] - view[0] < 1200); });
  };
  const go = to => {
    cancelAnimationFrame(frame);
    const from = view, began = performance.now(), wide = v => Math.log(v[1] - v[0]);
    const step = now => {
      const k = still ? 1 : Math.min(1, (now - began) / 500), ease = 1 - (1 - k) ** 3;
      // Zoom at an even speed: change the width by a ratio, and move the left edge along with it.
      const w = Math.exp(wide(from) + (wide(to) - wide(from)) * ease), dw = (from[1] - from[0]) - (to[1] - to[0]);
      const left = Math.abs(dw) < 1e-6 ? to[0] : to[0] + (from[0] - to[0]) * (w - (to[1] - to[0])) / dw;
      view = k < 1 ? [left, left + w] : to;
      draw();
      if (k < 1) frame = requestAnimationFrame(step);
    };
    step(began);
  };
  const zoom = box.parentElement.querySelector(".zoom");
  if (zoom) {
    zoom.hidden = false;
    for (const b of all("button", zoom)) b.onclick = () => {
      for (const o of all("button", zoom)) o.setAttribute("aria-pressed", o === b);
      go([+b.dataset.a, +b.dataset.b]);
    };
  }
  // A line under the pointer shows the exact time.
  const hair = document.createElement("span");
  hair.className = "hair"; hair.hidden = true; hair.setAttribute("aria-hidden", "true"); box.append(hair);
  box.addEventListener("pointermove", ev => {
    if (ev.pointerType === "touch") return;
    const r = axis.getBoundingClientRect(), x = ev.clientX - r.left;
    hair.hidden = !ev.target.closest(".lane") || x < 0 || x > r.width;
    box.classList.toggle("timed", !hair.hidden);
    if (hair.hidden) return;
    box.style.setProperty("--x", `${ev.clientX - box.getBoundingClientRect().left}px`);
    hair.textContent = clock(view[0] + (view[1] - view[0]) * x / r.width, true);
  });
  box.addEventListener("pointerleave", () => { hair.hidden = true; box.classList.remove("timed"); });
}

for (const find of all(".find")) {
  const rows = all("tbody tr", find.parentElement);
  find.hidden = false;
  find.querySelector("input").oninput = ev => {
    const want = ev.target.value.toLowerCase().replaceAll("[.]", ".").trim();
    for (const r of rows) r.hidden = !r.textContent.toLowerCase().replaceAll("[.]", ".").includes(want);
  };
}

const puzzle = document.querySelector(".puzzle");
if (puzzle) {
  const answer = puzzle.querySelector(".answer"), title = answer.querySelector("h2"), why = answer.querySelector(".why"), again = answer.querySelector(".again");
  const ask = () => { puzzle.classList.add("asking"); puzzle.classList.remove("told"); answer.hidden = true; for (const g of all(".guess", puzzle)) g.disabled = false; };
  for (const g of all(".guess", puzzle)) g.onclick = () => {
    puzzle.classList.remove("asking"); puzzle.classList.add("told");
    for (const o of all(".guess", puzzle)) { o.disabled = true; o.classList.toggle("picked", o === g); }
    title.textContent = g.dataset.title; why.textContent = g.dataset.why;
    answer.hidden = false; answer.focus({ preventScroll: true });
    if (answer.getBoundingClientRect().bottom > innerHeight) answer.scrollIntoView({ block: "end", behavior: still ? "auto" : "smooth" });
  };
  again.hidden = false;
  again.onclick = () => { ask(); puzzle.querySelector(".guess").focus({ preventScroll: true }); };
  ask();
}
