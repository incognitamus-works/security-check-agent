// Keeps a live run page up to date. It only swaps parts of the page for newer HTML from the console.
"use strict";
(() => {
  const live = document.getElementById("live");
  const stale = document.getElementById("stale");
  if (!live) return;

  async function update() {
    let over = false;
    try {
      const answer = await fetch(live.dataset.src, { signal: AbortSignal.timeout(10000) });
      if (!answer.ok) throw new Error(answer.status);
      const next = new DOMParser().parseFromString(await answer.text(), "text/html");
      const info = next.getElementById("info");
      for (const part of next.querySelectorAll("[data-part]")) {
        const old = document.getElementById(part.id);
        // Only what changed: a swap would clear a ticked box or take the focus off a button.
        if (old && !old.isEqualNode(part)) old.replaceWith(document.adoptNode(part));
      }
      document.title = info.dataset.title;
      over = info.dataset.over === "yes";
      stale.hidden = true;
    } catch {
      stale.hidden = false;
    }
    if (!over) setTimeout(update, 2000);
  }
  setTimeout(update, 2000);
})();
