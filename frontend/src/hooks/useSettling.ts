// useSettling.ts — after every Inbox update, find the cards whose buttons moved and make them ignore mouse decisions for a moment
// (lib/settle.ts says why). `keys` are the rendered cards in DOM order. The mark is set in a layout effect, before the browser can
// deliver a click on the new layout; it is an attribute on the DOM nodes (not React state) so it never causes another render.

import { useCallback, useLayoutEffect, useRef } from "react";
import { movedKeys, SETTLE_MS } from "../lib/settle";

const BUTTONS = ".inbox-actions button";

/** Position in the document, independent of how far any scroll container is scrolled. */
function contentTop(el: Element): number {
  let top = el.getBoundingClientRect().top;
  for (let p = el.parentElement; p; p = p.parentElement) top += p.scrollTop;
  return top;
}

function mark(card: Element, settling: boolean): void {
  for (const b of card.querySelectorAll(BUTTONS)) {
    if (settling) b.setAttribute("aria-disabled", "true");
    else b.removeAttribute("aria-disabled");
  }
}

export function useSettling(keys: string[]) {
  const listRef = useRef<HTMLUListElement | null>(null);
  const tops = useRef<Map<string, number>>(new Map());
  const timers = useRef<Map<string, number>>(new Map());

  useLayoutEffect(() => {
    const cards = listRef.current ? [...listRef.current.children] : [];
    const now = new Map<string, number>();
    const byKey = new Map<string, Element>();
    cards.forEach((card, i) => {
      const at = card.querySelector(".inbox-actions");
      if (!at || keys[i] === undefined) return;
      now.set(keys[i], contentTop(at));
      byKey.set(keys[i], card);
    });
    for (const key of movedKeys(tops.current, now)) {
      const card = byKey.get(key)!;
      window.clearTimeout(timers.current.get(key));
      mark(card, true);
      timers.current.set(key, window.setTimeout(() => {
        timers.current.delete(key);
        mark(card, false);
      }, SETTLE_MS));
    }
    tops.current = now;
  });

  const isSettling = useCallback((key: string) => timers.current.has(key), []);
  return { listRef, isSettling };
}
