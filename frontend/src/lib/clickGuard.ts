// clickGuard.ts — a click must decide what it was aimed at. The page changes by itself (a call is cancelled, times out, is decided by
// someone else, arrives), and a click already on its way then lands on whatever button took that place: that could approve a call, or
// create a standing rule, nobody read. An agent can even provoke it (cancel a harmless call, propose another).
// ONE rule for every deciding button ([data-guard] button), whatever moved it: a mouse / touch click counts only when the button has
// been at the same place on SCREEN for SETTLE_MS. A button that just appeared has not. Only the operator's own scrolling or panning
// is exempt. Keyboard and assistive-technology clicks (MouseEvent.detail 0) follow focus, not a place on screen: never delayed.

export const SETTLE_MS = 600;
/** How long after a wheel / drag / touch / scroll key a scroll still counts as the operator's own. */
export const USER_SCROLL_MS = 300;
/** Sub-pixel layout noise is not a move. */
const EPSILON_PX = 2;
/** Moves are also looked for when nothing announced them (scroll clamping, a resized panel). Noticing late only waits longer. */
const SAMPLE_MS = 50;

export const GUARDED = "[data-guard] button";

export interface Place {
  top: number;
  left: number;
  /** Position within the scrolled content: unchanged when only the scroll offset changed. */
  contentTop: number;
}
export interface Seen extends Place {
  /** When the button came to be where it is. */
  since: number;
}

const moved = (a: number, b: number) => Math.abs(a - b) > EPSILON_PX;

/** The new record of a button: `since` restarts when it is new or something other than the operator's own scrolling moved it. */
export function observe(prev: Seen | undefined, place: Place, now: number, userMove: { scrolling: boolean; inCanvas: boolean }): Seen {
  if (prev === undefined) return { ...place, since: now };
  if (!moved(prev.top, place.top) && !moved(prev.left, place.left)) return prev; // small steps add up: compare with the first place
  const own = userMove.scrolling && (userMove.inCanvas || (!moved(prev.contentTop, place.contentTop) && !moved(prev.left, place.left)));
  return { ...place, since: own ? prev.since : now };
}

export const isSettled = (seen: Seen | undefined, now: number): boolean => seen !== undefined && now - seen.since >= SETTLE_MS;

/** clickDetail: MouseEvent.detail, 0 for the keyboard and assistive technology. */
export const acceptsClick = (settled: boolean, clickDetail: number): boolean => settled || clickDetail === 0;

const SCROLL_KEYS = new Set(["ArrowUp", "ArrowDown", "PageUp", "PageDown", "Home", "End", " "]);

function placeOf(el: Element): Place {
  const r = el.getBoundingClientRect();
  let contentTop = r.top;
  for (let p = el.parentElement; p; p = p.parentElement) contentTop += p.scrollTop;
  return { top: r.top, left: r.left, contentTop };
}

/** Guards `doc` until the returned function is called. aria-disabled marks a button that is not accepting the mouse yet (look and tooltip). */
export function installClickGuard(doc: Document, clock: () => number = () => performance.now()): () => void {
  const seen = new WeakMap<Element, Seen>();
  let lastUserMove = -Infinity;

  const sample = () => {
    const now = clock();
    const scrolling = now - lastUserMove < USER_SCROLL_MS;
    for (const el of doc.querySelectorAll(GUARDED)) {
      const next = observe(seen.get(el), placeOf(el), now, { scrolling, inCanvas: el.closest(".react-flow") !== null });
      seen.set(el, next);
      const waiting = !isSettled(next, now);
      if (waiting !== (el.getAttribute("aria-disabled") === "true")) {
        if (waiting) el.setAttribute("aria-disabled", "true");
        else el.removeAttribute("aria-disabled");
      }
    }
  };

  // capture phase on the document: runs before React and before the graph's own node click
  const onClick = (e: MouseEvent) => {
    const button = e.target instanceof Element ? e.target.closest(GUARDED) : null;
    if (!button) return;
    sample(); // a move of this very moment counts too
    if (acceptsClick(isSettled(seen.get(button), clock()), e.detail)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  const userMove = () => {
    lastUserMove = clock();
  };
  const onPointerMove = (e: PointerEvent) => {
    if (e.buttons !== 0) userMove(); // dragging a scrollbar or the graph
  };
  const onKey = (e: KeyboardEvent) => {
    if (SCROLL_KEYS.has(e.key)) userMove();
  };

  const view = doc.defaultView!;
  const changes = new MutationObserver(sample); // before the browser can deliver a click on a button that just appeared
  changes.observe(doc.body, { childList: true, subtree: true });
  const timer = view.setInterval(sample, SAMPLE_MS);
  doc.addEventListener("click", onClick, true);
  doc.addEventListener("wheel", userMove, { capture: true, passive: true });
  doc.addEventListener("touchmove", userMove, { capture: true, passive: true });
  doc.addEventListener("pointermove", onPointerMove, true);
  doc.addEventListener("keydown", onKey, true);
  sample();
  return () => {
    changes.disconnect();
    view.clearInterval(timer);
    doc.removeEventListener("click", onClick, true);
    doc.removeEventListener("wheel", userMove, true);
    doc.removeEventListener("touchmove", userMove, true);
    doc.removeEventListener("pointermove", onPointerMove, true);
    doc.removeEventListener("keydown", onKey, true);
  };
}
