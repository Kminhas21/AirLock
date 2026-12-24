// clickGuard.ts — a click must decide what it was aimed at. The page changes by itself (a call is cancelled, times out, is decided by
// someone else, arrives), and a click already on its way then lands on whatever button took that place: that could approve a call, or
// create a standing rule, nobody read. An agent can even provoke it (cancel a harmless call, propose another).
// ONE rule for every deciding button ([data-guard] button), whatever moved it: a mouse / touch click counts only when the button had
// been at the same place on SCREEN for SETTLE_MS when it was PRESSED (a slow press must not outwait the rule). A button that just
// appeared has not. Exempt: a pure scroll, i.e. the scroll offset changed and the content did not. What the operator may have done
// with wheel or keys says nothing: the browser clamps the scroll when content below goes away, at the same moment they scroll.
// Keyboard and assistive-technology clicks (MouseEvent.detail 0) follow focus, not a place on screen: never delayed.

export const SETTLE_MS = 600;
/** Sub-pixel layout noise is not a move. */
const EPSILON_PX = 2;
/** Moves are also looked for when nothing announced them (scroll clamping, a resized panel). Noticing late only waits longer. */
const SAMPLE_MS = 50;

/** A longer gap between two samples was a frozen page: nobody saw it, and what was due meanwhile (centring the graph) moves the buttons next. */
const MAX_STEP_MS = 3 * SAMPLE_MS;

/** A clock that runs only while the page is responsive. */
export function responsiveClock(real: () => number): () => number {
  let last = real();
  let time = 0;
  return () => {
    const now = real();
    time += Math.min(Math.max(0, now - last), MAX_STEP_MS);
    last = now;
    return time;
  };
}

export const GUARDED = "[data-guard] button";

export interface Place {
  top: number;
  left: number;
  /** Position within the scrolled content: unchanged when only the scroll offset changed. */
  contentTop: number;
  /** Changes when the size of anything the button is in changes (a card came or went, a panel opened, the window was resized). */
  size: number;
}
export interface Seen extends Place {
  /** When the button came to be where it is. */
  since: number;
  /** When `size` last changed: the browser may clamp the scroll a frame later. */
  sizedAt: number;
}

const moved = (a: number, b: number) => Math.abs(a - b) > EPSILON_PX;

/** The new record of a button: `since` restarts when it is new, or moved by anything but a pure scroll. */
export function observe(prev: Seen | undefined, place: Place, now: number): Seen {
  if (prev === undefined) return { ...place, since: now, sizedAt: now };
  const sizedAt = place.size === prev.size ? prev.sizedAt : now;
  if (!moved(prev.top, place.top) && !moved(prev.left, place.left)) {
    // small steps add up: keep comparing with the first place
    return sizedAt === prev.sizedAt ? prev : { ...prev, size: place.size, sizedAt };
  }
  const pureScroll = now - sizedAt >= SETTLE_MS && !moved(prev.contentTop, place.contentTop) && !moved(prev.left, place.left);
  return { ...place, sizedAt, since: pureScroll ? prev.since : now };
}

export const isSettled = (seen: Seen | undefined, now: number): boolean => seen !== undefined && now - seen.since >= SETTLE_MS;

/** clickDetail: MouseEvent.detail, 0 for the keyboard and assistive technology. */
export const acceptsClick = (settled: boolean, clickDetail: number): boolean => settled || clickDetail === 0;

/** Scroll offset and size of everything around an element, each element read once per sample. */
function surroundings(el: Element | null, cache: Map<Element, { scroll: number; size: number }>): { scroll: number; size: number } {
  if (el === null) return { scroll: 0, size: 0 };
  const known = cache.get(el);
  if (known) return known;
  const outer = surroundings(el.parentElement, cache);
  const own = { scroll: outer.scroll + el.scrollTop, size: outer.size * 31 + el.scrollHeight * 7 + el.clientHeight + el.clientWidth * 3 };
  own.size %= 1e12; // a fingerprint, compared for equality only
  cache.set(el, own);
  return own;
}

/** Guards `doc` until the returned function is called. aria-disabled marks a button that is not accepting the mouse yet. */
export function installClickGuard(doc: Document, clock: () => number = responsiveClock(() => performance.now())): () => void {
  let seen = new WeakMap<Element, Seen>();
  let press: { button: Element; settled: boolean } | null = null;

  const sample = () => {
    const now = clock();
    const cache = new Map<Element, { scroll: number; size: number }>();
    // read everything first, then write: interleaved, 500 cards froze the page for seconds
    const writes: [Element, boolean][] = [];
    for (const el of doc.querySelectorAll(GUARDED)) {
      const r = el.getBoundingClientRect();
      const around = surroundings(el.parentElement, cache);
      const next = observe(seen.get(el), { top: r.top, left: r.left, contentTop: r.top + around.scroll, size: around.size }, now);
      seen.set(el, next);
      const waiting = !isSettled(next, now);
      if (waiting !== (el.getAttribute("aria-disabled") === "true")) writes.push([el, waiting]);
    }
    for (const [el, waiting] of writes) {
      if (waiting) el.setAttribute("aria-disabled", "true");
      else el.removeAttribute("aria-disabled");
    }
  };

  const guarded = (e: Event) => (e.target instanceof Element ? e.target.closest(GUARDED) : null);
  // capture phase on the document: runs before React and before the graph's own node click
  const onPress = (e: Event) => {
    const button = guarded(e);
    press = null;
    if (!button) return;
    sample(); // a move of this very moment counts too
    press = { button, settled: isSettled(seen.get(button), clock()) };
  };
  const onClick = (e: MouseEvent) => {
    const button = guarded(e);
    if (!button) return;
    sample();
    const settled = press?.button === button && press.settled && isSettled(seen.get(button), clock());
    if (acceptsClick(settled, e.detail)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  const onVisible = () => {
    if (doc.visibilityState !== "visible") return;
    seen = new WeakMap(); // nobody saw what changed while the page was hidden
    sample();
  };

  const view = doc.defaultView!;
  const changes = new MutationObserver(sample); // before the browser can deliver a click on a button that just appeared
  changes.observe(doc.body, { childList: true, subtree: true });
  const timer = view.setInterval(sample, SAMPLE_MS);
  doc.addEventListener("pointerdown", onPress, true);
  doc.addEventListener("click", onClick, true);
  doc.addEventListener("visibilitychange", onVisible);
  sample();
  return () => {
    changes.disconnect();
    view.clearInterval(timer);
    doc.removeEventListener("pointerdown", onPress, true);
    doc.removeEventListener("click", onClick, true);
    doc.removeEventListener("visibilitychange", onVisible);
  };
}
