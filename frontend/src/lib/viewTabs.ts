// viewTabs.ts — the page's tabs and what waits behind each of them.

export type View = "session" | "inbox";
export const VIEWS: readonly View[] = ["session", "inbox"];

/** The tabs pattern: arrows / Home / End move between tabs. null: not a tab key. */
export function nextView(current: View, key: string): View | null {
  const i = VIEWS.indexOf(current);
  if (key === "ArrowRight") return VIEWS[(i + 1) % VIEWS.length];
  if (key === "ArrowLeft") return VIEWS[(i + VIEWS.length - 1) % VIEWS.length];
  if (key === "Home") return VIEWS[0];
  if (key === "End") return VIEWS[VIEWS.length - 1];
  return null;
}

export const PRODUCT = "SENTINEL";
/** The browser tab says how many calls wait for a human, also while another page is in front. */
export const pageTitle = (waiting: number): string => (waiting > 0 ? `(${waiting}) ${PRODUCT}` : PRODUCT);

export const waitingText = (n: number): string => (n === 0 ? "No calls waiting" : n === 1 ? "1 call is waiting for your decision" : `${n} calls are waiting for your decision`);
