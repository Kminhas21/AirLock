// tour.ts — the first-visit welcome and the guided tour: its steps and what is remembered. Pure; components/Guide.tsx renders it.
// The tour is a panel IN the page (under the tabs), not a popup over it, so a waiting call stays in reach. On a phone it sticks to
// the top while the page scrolls below it.

import type { View } from "./viewTabs";

export interface TourStep {
  id: string;
  /** The tab this step is about (the tour switches to it). null: any tab. */
  view: View | null;
  /** data-tour value of the element that gets the ring and is scrolled into view. */
  target: string;
  title: string;
  body: string;
}

export interface TourContext {
  /** The Inbox shows only its sign-in form (nobody is signed in, or the server has no credentials at all). */
  signInNeeded: boolean;
  /** Signing in cannot work here until a setting is added (no credentials, or a shared token this page was built without). */
  needsSetting?: boolean;
  /** Can the server run the live demo agent? null: unknown. */
  live: boolean | null;
}

export function tourSteps({ signInNeeded, needsSetting = false, live }: TourContext): TourStep[] {
  const steps: (TourStep | null)[] = [
    {
      id: "run", view: "session", target: "run", title: "Watch an agent work",
      body: live === false
        ? "Pick how the agent behaves and press Run. This server has no AI model, so it plays a recording: no API key needed."
        : "Give the built-in demo agent a task, pick how it behaves, and press Run. No API key? Choose “Recorded demo”.",
    },
    {
      id: "chain", view: "session", target: "chain", title: "You decide each step",
      body: "Every step the agent takes appears here. A tool call stops and waits until you press Approve or Deny. Click a step to see exactly what it wants to do.",
    },
    {
      id: "drift", view: "session", target: "drift", title: "Is it still on task?",
      body: "These charts show how far the agent has moved from its normal behaviour. Above the line, or after it tries to get around a “no”, you get an alert.",
    },
    signInNeeded
      ? { id: "signin", view: "inbox", target: "inbox", title: needsSetting ? "Your own agents, once it is set up" : "Sign in to approve your own agents",
          body: needsSetting
            ? "The Inbox holds the calls of agents you connect (Claude Code, Cursor, …). It needs one more setting first: the panel says which."
            : "The Inbox holds the calls of agents you connect (Claude Code, Cursor, …). Paste the token your administrator gave you to see them." }
      : { id: "pending", view: "inbox", target: "pending", title: "Your own agents wait here", body: "Calls from the agents you connect (Claude Code, Cursor, …) are held here, oldest first, with exactly what will run and the time left. No answer means no." },
    signInNeeded ? null : { id: "resolved", view: "inbox", target: "resolved", title: "What was decided", body: "Every decision stays listed: who or what decided, and why. Your reason for a Deny is sent to the agent, so it can try something better." },
    signInNeeded ? null : { id: "connect", view: "inbox", target: "connect", title: "Connect your first agent", body: "Follow these steps to put SENTINEL in front of an agent’s tools. Its first call then shows up under “Pending approval”." },
    { id: "tabs", view: null, target: "tabs", title: "You will not miss a call", body: "A red number on a tab, and in the browser title, counts the calls waiting for you. Open this tour again any time with “Guide”." },
  ];
  return steps.filter((s): s is TourStep => s !== null);
}

export const SEEN_KEY = "sentinel.guide.seen";
export type FlagStorage = Pick<Storage, "getItem" | "setItem">;

/** Storage can be missing or refuse access (private mode, blocked cookies): then the welcome shows once per page load. */
export function guideSeen(storage: () => FlagStorage): boolean {
  try {
    return storage().getItem(SEEN_KEY) === "1";
  } catch {
    return false;
  }
}

export function markGuideSeen(storage: () => FlagStorage): void {
  try {
    storage().setItem(SEEN_KEY, "1");
  } catch {
    // not remembered: harmless
  }
}
