// settle.ts — a click must land on the call it was aimed at. When cards move (one above was resolved, an alert or a notice
// appeared), a mouse click already on its way would hit whatever slid under the cursor, and that could approve a call nobody
// read. Cards that moved therefore ignore mouse decisions for SETTLE_MS. Pure; components/Inbox.tsx measures and applies it.

export const SETTLE_MS = 600;
/** Sub-pixel layout noise is not a move. */
const EPSILON_PX = 2;

/** Keys on screen before AND after whose top edge changed. A new card is not one: nothing was aimed at it. */
export function movedKeys(before: ReadonlyMap<string, number>, after: ReadonlyMap<string, number>): string[] {
  const out: string[] = [];
  for (const [key, top] of after) {
    const was = before.get(key);
    if (was !== undefined && Math.abs(was - top) > EPSILON_PX) out.push(key);
  }
  return out;
}

/** MouseEvent.detail is 0 for a click made with the keyboard or assistive technology: it follows focus, which moves with its card. */
export function acceptsDecision(settling: boolean, clickDetail: number): boolean {
  return !settling || clickDetail === 0;
}
