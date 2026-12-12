// UnsafeMarker.tsx — says that the sanitiser (lib/safeText) removed hidden characters from agent-controlled text.
// Stripping silently would make "a<U+034F>b" and "ab" look identical on a card a human approves; the marker keeps them distinguishable.
// Same wording as the Kill Chain drawer ("N hidden control/bidi characters removed"); `compact` is for one-line rows.

import { countUnsafe } from "../lib/safeText";

export function UnsafeMarker({ texts, testId, compact = false }: { texts: unknown[]; testId: string; compact?: boolean }) {
  const n = texts.reduce<number>((sum, t) => sum + (t === null || t === undefined ? 0 : countUnsafe(t)), 0);
  if (n === 0) return null;
  const full = `${n} hidden control/bidi characters removed`;
  return compact ? (
    <span className="unsafe-removed" data-testid={testId} title={full}>
      {" "}[{n} hidden removed]
    </span>
  ) : (
    <span className="unsafe-removed" data-testid={testId} role="note">
      {" "}({full})
    </span>
  );
}
