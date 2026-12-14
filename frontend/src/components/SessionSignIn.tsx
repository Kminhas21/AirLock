// SessionSignIn.tsx — the Session tab's refused state (identity mode: /ws needs a signed-in approver or admin; review B6).
// The sign-in itself happens on the Inbox tab (one credential serves both sockets).

import type { SessionRefusal } from "../lib/sessionAuth";
import { refusalMessage } from "../lib/sessionAuth";

export function SessionSignIn({ refusal, onGoToInbox }: { refusal: SessionRefusal | null; onGoToInbox: () => void }) {
  if (refusal === null) return null;
  return (
    <div className="session-signin" role="alert" data-testid="session-signin-required" data-reason={refusal}>
      <span>{refusalMessage(refusal)}</span>
      <button type="button" data-testid="session-signin-goto-inbox" onClick={onGoToInbox}>
        Sign in on the Inbox tab
      </button>
    </div>
  );
}
