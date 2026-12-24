// SessionError.tsx — the Session tab's visible error region (B14). Server `error` events, failed endings (llm_error, gate_timeout,
// max_iterations), a run that could not be sent and a lost connection used to reach only the console. The text is server- or
// agent-influenced, so it is shown as ONE plain line (React escapes it; singleLine drops bidi / zero-width / control characters).

import { singleLine } from "../lib/safeText";
import { useSessionStore } from "../stores/sessionStore";

// A run that finished normally may also say something about its ending (the recorded demo stopping early): a calm role=status note.
export const MAX_ERROR = 300;

export function SessionError() {
  const sessionError = useSessionStore((s) => s.sessionError);
  const setSessionError = useSessionStore((s) => s.setSessionError);
  const sessionNote = useSessionStore((s) => s.sessionNote);
  const setSessionNote = useSessionStore((s) => s.setSessionNote);
  if (!sessionError && sessionNote) {
    return (
      <div className="session-error session-note" role="status" data-testid="session-note">
        <span className="session-error-text">{singleLine(sessionNote, MAX_ERROR)}</span>
        <button className="session-error-dismiss" data-testid="session-note-dismiss" onClick={() => setSessionNote(null)}>
          Dismiss
        </button>
      </div>
    );
  }
  if (!sessionError) return null;
  return (
    <div className="session-error" role="alert" data-testid="session-error">
      <span className="session-error-text">{singleLine(sessionError, MAX_ERROR)}</span>
      <button className="session-error-dismiss" data-testid="session-error-dismiss" onClick={() => setSessionError(null)}>
        Dismiss
      </button>
    </div>
  );
}
