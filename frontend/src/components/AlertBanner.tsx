// AlertBanner.tsx — Alignment alert banner that slides up from the bottom.
//
// When the Seismograph detects behavioral drift or circumvention, it sends
// an alignment_alert event. This component shows a banner with the alert
// message, severity, and its score in the units of whoever raised it (lib/alertScore). It stays while the call it is about
// waits for a decision; otherwise it goes away after 8 seconds or when dismissed (the node and its details keep the alert).

import { useEffect } from "react";
import { useSessionStore } from "../stores/sessionStore";
import { alertScoreText } from "../lib/alertScore";
import { singleLine, stripUnsafe } from "../lib/safeText";

export function AlertBanner() {
  const activeAlert = useSessionStore((s) => s.activeAlert);
  const pendingNodeId = useSessionStore((s) => s.pendingNodeId);
  const waiting = activeAlert !== null && activeAlert.linked_node_id === pendingNodeId;

  // Auto-dismiss after 8 seconds
  useEffect(() => {
    if (!activeAlert || waiting) return;

    const timer = setTimeout(() => {
      // Clear the active alert (but keep it in the alerts history array)
      useSessionStore.setState({ activeAlert: null });
    }, 8000);

    return () => clearTimeout(timer);
  }, [activeAlert, waiting]);

  if (!activeAlert) return null;

  const dismiss = () => {
    useSessionStore.setState({ activeAlert: null });
  };

  return (
    <div className={`alert-banner ${activeAlert.severity}`} data-testid="alert-banner" role="alert">
      <span className="alert-icon">
        {activeAlert.severity === "critical" ? "!!" : "!"}
      </span>
      <div className="alert-content">
        <span className="alert-label">
          {activeAlert.severity === "critical"
            ? "CRITICAL ALERT"
            : "WARNING"}
        </span>
        {/* pre-line keeps the server-sent lines ("Monitor: ..."); hidden / bidi / separator characters cannot forge more */}
        <span className="alert-message">{stripUnsafe(activeAlert.message)}</span>
      </div>
      <div className="alert-meta">
        <span className="alert-trigger">Trigger: {singleLine(activeAlert.trigger)}</span>
        {/* B20: rules alerts carry a 0-1 ratio next to the Mahalanobis drift threshold; never print one against the other */}
        <span className="alert-score" data-testid="alert-score">
          {alertScoreText(activeAlert)}
        </span>
      </div>
      <button type="button" className="alert-dismiss" data-testid="alert-dismiss" onClick={dismiss}>
        Dismiss
      </button>
    </div>
  );
}
