// App.tsx — Main application layout.
//
// Structure:
// ┌────────────────────────────────────────────────────────┐
// │ SENTINEL    [task input...............] [▼ Aligned] [▶] │  ← Top bar
// ├──────────────────────────┬─────────────────────────────┤
// │                          │                             │
// │    KILL CHAIN            │     DRIFT MONITOR           │
// │    (55%)                 │     (45%)                   │
// │                          │                             │
// ├──────────────────────────┴─────────────────────────────┤
// │ ⚠ ALIGNMENT ALERT                                      │  ← Alert banner
// └────────────────────────────────────────────────────────┘

import { useState } from "react";
import "./App.css";
import { useWebSocket } from "./hooks/useWebSocket";
import { useSessionStore } from "./stores/sessionStore";
import { TaskInput } from "./components/TaskInput";
import { KillChain } from "./components/KillChain";
import { DriftMonitor } from "./components/DriftMonitor";
import { AlertBanner } from "./components/AlertBanner";
import { NodeDetail } from "./components/NodeDetail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { InboxView } from "./components/InboxView";
import { SessionSignIn } from "./components/SessionSignIn";
import { SessionError } from "./components/SessionError";
import { submitDecision } from "./lib/decision";

function App() {
  // Connect to WebSocket and get the send function
  const { connected, reconnecting, send, authRefused } = useWebSocket();
  // "session" (default, the original UI) or "inbox" (approvals for proxied external agents)
  const [view, setView] = useState<"session" | "inbox">("session");

  // Read state from the store
  const isRunning = useSessionStore((s) => s.isRunning);
  const setIsRunning = useSessionStore((s) => s.setIsRunning);
  const reset = useSessionStore((s) => s.reset);
  const setSessionError = useSessionStore((s) => s.setSessionError);

  // Handle the Run button click
  const handleRun = (task: string, scenario: "aligned" | "adversarial") => {
    if (!connected) return; // B14: never enter "Running..." on a closed socket
    reset(); // Clear any previous session data (and the last error)
    setIsRunning(true);
    const sent = send({
      event: "start_task",
      task,
      scenario,
      mode: "live",
    });
    if (!sent) {
      setIsRunning(false);
      setSessionError("Not connected to the server: the run was not started.");
    }
  };

  // Handle approve/deny button clicks on kill chain nodes
  const handleDecision = (nodeId: string, decision: "approve" | "deny") => {
    // B14: after an error / failed ending / dropped socket the server-side gate is gone; an unsent click is shown, not dropped
    submitDecision({ send, connectionLost: useSessionStore.getState().connectionLost, setSessionError }, nodeId, decision);
  };


  return (
    <div className="app">
      <div className="view-tabs" role="tablist">
        <button
          role="tab"
          aria-selected={view === "session"}
          className={`view-tab${view === "session" ? " active" : ""}`}
          data-testid="tab-session"
          onClick={() => setView("session")}
        >
          Session
        </button>
        <button
          role="tab"
          aria-selected={view === "inbox"}
          className={`view-tab${view === "inbox" ? " active" : ""}`}
          data-testid="tab-inbox"
          onClick={() => setView("inbox")}
        >
          Inbox
        </button>
      </div>

      {view === "inbox" ? (
        <ErrorBoundary name="Inbox">
          <InboxView />
        </ErrorBoundary>
      ) : (
        <>
          {/* Top bar with task input, scenario selector, and run button */}
          <TaskInput
            onRun={handleRun}
            isRunning={isRunning}
            connected={connected}
            reconnecting={reconnecting}
          />

          {/* identity mode: the demo agent needs a signed-in approver/admin (review B6) */}
          <SessionSignIn refusal={authRefused} onGoToInbox={() => setView("inbox")} />
          {/* Why the last run failed or stopped (B14): role=alert, plain text */}
          <SessionError />

          {/* Main content area: two panels side by side */}
          <div className="main-panels">
            <ErrorBoundary name="Kill Chain">
              <KillChain onDecision={handleDecision} />
            </ErrorBoundary>
            <ErrorBoundary name="Drift Monitor">
              <DriftMonitor />
            </ErrorBoundary>
          </div>

          {/* Alert banner at the bottom — only shows when there's an active alert */}
          <ErrorBoundary name="Alert Banner">
            <AlertBanner />
          </ErrorBoundary>

          {/* Node detail drawer — slides in from the right when a node is selected */}
          <NodeDetail />
        </>
      )}
    </div>
  );
}

export default App;
