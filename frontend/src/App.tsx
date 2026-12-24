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

import { useEffect, useRef, useState, useSyncExternalStore, type KeyboardEvent } from "react";
import "./App.css";
import { useWebSocket, WS_URL } from "./hooks/useWebSocket";
import { INBOX_URL, LEGACY_MODE, useInbox } from "./hooks/useInbox";
import { useServerInfo } from "./hooks/useServerInfo";
import { useSessionStore } from "./stores/sessionStore";
import { useInboxStore } from "./stores/inboxStore";
import { TaskInput } from "./components/TaskInput";
import { INITIAL_FORM, type RunForm, type RunMode, type Scenario } from "./lib/runForm";
import { KillChain } from "./components/KillChain";
import { DriftMonitor } from "./components/DriftMonitor";
import { AlertBanner } from "./components/AlertBanner";
import { NodeDetail } from "./components/NodeDetail";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Tour, Welcome } from "./components/Guide";
import { Inbox } from "./components/Inbox";
import { SessionSignIn } from "./components/SessionSignIn";
import { SessionError } from "./components/SessionError";
import { submitDecision } from "./lib/decision";
import { installClickGuard } from "./lib/clickGuard";
import { operatorCredentials } from "./lib/credential";
import { guideSeen, markGuideSeen, tourSteps } from "./lib/tour";
import { nextView, pageTitle, VIEWS, waitingText, type View } from "./lib/viewTabs";

const TAB_LABEL: Record<View, string> = { session: "Session", inbox: "Inbox" };

function App() {
  // Both sockets live as long as the page, whatever tab shows: a call that waits for a human is announced on every tab.
  const { connected, reconnecting, send, authRefused } = useWebSocket();
  const inbox = useInbox();
  const server = useServerInfo(WS_URL, connected);
  const signedIn = useSyncExternalStore(operatorCredentials.subscribe, () => operatorCredentials.get() !== null);

  // "session" (default, the original UI) or "inbox" (approvals for proxied external agents)
  const [view, setView] = useState<View>("session");
  const [form, setForm] = useState<RunForm>(INITIAL_FORM);
  // the welcome (first visit) and the guided tour; null: no tour
  const [welcome, setWelcome] = useState(() => !guideSeen(() => window.localStorage));
  const [tourIndex, setTourIndex] = useState<number | null>(null);
  const guideButton = useRef<HTMLButtonElement | null>(null);
  const tabs = useRef<Partial<Record<View, HTMLButtonElement | null>>>({});

  useEffect(() => installClickGuard(document), []);
  // whoever signs in next must not find the previous operator's run (its arguments and results), as in the Inbox
  useEffect(() => operatorCredentials.subscribe((change) => {
    if (change === "rejected") return; // the stopped run stays on screen with the reason, until someone signs in or out
    useSessionStore.getState().reset();
    setForm(INITIAL_FORM);
  }), []);

  // Read state from the store
  const isRunning = useSessionStore((s) => s.isRunning);
  const setIsRunning = useSessionStore((s) => s.setIsRunning);
  const reset = useSessionStore((s) => s.reset);
  const setSessionError = useSessionStore((s) => s.setSessionError);
  const waiting: Record<View, number> = {
    session: useSessionStore((s) => (s.pendingNodeId !== null && !s.connectionLost ? 1 : 0)),
    inbox: useInboxStore((s) => s.pending.length),
  };
  const inboxSignIn = useInboxStore((s) => s.auth.status === "required") && !LEGACY_MODE; // as Inbox shows its sign-in form
  const total = waiting.session + waiting.inbox;
  useEffect(() => {
    document.title = pageTitle(total);
  }, [total]);

  // Identity mode with nobody signed in: say so at once instead of "Connected" until the server's first-frame window runs out
  const refusal = authRefused ?? (!LEGACY_MODE && server.auth === "identity" && !signedIn ? "signin_required" : null);

  // Handle the Run button click
  const handleRun = (task: string, scenario: Scenario, mode: RunMode) => {
    if (!connected) return; // B14: never enter "Running..." on a closed socket
    reset(); // Clear any previous session data (and the last error)
    setIsRunning(true);
    const sent = send({
      event: "start_task",
      task,
      scenario,
      mode,
    });
    if (!sent) {
      setIsRunning(false);
      setSessionError("Not connected to the server: the run was not started.");
    }
  };

  const steps = tourSteps({ signInNeeded: inboxSignIn, needsSetting: server.auth === "none" || server.auth === "token", live: server.live });
  const step = tourIndex === null ? null : steps[Math.min(tourIndex, steps.length - 1)];
  const closeWelcome = () => {
    setWelcome(false);
    markGuideSeen(() => window.localStorage);
  };
  const goToStep = (index: number) => {
    closeWelcome();
    setTourIndex(index);
    const to = steps[index].view;
    if (to) setView(to);
  };
  const endTour = () => {
    setTourIndex(null);
    guideButton.current?.focus();
  };
  const playDemo = () => {
    closeWelcome();
    setView("session");
    const demo: RunForm = { ...form, mode: "replay", scenario: "adversarial" };
    setForm(demo);
    handleRun(demo.task, demo.scenario, "replay");
  };

  // Handle approve/deny button clicks on kill chain nodes
  const handleDecision = (nodeId: string, decision: "approve" | "deny") => {
    // B14: after an error / failed ending / dropped socket the server-side gate is gone; an unsent click is shown, not dropped
    submitDecision({ send, connectionLost: useSessionStore.getState().connectionLost, setSessionError }, nodeId, decision);
  };

  const onTabKey = (e: KeyboardEvent) => {
    const next = nextView(view, e.key);
    if (next === null) return;
    e.preventDefault();
    setView(next);
    tabs.current[next]?.focus();
  };

  return (
    <div className="app" data-tour-step={step?.target}>
      <div className="top-row">
        <div className="view-tabs" data-tour="tabs" role="tablist" aria-label="Views" onKeyDown={onTabKey}>
          {VIEWS.map((v) => (
            <button
              key={v}
              ref={(el) => {
                tabs.current[v] = el;
              }}
              id={`tab-${v}`}
              role="tab"
              aria-selected={view === v}
              aria-controls="view-panel"
              tabIndex={view === v ? 0 : -1}
              className={`view-tab${view === v ? " active" : ""}`}
              data-testid={`tab-${v}`}
              onClick={() => setView(v)}
            >
              {TAB_LABEL[v]}
              {waiting[v] > 0 && (
                <span className="tab-badge" data-testid={`tab-${v}-waiting`}>
                  {waiting[v]}
                  <span className="sr-only"> waiting</span>
                </span>
              )}
            </button>
          ))}
        </div>
        <button type="button" ref={guideButton} className="guide-secondary guide-open" data-testid="guide-open" onClick={() => goToStep(0)}>
          Guide
        </button>
      </div>
      {step !== null ? (
        <Tour steps={steps} index={steps.indexOf(step)} onStep={goToStep} onClose={endTour} />
      ) : (
        welcome && (
          <Welcome onTour={() => goToStep(0)} onDemo={connected && refusal === null && !isRunning ? playDemo : undefined} onDismiss={closeWelcome} />
        )
      )}
      {/* one polite announcement for screen readers, whatever tab is open */}
      <div className="sr-only" role="status" data-testid="waiting-status">
        {waitingText(total)}
      </div>

      <div className="view-panel" id="view-panel" role="tabpanel" aria-labelledby={`tab-${view}`}>
        {view === "inbox" ? (
          <ErrorBoundary name="Inbox">
            <Inbox
              onDecision={inbox.sendDecision}
              onRuleRequest={inbox.sendRuleRequest}
              // legacy build-time token: no sign-in UI
              onSignIn={LEGACY_MODE ? undefined : inbox.signIn}
              onSignOut={LEGACY_MODE ? undefined : inbox.signOut}
              serverAuth={server.auth}
              inboxUrl={INBOX_URL}
            />
          </ErrorBoundary>
        ) : (
          <>
            {/* Top bar: what to run, the task, the scenario, and Run */}
            <TaskInput
              form={form}
              onForm={setForm}
              onRun={handleRun}
              isRunning={isRunning}
              connected={connected}
              reconnecting={reconnecting}
              signInNeeded={refusal !== null}
              live={server.live}
            />

            {/* identity mode: the demo agent needs a signed-in approver/admin (review B6) */}
            <SessionSignIn refusal={refusal} onGoToInbox={() => setView("inbox")} />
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
    </div>
  );
}

export default App;
