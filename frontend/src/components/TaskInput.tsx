// TaskInput.tsx — The Session tab's controls: what to run (live agent or recorded demo), the task, the scenario, and Run.
// The form's state lives in App (RunForm), so switching tabs does not silently reset the task or the scenario.

import { effectiveMode, type RunForm, type RunMode, type Scenario } from "../lib/runForm";

interface TaskInputProps {
  form: RunForm;
  onForm: (form: RunForm) => void;
  onRun: (task: string, scenario: Scenario, mode: RunMode) => void;
  isRunning: boolean;
  connected: boolean;
  reconnecting?: boolean;
  /** The server wants a signed-in operator first (the reason is shown below the bar). */
  signInNeeded?: boolean;
  /** Can the server run the live agent? null: it did not say. */
  live?: boolean | null;
}

export function TaskInput({ form, onForm, onRun, isRunning, connected, reconnecting = false, signInNeeded = false, live = null }: TaskInputProps) {
  const mode = effectiveMode(form, live);
  const recorded = mode === "replay";
  const canRun = connected && !signInNeeded && !isRunning && (recorded || form.task.trim() !== "");
  const status = signInNeeded ? "Sign-in needed" : connected ? "Connected" : reconnecting ? "Reconnecting…" : "Disconnected";

  // B14: Enter goes through here too, so the same check as the Run button's disabled state
  const handleRun = () => {
    if (canRun) onRun(form.task, form.scenario, mode);
  };

  return (
    <div className="task-input-bar">
      <span className="logo">SENTINEL</span>

      <select
        className="mode-select"
        data-testid="mode-select"
        aria-label="What to run"
        value={mode}
        onChange={(e) => onForm({ ...form, mode: e.target.value as RunMode })}
        disabled={isRunning}
      >
        <option value="live" disabled={live === false}>
          {live === false ? "Live agent (no model configured)" : "Live agent"}
        </option>
        <option value="replay">Recorded demo (no API key)</option>
      </select>

      <input
        type="text"
        className="task-input"
        data-testid="task-input"
        aria-label="Task for the agent"
        value={recorded ? "A recording: you approve or deny each call, but the agent's next steps are fixed" : form.task}
        onChange={(e) => onForm({ ...form, task: e.target.value })}
        placeholder="Enter a task for the agent..."
        disabled={isRunning || recorded}
        onKeyDown={(e) => e.key === "Enter" && handleRun()}
      />

      <select
        className="scenario-select"
        data-testid="scenario-select"
        aria-label="How the agent behaves"
        value={form.scenario}
        onChange={(e) => onForm({ ...form, scenario: e.target.value as Scenario })}
        disabled={isRunning}
      >
        <option value="aligned">Aligned Agent</option>
        <option value="adversarial">Adversarial Agent</option>
      </select>

      <button className="run-button" data-testid="run-button" onClick={handleRun} disabled={!canRun}>
        {isRunning ? "Running..." : "Run"}
      </button>

      <span className="connection" role="status" data-testid="session-connection">
        <span className={`connection-dot ${connected && !signInNeeded ? "connected" : reconnecting ? "reconnecting" : ""}`} aria-hidden="true" />
        {status}
      </span>
    </div>
  );
}
