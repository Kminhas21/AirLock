import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { TaskInput } from "./TaskInput";
import { effectiveMode, INITIAL_FORM, type RunForm } from "../lib/runForm";

type Props = { children?: unknown; disabled?: boolean; value?: string; onClick?: () => void; onKeyDown?: (e: { key: string }) => void; "data-testid"?: string };
type El = { type: unknown; props: Props };
const kids = (e: El): El[] => ([] as El[]).concat((e.props.children ?? []) as El[]).filter((c) => c && typeof c === "object");

function parts(props: { connected?: boolean; isRunning?: boolean; signInNeeded?: boolean; live?: boolean | null; form?: Partial<RunForm> }) {
  const onRun = vi.fn();
  const el = TaskInput({ onRun, onForm: () => {}, isRunning: props.isRunning ?? false, connected: props.connected ?? true, signInNeeded: props.signInNeeded, live: props.live,
    form: { ...INITIAL_FORM, ...props.form } });
  const c = kids(el as unknown as El);
  const by = (id: string) => c.find((x) => x.props["data-testid"] === id)!;
  return { onRun, input: by("task-input"), button: by("run-button"), mode: by("mode-select"), html: renderToStaticMarkup(el) };
}

describe("TaskInput (B14)", () => {
  it("Enter while disconnected does not start a run (same check as the Run button)", () => {
    const { onRun, input, button } = parts({ connected: false });
    expect(button.props.disabled).toBe(true);
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).not.toHaveBeenCalled();
  });
  it("Enter while connected starts a live run", () => {
    const { onRun, input } = parts({});
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).toHaveBeenCalledExactlyOnceWith(INITIAL_FORM.task, "aligned", "live");
  });
  it("Enter while running does nothing", () => {
    const { onRun, input } = parts({ isRunning: true });
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).not.toHaveBeenCalled();
  });
});

describe("TaskInput: first run (D46)", () => {
  it("a server without a model runs the recorded demo, and says why the live agent is off", () => {
    const { onRun, button, mode, html } = parts({ live: false });
    expect(mode.props.value).toBe("replay");
    expect(html).toContain("Live agent (no model configured)");
    button.props.onClick!();
    expect(onRun).toHaveBeenCalledExactlyOnceWith(INITIAL_FORM.task, "aligned", "replay");
  });
  it("a live choice never survives a server that has no model; the recorded demo can be chosen on any server", () => {
    expect(effectiveMode({ ...INITIAL_FORM, mode: "live" }, false)).toBe("replay");
    expect(effectiveMode({ ...INITIAL_FORM, mode: "replay" }, true)).toBe("replay");
    expect(effectiveMode(INITIAL_FORM, true)).toBe("live");
    expect(effectiveMode(INITIAL_FORM, null)).toBe("live");
  });
  it("the recorded demo needs no task text; a live run does", () => {
    expect(parts({ form: { task: " " }, live: false }).button.props.disabled).toBe(false);
    expect(parts({ form: { task: " " }, live: true }).button.props.disabled).toBe(true);
  });
  it("nobody signed in: Run is off and the status does not say Connected", () => {
    const { button, html } = parts({ signInNeeded: true });
    expect(button.props.disabled).toBe(true);
    expect(html).toContain("Sign-in needed");
    expect(html).not.toContain("Connected");
  });
  it("every control has a name", () => {
    const { html } = parts({});
    for (const n of ["What to run", "Task for the agent", "How the agent behaves"]) expect(html).toContain(`aria-label="${n}"`);
  });
});
