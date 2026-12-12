import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { TaskInput } from "./TaskInput";

type Props = { children?: unknown; disabled?: boolean; onKeyDown?: (e: { key: string }) => void };
type El = { type: unknown; props: Props };
const kids = (e: El): El[] => ([] as El[]).concat((e.props.children ?? []) as El[]).filter((c) => c && typeof c === "object");

// Render TaskInput's element tree once (hooks need a render) and hand back its input and Run button.
function parts(props: { connected: boolean; isRunning?: boolean }) {
  const onRun = vi.fn();
  let el: El | null = null;
  function Probe() {
    el = TaskInput({ onRun, isRunning: props.isRunning ?? false, connected: props.connected }) as unknown as El;
    return null;
  }
  renderToStaticMarkup(<Probe />);
  const c = kids(el!);
  return { onRun, input: c.find((x) => x.type === "input")!, button: c.find((x) => x.type === "button")! };
}

describe("TaskInput (B14)", () => {
  it("Enter while disconnected does not start a run (same check as the Run button)", () => {
    const { onRun, input, button } = parts({ connected: false });
    expect(button.props.disabled).toBe(true);
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).not.toHaveBeenCalled();
  });
  it("Enter while connected starts a run", () => {
    const { onRun, input } = parts({ connected: true });
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).toHaveBeenCalledTimes(1);
  });
  it("Enter while running does nothing", () => {
    const { onRun, input } = parts({ connected: true, isRunning: true });
    input.props.onKeyDown!({ key: "Enter" });
    expect(onRun).not.toHaveBeenCalled();
  });
});
