import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Tour, Welcome } from "./Guide";
import { ConnectAgent } from "./ConnectAgent";
import { tourSteps } from "../lib/tour";

const no = () => {};
describe("Guide", () => {
  it("the demo is offered only when it can start", () => {
    expect(renderToStaticMarkup(<Welcome onTour={no} onDemo={no} onDismiss={no} />)).toContain("welcome-demo");
    expect(renderToStaticMarkup(<Welcome onTour={no} onDismiss={no} />)).not.toContain("welcome-demo");
  });
  it("first step has no Back, the last one says Done", () => {
    const steps = tourSteps({ signInNeeded: false, live: true });
    const at = (i: number) => renderToStaticMarkup(<Tour steps={steps} index={i} onStep={no} onClose={no} />);
    expect(at(0)).toMatch(/data-testid="tour-back" disabled/);
    expect(at(0)).toContain("1 of 7");
    expect(at(0)).toContain(">Next<");
    expect(at(6)).toContain(">Done<");
  });
  it("connect-agent is open for a first agent and folded once agents came", () => {
    const at = (first: boolean) => renderToStaticMarkup(<ConnectAgent inboxUrl="ws://h/inbox/ws" serverAuth="token" first={first} />);
    expect(at(true)).toMatch(/<details[^>]* open=""/);
    expect(at(false)).not.toMatch(/<details[^>]* open=""/);
  });
});
