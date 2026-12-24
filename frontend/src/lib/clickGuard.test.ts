import { describe, expect, it } from "vitest";
import { acceptsClick, isSettled, observe, responsiveClock, SETTLE_MS, type Place } from "./clickGuard";

const at = (top: number, contentTop = top, size = 1, left = 10): Place => ({ top, left, contentTop, size });

describe("click guard", () => {
  it("a button that just appeared is not settled (it may have taken the place of another one)", () => {
    const s = observe(undefined, at(100), 1000);
    expect(isSettled(s, 1000 + SETTLE_MS - 1)).toBe(false);
    expect(isSettled(s, 1000 + SETTLE_MS)).toBe(true);
  });
  it("staying put keeps the time; moving restarts it", () => {
    const s = observe(undefined, at(100), 0);
    expect(observe(s, at(101), 5000).since).toBe(0);
    expect(observe(s, at(400), 5000).since).toBe(5000);
    expect(observe(s, at(100, 100, 1, 300), 5000).since).toBe(5000);
  });
  it("many tiny steps are a move", () => {
    let s = observe(undefined, at(100), 0);
    for (let i = 1; i <= 5; i++) s = observe(s, at(100 + i), i * 1000);
    expect(s.since).toBeGreaterThan(0);
  });
  it("a pure scroll costs nothing", () => {
    const s = observe(undefined, at(357, 750), 0);
    expect(observe(s, at(681, 750), 5000).since).toBe(0);
  });
  it("the browser clamping the scroll because content below went away is a move, at once or a frame later", () => {
    const s = observe(undefined, at(357, 750, 1), 0);
    expect(observe(s, at(681, 750, 2), 5000).since).toBe(5000);
    const shrunk = observe(s, at(357, 750, 2), 5000);
    expect(shrunk.since).toBe(0);
    expect(observe(shrunk, at(681, 750, 2), 5016).since).toBe(5016);
  });
  it("a card that shifts within the content while it scrolls is a move", () => {
    const s = observe(undefined, at(357, 750), 0);
    expect(observe(s, at(100, 400), 5000).since).toBe(5000);
  });
  it("time while the page was frozen does not count: nobody saw the button standing there", () => {
    let real = 0;
    const clock = responsiveClock(() => real);
    const s = observe(undefined, at(100), clock());
    real += 5000; // one long task
    expect(isSettled(s, clock())).toBe(false);
    for (let i = 0; i < SETTLE_MS / 50; i++) {
      real += 50;
      clock();
    }
    expect(isSettled(s, clock())).toBe(true);
  });
  it("only the mouse waits", () => {
    expect(acceptsClick(false, 1)).toBe(false);
    expect(acceptsClick(false, 0)).toBe(true);
    expect(acceptsClick(true, 1)).toBe(true);
    expect(isSettled(undefined, 1e9)).toBe(false);
  });
});
