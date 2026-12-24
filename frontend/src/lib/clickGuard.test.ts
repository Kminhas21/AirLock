import { describe, expect, it } from "vitest";
import { acceptsClick, isSettled, observe, SETTLE_MS, type Place } from "./clickGuard";

const at = (top: number, contentTop = top, left = 10): Place => ({ top, left, contentTop });
const still = { scrolling: false, inCanvas: false };
const wheel = { scrolling: true, inCanvas: false };
const pan = { scrolling: true, inCanvas: true };

describe("click guard", () => {
  it("a button that just appeared is not settled (it may have taken the place of another one)", () => {
    const s = observe(undefined, at(100), 1000, still);
    expect(isSettled(s, 1000 + SETTLE_MS - 1)).toBe(false);
    expect(isSettled(s, 1000 + SETTLE_MS)).toBe(true);
  });
  it("staying put keeps the time; moving restarts it", () => {
    const s = observe(undefined, at(100), 0, still);
    expect(observe(s, at(101), 5000, still).since).toBe(0);
    expect(observe(s, at(400), 5000, still).since).toBe(5000);
    expect(observe(s, at(100, 100, 300), 5000, still).since).toBe(5000);
  });
  it("many tiny steps are a move", () => {
    let s = observe(undefined, at(100), 0, still);
    for (let i = 1; i <= 5; i++) s = observe(s, at(100 + i), i * 1000, still);
    expect(s.since).toBeGreaterThan(0);
  });
  it("the browser clamping the scroll (content below shrank) is a move; the operator's own scrolling is not", () => {
    const s = observe(undefined, at(357, 750), 0, still);
    expect(observe(s, at(681, 750), 5000, still).since).toBe(5000);
    expect(observe(s, at(681, 750), 5000, wheel).since).toBe(0);
  });
  it("a card that shifts WHILE the operator scrolls is still a move", () => {
    const s = observe(undefined, at(357, 750), 0, still);
    expect(observe(s, at(100, 400), 5000, wheel).since).toBe(5000);
  });
  it("panning the graph moves its buttons by the operator's own hand", () => {
    const s = observe(undefined, at(100), 0, still);
    expect(observe(s, at(300), 5000, pan).since).toBe(0);
    expect(observe(s, at(300), 5000, { scrolling: false, inCanvas: true }).since).toBe(5000);
  });
  it("only the mouse waits", () => {
    expect(acceptsClick(false, 1)).toBe(false);
    expect(acceptsClick(false, 0)).toBe(true);
    expect(acceptsClick(true, 1)).toBe(true);
    expect(isSettled(undefined, 1e9)).toBe(false);
  });
});
