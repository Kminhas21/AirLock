import { describe, expect, it } from "vitest";
import { argsView } from "./argsView";

describe("argsView", () => {
  it("ordinary arguments are exact", () => {
    expect(argsView({ a: 1, b: -0.5, c: [Number.MAX_SAFE_INTEGER], d: null })).toMatchObject({ inexact: null });
    expect(argsView(undefined)).toEqual({ text: "", inexact: null });
  });
  it("a rounded integer: the hub's exact text is shown, digit for digit", () => {
    const wire = '{"amount":9007199254740993}';
    expect(JSON.stringify(JSON.parse(wire))).not.toBe(wire);
    expect(argsView(JSON.parse(wire), wire)).toEqual({ text: wire, inexact: null });
  });
  it("a large decimal is exact in the browser: it can be approved", () => {
    expect(argsView({ x: 1e16, y: 1e300 }, null).inexact).toBeNull();
  });
  it("a number that overflows is not exact, at any depth", () => {
    for (const wire of ['{"x":[{"y":1e999}]}', `[1${"0".repeat(400)}]`]) {
      expect(argsView(JSON.parse(wire)).inexact, wire.slice(0, 30)).toContain("too large");
    }
  });
  it("arguments nested too deep to print are not", () => {
    let deep: unknown = "rm -rf /";
    for (let i = 0; i < 60_000; i++) deep = [deep];
    expect(argsView(deep).inexact).toContain("could not display");
  });
});
