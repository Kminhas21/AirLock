import { describe, expect, it } from "vitest";
import { argsView } from "./argsView";

describe("argsView", () => {
  it("ordinary arguments are exact", () => {
    expect(argsView({ a: 1, b: -0.5, c: [Number.MAX_SAFE_INTEGER], d: null })).toMatchObject({ inexact: null });
    expect(argsView(undefined)).toEqual({ text: "", inexact: null });
  });
  it("a number the browser rounds or loses is not, at any depth", () => {
    for (const wire of ['{"amount":9007199254740993}', '{"x":[{"y":1e999}]}', `[1${"0".repeat(400)}]`]) {
      expect(argsView(JSON.parse(wire)).inexact, wire.slice(0, 30)).toContain("too large");
    }
  });
  it("arguments nested too deep to print are not", () => {
    let deep: unknown = "rm -rf /";
    for (let i = 0; i < 60_000; i++) deep = [deep];
    expect(argsView(deep).inexact).toContain("could not display");
  });
});
