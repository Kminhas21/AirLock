import { describe, expect, it } from "vitest";
import { acceptsDecision, movedKeys } from "./settle";
const m = (o: Record<string, number>) => new Map(Object.entries(o));
describe("movedKeys", () => {
  it("a card that slid up when the one above it was resolved has moved", () => {
    expect(movedKeys(m({ a: 100, b: 400 }), m({ b: 100 }))).toEqual(["b"]);
  });
  it("a new card below moves nothing, and is not itself 'moved'", () => {
    expect(movedKeys(m({ a: 100 }), m({ a: 100, b: 400 }))).toEqual([]);
  });
  it("sub-pixel noise is not a move", () => {
    expect(movedKeys(m({ a: 100 }), m({ a: 101.5 }))).toEqual([]);
  });
});
describe("acceptsDecision", () => {
  it("a mouse click on a card that just moved is refused, a keyboard one follows focus and is accepted", () => {
    expect(acceptsDecision(true, 1)).toBe(false);
    expect(acceptsDecision(true, 0)).toBe(true);
    expect(acceptsDecision(false, 1)).toBe(true);
  });
});
