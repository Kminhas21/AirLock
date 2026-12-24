import { expect, it } from "vitest";
import { viewFor } from "./graphView";
it("a waiting call is shown alone and never smaller than 80 %; without one the whole graph is fitted", () => {
  expect(viewFor("n7")).toMatchObject({ nodes: [{ id: "n7" }], minZoom: 0.8, maxZoom: 1 });
  expect(viewFor(null).nodes).toBeUndefined();
});
