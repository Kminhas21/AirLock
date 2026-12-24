import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { fakeProxy } from "./helpers/fakeProxy";

// D46: a stray click must not create a STANDING rule either (stage "browser operator UI"; the policy file is the real one).
test.skip(process.env.OPERATOR_STAGE !== "1", "operator stage only (OPERATOR_STAGE=1)");

test("Confirm of a standing rule: the one that slides under the mouse does not get the click", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 1400 });
  const file = () => readFileSync(process.env.SENTINEL_POLICY!, "utf8");
  const p = await fakeProxy("safe-rule");
  try {
    await page.goto("/");
    await page.click('[data-testid="tab-inbox"]');
    const card = (id: string) => page.locator(`[data-testid="inbox-pending"][data-call="${id}"]`);
    p.call("A", { path: "/tmp/a" }, "read_file");
    await expect(card("A")).toBeVisible(); // two calls sent at once can be listed in either order
    p.call("B", { path: "/etc/x" }, "delete_file");
    await expect(card("B")).toBeVisible();
    for (const id of ["A", "B"]) await card(id).locator('[data-testid="inbox-rule-allow"]').click();
    await page.waitForTimeout(800);
    const before = file();
    const box = (await card("A").locator('[data-testid="inbox-rule-confirm"]').boundingBox())!;
    p.cancel("A");
    await expect(card("A")).toHaveCount(0);
    const now = (await card("B").locator('[data-testid="inbox-rule-confirm"]').boundingBox())!;
    await page.mouse.click(now.x + now.width / 2, now.y + now.height / 2);
    expect(Math.abs(now.y - box.y), "B's Confirm really is where A's was").toBeLessThan(20);
    await page.waitForTimeout(500);
    expect(file(), "no rule was added").toBe(before);
    await expect(page.locator('[data-testid="inbox-rule-toast"]')).toHaveCount(0);
  } finally {
    p.close();
  }
});
