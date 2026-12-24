import { expect, test, type Page } from "@playwright/test";
import { fakeProxy } from "./helpers/fakeProxy";

// D46: a click must decide the call it was aimed at, and a waiting call must be noticed (stage "browser inbox"; real hub, scripted proxy client).
test.skip(process.env.INBOX_STAGE !== "1", "inbox stage only (INBOX_STAGE=1)");

const card = (page: Page, id: string) => page.locator(`[data-testid="inbox-pending"][data-call="${id}"]`);
const centre = async (page: Page, id: string, button: string) => {
  const b = (await card(page, id).locator(`[data-testid="${button}"]`).boundingBox())!;
  return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
};
async function openInbox(page: Page) {
  await page.goto("/");
  await page.click('[data-testid="tab-inbox"]');
  await expect(page.locator('[data-testid="inbox-connection"]')).toHaveAttribute("data-state", "connected");
}

test("a call that arrives while the mouse is on its way does not move the card under it", async ({ page }) => {
  const p = await fakeProxy("safe-1");
  try {
    await openInbox(page);
    p.call("first");
    await expect(card(page, "first")).toBeVisible();
    const at = await centre(page, "first", "inbox-approve");
    p.call("second", { path: "/etc/shadow" });
    await expect(card(page, "second")).toBeVisible();
    await page.mouse.click(at.x, at.y);
    await expect.poll(() => p.decisions.first?.decision).toBe("approve");
    expect(p.decisions.second, "the newcomer was not decided").toBeUndefined();
  } finally {
    p.close();
  }
});

test("a double click decides ONE call: the card that slides under the mouse ignores the second click, then works again", async ({ page }) => {
  const p = await fakeProxy("safe-2");
  try {
    await openInbox(page);
    p.call("a");
    p.call("b", { path: "/etc/shadow" });
    await expect(card(page, "b")).toBeVisible();
    const at = await centre(page, "a", "inbox-approve");
    await page.mouse.click(at.x, at.y);
    await expect(card(page, "a")).toHaveCount(0);
    const now = await centre(page, "b", "inbox-approve");
    expect(Math.abs(now.y - at.y), "b really is where a was").toBeLessThan(20);
    await page.mouse.click(at.x, at.y);
    await page.waitForTimeout(300);
    expect(p.decisions.b, "the second click of a double click approved nothing").toBeUndefined();
    await expect(card(page, "b").locator('[data-testid="inbox-approve"]')).not.toHaveAttribute("aria-disabled", "true");
    await page.mouse.click(now.x, now.y);
    await expect.poll(() => p.decisions.b?.decision).toBe("approve");
  } finally {
    p.close();
  }
});

test("a waiting call is announced on the Session tab and in the page title; a typed deny reason survives a tab switch", async ({ page }) => {
  const p = await fakeProxy("safe-3");
  try {
    await page.goto("/");
    await expect(page).toHaveTitle("SENTINEL");
    await expect(page.locator(".connection-dot.connected")).toBeVisible();
    p.call("w1");
    p.call("w2");
    await expect(page.locator('[data-testid="tab-inbox-waiting"]')).toContainText("2");
    await expect(page).toHaveTitle("(2) SENTINEL");
    await expect(page.locator('[data-testid="waiting-status"]')).toHaveText("2 calls are waiting for your decision");

    await page.locator('[data-testid="tab-session"]').focus();
    await page.keyboard.press("ArrowRight");
    await expect(page.locator('[data-testid="tab-inbox"]')).toBeFocused();
    await expect(card(page, "w1")).toBeVisible();
    const reason = card(page, "w1").locator('[data-testid="inbox-note"]');
    await reason.fill("use the staging bucket");
    await page.click('[data-testid="tab-session"]');
    await page.click('[data-testid="tab-inbox"]');
    await expect(reason).toHaveValue("use the staging bucket");
    await card(page, "w1").locator('[data-testid="inbox-deny"]').click();
    await expect.poll(() => p.decisions.w1?.note).toBe("use the staging bucket");
    await expect(page).toHaveTitle("(1) SENTINEL");
  } finally {
    p.close();
  }
});

test("on a phone-sized screen the last of many calls can be reached and decided", async ({ page }) => {
  const p = await fakeProxy("safe-4");
  try {
    await page.setViewportSize({ width: 390, height: 700 });
    await openInbox(page);
    for (let i = 0; i < 6; i++) p.call(`m${i}`);
    await expect(card(page, "m5")).toBeVisible();
    await page.mouse.move(195, 400);
    await page.mouse.wheel(0, 20_000);
    await expect(card(page, "m5").locator('[data-testid="inbox-approve"]')).toBeInViewport();
    await card(page, "m5").locator('[data-testid="inbox-approve"]').click();
    await expect.poll(() => p.decisions.m5?.decision).toBe("approve");
  } finally {
    p.close();
  }
});
