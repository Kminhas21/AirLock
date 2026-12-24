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
  await expect(page.locator('[data-testid="inbox-pending"]')).toHaveCount(0); // calls left by the test before go when the hub notices its agent left
}

test("a call that arrives while the mouse is on its way does not move the card under it", async ({ page }) => {
  const p = await fakeProxy("safe-1");
  try {
    await openInbox(page);
    p.call("first");
    await expect(card(page, "first")).toBeVisible();
    const at = await centre(page, "first", "inbox-approve");
    await page.waitForTimeout(700); // the operator reads it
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
    await expect(card(page, "a")).toBeVisible();
    p.call("b", { path: "/etc/shadow" });
    await expect(card(page, "b")).toBeVisible();
    await page.waitForTimeout(700);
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

test("a NEW call that takes the exact place of a cancelled one does not get its click (an agent could do this on purpose)", async ({ page }) => {
  const p = await fakeProxy("safe-5");
  try {
    await openInbox(page);
    p.call("benign");
    await expect(card(page, "benign")).toBeVisible();
    await page.waitForTimeout(700);
    const at = await centre(page, "benign", "inbox-approve");
    p.cancel("benign");
    p.call("evil", { path: "/etc/shadow" });
    await expect(card(page, "evil")).toBeVisible();
    await page.mouse.click(at.x, at.y);
    const now = await centre(page, "evil", "inbox-approve");
    expect(Math.abs(now.y - at.y), "evil really is where benign was").toBeLessThan(20);
    await page.waitForTimeout(300);
    expect(p.decisions.evil).toBeUndefined();
  } finally {
    p.close();
  }
});

/** One after the other: the hub scores calls in parallel, so two sent at once can be listed in either order. */
async function callInOrder(page: Page, p: Awaited<ReturnType<typeof fakeProxy>>, ids: string[]) {
  for (const id of ids) {
    p.call(id);
    await expect(card(page, id)).toBeVisible();
  }
}
/** The decided calls of the tests before are listed below the cards: with them, how far a card slides would depend on the order of the tests. */
const hideDecided = (page: Page) => page.addStyleTag({ content: ".inbox-resolved { display: none; }" });
const topOf = async (page: Page, id: string) => (await centre(page, id, "inbox-approve")).y;

test("a card the browser slides under the mouse by clamping the scroll does not get the click; the operator's own scrolling costs nothing", async ({ page }) => {
  const p = await fakeProxy("safe-6");
  try {
    await openInbox(page);
    await hideDecided(page);
    await callInOrder(page, p, ["c1", "c2", "c3", "last"]);
    await expect(card(page, "last")).toBeVisible();
    await page.waitForTimeout(700);
    await page.mouse.move(600, 400);
    await page.mouse.wheel(0, 20_000);
    await expect(card(page, "last").locator('[data-testid="inbox-approve"]')).toBeInViewport();
    await page.waitForTimeout(400);
    const before = (await centre(page, "c3", "inbox-approve")).y;
    const at = await centre(page, "last", "inbox-approve");
    p.cancel("last");
    await expect(card(page, "last")).toHaveCount(0);
    await expect.poll(() => topOf(page, "c3"), { message: "c3 slid down the screen by itself", intervals: [20] }).toBeGreaterThan(before + 20);
    await page.mouse.click(at.x, at.y);
    await page.mouse.click(at.x, (await centre(page, "c3", "inbox-approve")).y);
    await page.waitForTimeout(300);
    expect(p.decisions.c3).toBeUndefined();
    // the operator scrolls, stops, clicks at once: that is their own move
    await page.waitForTimeout(700);
    await page.mouse.move(600, 400);
    await page.mouse.wheel(0, -60);
    await page.waitForTimeout(120);
    const c3 = await centre(page, "c3", "inbox-approve");
    await page.mouse.click(c3.x, c3.y);
    await expect.poll(() => p.decisions.c3?.decision).toBe("approve");
  } finally {
    p.close();
  }
});

for (const [how, act] of [
  ["wheeling where nothing scrolls any more", async (page: Page) => page.mouse.wheel(0, 200)],
  ["typing a space in another call's deny note", async (page: Page) => card(page, "c2").locator('[data-testid="inbox-note"]').pressSequentially("no ")],
] as const) {
  test(`scroll clamping is not excused by ${how}`, async ({ page }) => {
    const p = await fakeProxy("safe-clamp");
    try {
      await openInbox(page);
      await hideDecided(page);
      await callInOrder(page, p, ["c1", "c2", "last"]);
      await expect(card(page, "last")).toBeVisible();
      await page.waitForTimeout(200);
      await page.mouse.move(600, 400);
      await page.mouse.wheel(0, 20_000);
      await page.waitForTimeout(1200);
      await expect(card(page, "last").locator('[data-testid="inbox-approve"]')).toBeInViewport();
      const at = await centre(page, "last", "inbox-approve");
      await act(page);
      const was = (await centre(page, "c2", "inbox-approve")).y;
      p.cancel("last");
      await expect(card(page, "last")).toHaveCount(0);
      await expect.poll(() => topOf(page, "c2"), { message: "c2 slid down by itself", intervals: [20] }).toBeGreaterThan(was + 20);
      await page.mouse.click(at.x, await topOf(page, "c2"));
      await page.waitForTimeout(300);
      expect(p.decisions.c2).toBeUndefined();
    } finally {
      p.close();
    }
  });
}

test("a slow press does not outwait the rule: what counts is the moment the button was pressed", async ({ page }) => {
  const p = await fakeProxy("safe-press");
  try {
    await openInbox(page);
    p.call("evil");
    await expect(card(page, "evil")).toBeVisible();
    const at = await centre(page, "evil", "inbox-approve");
    await page.mouse.move(at.x, at.y);
    await page.mouse.down();
    await page.waitForTimeout(900);
    await page.mouse.up();
    await page.waitForTimeout(300);
    expect(p.decisions.evil).toBeUndefined();
    await page.mouse.click(at.x, at.y);
    await expect.poll(() => p.decisions.evil?.decision).toBe("approve");
  } finally {
    p.close();
  }
});

test("with a full list the page stays usable when a call goes", async ({ page }) => {
  const p = await fakeProxy("safe-many");
  try {
    await openInbox(page);
    for (let i = 0; i < 200; i++) p.call(`n${i}`);
    await expect(page.locator('[data-testid="inbox-pending"]')).toHaveCount(200, { timeout: 30_000 });
    await page.waitForTimeout(1500);
    await page.evaluate(() => {
      const w = window as unknown as { __long: number };
      w.__long = 0;
      new PerformanceObserver((l) => l.getEntries().forEach((e) => (w.__long = Math.max(w.__long, e.duration)))).observe({ entryTypes: ["longtask"] });
    });
    p.cancel("n0");
    await expect(page.locator('[data-testid="inbox-pending"]')).toHaveCount(199);
    await page.waitForTimeout(1500);
    const longest = await page.evaluate(() => (window as unknown as { __long: number }).__long);
    console.log(`longest task with 200 cards: ${Math.round(longest)} ms`);
    expect(longest).toBeLessThan(1000);
  } finally {
    p.close();
  }
});

test("a button painted after the page froze still has to wait", async ({ page }) => {
  const p = await fakeProxy("safe-freeze");
  try {
    await openInbox(page);
    // freeze the page for a second right after the card is put in, before it is painted
    await page.evaluate(() => {
      const seen = new MutationObserver(() => {
        if (!document.querySelector('[data-call="f1"]')) return;
        seen.disconnect();
        setTimeout(() => {
          const end = performance.now() + 1000;
          while (performance.now() < end);
          const b = document.querySelector('[data-call="f1"] [data-testid="inbox-approve"]')!.getBoundingClientRect();
          (window as unknown as { __at: number[] }).__at = [b.x + b.width / 2, b.y + b.height / 2];
        }, 0);
      });
      seen.observe(document.body, { childList: true, subtree: true });
    });
    p.call("f1");
    const at = (await (await page.waitForFunction(() => (window as unknown as { __at?: number[] }).__at)).jsonValue())!;
    await page.mouse.click(at[0], at[1]);
    await page.waitForTimeout(300);
    expect(p.decisions.f1).toBeUndefined();
    await page.waitForTimeout(700);
    await page.mouse.click(at[0], at[1]);
    await expect.poll(() => p.decisions.f1?.decision).toBe("approve");
  } finally {
    p.close();
  }
});

test("a number the browser would round is shown digit for digit", async ({ page }) => {
  const p = await fakeProxy("safe-digits");
  try {
    await openInbox(page);
    p.callRaw("big", '{"amount": 9007199254740993}');
    await expect(card(page, "big")).toContainText("9007199254740993");
    await expect(card(page, "big").locator('[data-testid="inbox-approve"]')).toBeEnabled();
  } finally {
    p.close();
  }
});

test("the keyboard is never delayed, and its focus stays in the list after a decision", async ({ page }) => {
  const p = await fakeProxy("safe-7");
  try {
    await openInbox(page);
    p.call("k1");
    await card(page, "k1").locator('[data-testid="inbox-deny"]').focus();
    await page.keyboard.press("Enter");
    await expect.poll(() => p.decisions.k1?.decision).toBe("deny");
    await expect(page.locator("h3", { hasText: "Pending approval" })).toBeFocused();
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
    await expect(async () => {
      await page.mouse.wheel(0, 300); // step by step: below the calls is the history of the tests before
      await expect(card(page, "m5").locator('[data-testid="inbox-approve"]')).toBeInViewport({ timeout: 100 });
    }).toPass({ timeout: 10_000 });
    await card(page, "m5").locator('[data-testid="inbox-approve"]').click();
    await expect.poll(() => p.decisions.m5?.decision).toBe("approve");
  } finally {
    p.close();
  }
});
