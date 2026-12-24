import { expect, test, type Page } from "@playwright/test";

// D48: the first visit (stage "browser e2e"): welcome, guided tour, recorded demo. The connect-an-agent steps are followed for real in inbox-onboarding.spec.ts.
test.skip(["INBOX_STAGE", "POLICY_STAGE", "OPERATOR_STAGE", "BOUNDARY_STAGE", "IDENTITY_STAGE"].some((v) => process.env[v] === "1"), "base stage only");

const id = (page: Page, t: string) => page.locator(`[data-testid="${t}"]`);

test("first visit: the welcome opens the tour, every step points at something on screen, and it does not come back", async ({ page }) => {
  await page.goto("/");
  await expect(id(page, "welcome")).toBeVisible();
  await id(page, "welcome-tour").click();
  await expect(id(page, "tour-next")).toBeFocused();
  const titles: string[] = [];
  for (let i = 0; i < 20; i++) {
    titles.push(await id(page, "tour-title").innerText());
    const target = await page.locator(".app").getAttribute("data-tour-step");
    const el = page.locator(`[data-tour="${target}"]`);
    await expect(el, `${titles[i]}: ${target}`).toBeInViewport();
    expect(await el.evaluate((e) => getComputedStyle(e).outlineStyle), "has the ring").toBe("solid");
    if ((await id(page, "tour-next").innerText()) === "Done") break;
    await page.keyboard.press("Enter"); // keyboard only: focus stays on Next
  }
  expect(titles[0]).toContain("1 of");
  expect(new Set(titles).size).toBe(titles.length);
  await page.keyboard.press("Enter");
  await expect(id(page, "tour")).toHaveCount(0);
  await expect(id(page, "guide-open")).toBeFocused();
  await page.reload();
  await expect(id(page, "guide-open")).toBeVisible();
  await expect(id(page, "welcome")).toHaveCount(0);
  await id(page, "guide-open").click(); // but it can be reopened
  await expect(id(page, "tour")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(id(page, "tour")).toHaveCount(0);
});

test("the welcome's demo button starts the recorded run, and the tour never covers the waiting call", async ({ page }) => {
  await page.goto("/");
  await id(page, "welcome-demo").click();
  await expect(id(page, "welcome")).toHaveCount(0);
  const approve = page.locator(".btn-approve").first();
  await expect(approve).toBeVisible({ timeout: 15_000 });
  await id(page, "guide-open").click();
  await expect(id(page, "tour")).toBeVisible();
  await expect(approve).toBeInViewport();
  await approve.click(); // Playwright refuses a click that another element would receive
  await expect(page.locator('[data-testid="tab-session-waiting"]')).toHaveCount(0);
  await expect(id(page, "mode-select")).toHaveValue("replay");
});

test("on a phone-sized screen the tour's text and buttons stay on screen at every step", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 740 });
  await page.goto("/");
  await id(page, "welcome-tour").click();
  for (let i = 0; i < 20; i++) {
    await expect(id(page, "tour-title")).toBeInViewport();
    await expect(id(page, "tour-next")).toBeInViewport({ ratio: 1 });
    const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(over, "no sideways scrolling").toBeLessThanOrEqual(0);
    if ((await id(page, "tour-next").innerText()) === "Done") break;
    await id(page, "tour-next").click();
  }
});
