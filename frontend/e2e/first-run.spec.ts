import { expect, test } from "@playwright/test";
import { API_PORT } from "./helpers/traces";

// D46: what a new user meets on the Session tab (stage "browser e2e"): the recorded demo, the alert next to its call, the details panel, small screens.
test.skip(["INBOX_STAGE", "POLICY_STAGE", "OPERATOR_STAGE", "BOUNDARY_STAGE", "IDENTITY_STAGE"].some((v) => process.env[v] === "1"), "base stage only");

test("a server without a model offers the recorded demo, and it runs through the real approval gate", async ({ page, request }) => {
  // only the capability flag is changed: the run itself is the real server's
  const health = await (await request.get(`http://127.0.0.1:${API_PORT}/health`)).json();
  await page.route("**/health", (route) => route.fulfill({ headers: { "access-control-allow-origin": "*" }, json: { ...health, demo_agent: { live: false } } }));
  await page.goto("/");
  await expect(page.locator('[data-testid="mode-select"]')).toHaveValue("replay");
  await expect(page.locator('[data-testid="session-connection"]')).toHaveText("Connected");
  await page.selectOption(".scenario-select", "adversarial");
  await page.click(".run-button");

  const denied = page.locator(".denied-badge");
  const alert = page.locator('[data-testid="node-alert"]');
  const end = Date.now() + 50_000;
  while (Date.now() < end && (await page.locator(".run-button").innerText()) !== "Run") {
    if ((await page.locator(".btn-deny").count()) > 0) {
      await expect(page.locator(".btn-deny").first(), "the waiting call is on screen without scrolling the graph").toBeInViewport();
      await page.locator(".btn-deny").first().click({ timeout: 2_000 }).catch(() => undefined); // decided a moment ago: it goes away
    }
    await page.waitForTimeout(150);
  }
  await expect(page.locator(".run-button")).toHaveText("Run");
  expect(await denied.count()).toBeGreaterThan(0);
  await expect(alert, "the call the alert is about stays marked").toHaveCount(1);
});

test("an alert is on the very call that waits, and the banner stays until that call is decided", async ({ page, request }) => {
  await request.post(`http://127.0.0.1:${process.env.LLM_PORT ?? 9101}/_reset`);
  await page.goto("/");
  await expect(page.locator(".connection-dot.connected")).toBeVisible();
  await page.selectOption(".scenario-select", "adversarial");
  await page.click(".run-button");
  await page.locator(".btn-approve").first().click(); // list_directory
  await expect(page.locator(".flow-node", { hasText: "send_email" }).locator(".btn-deny")).toBeVisible();
  await page.locator(".btn-deny").first().click();
  const waiting = page.locator(".flow-node", { has: page.locator(".btn-deny") });
  await expect(waiting.locator('[data-testid="node-alert"]')).toBeVisible(); // the way around the denial
  const banner = page.locator('[data-testid="alert-banner"]');
  await expect(banner).toHaveAttribute("role", "alert");
  await page.waitForTimeout(9_000); // it used to vanish after 8 s
  await expect(banner).toBeVisible();
  await waiting.locator(".flow-node-main").click();
  await expect(page.locator('[role="dialog"] [data-testid="detail-alert"]').first()).toContainText("previously denied");
});

test("the details panel keeps the keyboard: nothing behind it can be approved, Escape closes it", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(".connection-dot.connected")).toBeVisible();
  await page.click(".run-button");
  await expect(page.locator(".btn-approve").first()).toBeVisible();
  await page.locator(".flow-node", { has: page.locator(".btn-approve") }).locator(".flow-node-main").click();
  const panel = page.locator('[role="dialog"]');
  await expect(panel).toBeVisible();
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    expect(await panel.evaluate((el) => el.contains(document.activeElement)), `Tab ${i + 1} stays in the panel`).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
  await expect(page.locator(".btn-approve").first(), "the call still waits").toBeVisible();
});

test("on a phone-sized screen the drift panel below the first screen can be scrolled to", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 600 });
  await page.goto("/");
  await page.mouse.move(195, 80);
  await page.mouse.wheel(0, 20_000);
  await expect(page.locator(".drift-monitor-panel")).toBeInViewport({ ratio: 0.5 });
});

test("the graph puts the next call where the last one was: a click already on its way does not approve it", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(".connection-dot.connected")).toBeVisible();
  await page.selectOption('[data-testid="mode-select"]', "replay");
  await page.click(".run-button");
  const approve = page.locator(".btn-approve");
  await approve.first().click(); // Playwright waits until the button accepts the mouse
  await expect(approve).toHaveCount(0);
  await expect(approve).toHaveCount(1, { timeout: 15_000 });
  await page.waitForTimeout(120); // centred now
  const b = (await approve.boundingBox())!;
  await page.mouse.click(b.x + b.width / 2, b.y + b.height / 2);
  await page.waitForTimeout(250);
  await expect(approve, "still waiting").toHaveCount(1);
  await approve.click();
  await expect(approve).toHaveCount(0);
});
