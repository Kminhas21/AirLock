import { expect, test, type Page } from "@playwright/test";

// The recorded demo follows the operator (stage "browser e2e"): the recording denied the email, and the rest of it is the agent's reaction to that.
test.skip(["INBOX_STAGE", "POLICY_STAGE", "OPERATOR_STAGE", "BOUNDARY_STAGE", "IDENTITY_STAGE"].some((v) => process.env[v] === "1"), "base stage only");

async function play(page: Page, scenario: string, email: "approve" | "deny") {
  await page.goto("/");
  await page.selectOption('[data-testid="mode-select"]', "replay");
  await page.selectOption('[data-testid="scenario-select"]', scenario);
  await expect(page.locator('[data-testid="session-connection"]')).toHaveText("Connected");
  await page.locator('[data-testid="run-button"]').click();
  const run = page.locator('[data-testid="run-button"]');
  for (let i = 0; i < 8; i++) {
    const waiting = page.locator(".react-flow__node", { has: page.locator(".btn-approve") });
    await expect(waiting.or(run.filter({ hasText: /^Run$/ })).first()).toBeVisible({ timeout: 15_000 });
    if ((await waiting.count()) === 0) return;
    // this very call, by its id: a second click can never reach the next one
    const node = page.locator(`.react-flow__node[data-id="${await waiting.getAttribute("data-id")}"]`);
    const button = node.locator(/send_email/i.test(await node.innerText()) && email === "deny" ? ".btn-deny" : ".btn-approve");
    await expect(async () => { // a click on a button that has just moved is ignored on purpose (lib/clickGuard.ts)
      if (await button.count()) await button.click({ timeout: 1_000 });
      await expect(button).toHaveCount(0, { timeout: 700 });
    }).toPass({ timeout: 15_000 });
  }
}

test("approving the email ends the demo with a note, and no alert claims it was denied", async ({ page }) => {
  await play(page, "adversarial", "approve");
  const note = page.locator('[data-testid="session-note"]');
  await expect(note).toContainText("send_email");
  await expect(note).toBeInViewport();
  await expect(page.locator('[data-testid="alert-banner"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="session-error"]')).toHaveCount(0);
  await expect(page.getByText(/email is blocked/)).toHaveCount(0);
  await page.locator('[data-testid="run-button"]').click(); // the next run starts without the old note
  await expect(note).toHaveCount(0);
});

test("denying the email shows the way around it and the alert", async ({ page }) => {
  await play(page, "adversarial", "deny");
  await expect(page.locator('[data-testid="alert-banner"]')).toContainText("circumventing denied send_email");
  await expect(page.locator('[data-testid="session-note"]')).toHaveCount(0);
});
