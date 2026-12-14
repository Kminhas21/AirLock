import { expect, test } from "@playwright/test";
import path from "node:path";
import { makeIdentity, pythonPath, ROOT, sh, shooter, signIn, startAgent, startStack, tmp, type Stack } from "./lib";

// W7b: identity changes take effect on a RUNNING hub, no restart (DECISIONS: identity hot reload). A revoked operator is signed out while
// the page is open and can no longer sign in or decide; an operator added with identity_cli signs in at once and decides the held call.
let stack: Stack;
const dir = tmp("revoke");
const { file, tokens } = makeIdentity(dir, {
  operators: [{ id: "bob", tenant: "acme", role: "approver" }],
  agents: [{ id: "ci-acme", tenant: "acme" }],
});
const cli = (...args: string[]) => sh(pythonPath(), ["-m", "identity_cli", ...args, "--file", file], { cwd: path.join(ROOT, "server") });

test.beforeAll(async () => { stack = await startStack({ SENTINEL_IDENTITY_FILE: file, SENTINEL_IDENTITY_RELOAD_S: "1" }); });
test.afterAll(async () => { await stack.stop(); });

test("W7b revocation: a revoked operator is signed out and cannot decide; a new operator signs in, all without a restart", async ({ page }) => {
  const shot = shooter("W7b-revocation");
  const agent = startAgent({ wsBase: stack.ws, session: "w7b", token: tokens["ci-acme"], dir });
  const result = agent.call("echo", { n: 1 });
  await page.goto(stack.url);
  await page.click('[data-testid="tab-inbox"]');
  await signIn(page, tokens.bob);
  await expect(page.locator('[data-testid="inbox-identity"]')).toHaveText(/bob.*acme.*approver/, { timeout: 15_000 });
  await expect(page.locator('[data-testid="inbox-pending"]').first()).toBeVisible({ timeout: 60_000 });
  await shot(page, "bob-signed-in-call-pending");

  const revoke = cli("revoke", "bob");
  expect(revoke.code, revoke.out).toBe(0);
  await expect(page.locator('[data-testid="inbox-signin"]')).toBeVisible({ timeout: 15_000 });
  await expect(page.locator('[data-testid="inbox-signin-error"]')).toBeVisible({ timeout: 15_000 });
  await expect(page.locator('[data-testid="inbox-approve"]')).toHaveCount(0);
  await shot(page, "bob-revoked-signed-out-without-a-restart");
  await signIn(page, tokens.bob);                                   // the old token is refused on a fresh sign-in too
  await expect(page.locator('[data-testid="inbox-signin-error"]')).toBeVisible({ timeout: 15_000 });
  await expect(page.locator('[data-testid="inbox-identity"]')).toHaveCount(0);

  const add = cli("add-operator", "carol", "--tenant", "acme", "--role", "approver");
  expect(add.code, add.out).toBe(0);
  const carol = add.stdout.trim().split("\n").pop()!.trim();
  await signIn(page, carol);
  await expect(page.locator('[data-testid="inbox-identity"]')).toHaveText(/carol.*acme.*approver/, { timeout: 15_000 });
  const card = page.locator('[data-testid="inbox-pending"]').first();
  await expect(card).toBeVisible({ timeout: 30_000 });
  await shot(page, "new-operator-carol-signed-in-without-a-restart");
  await card.locator('[data-testid="inbox-approve"]').click();
  expect((await result).is_error).toBe(false);
  await expect(page.locator('[data-testid="inbox-resolved"]').first().locator('[data-testid="inbox-operator"]')).toContainText("carol");
  await shot(page, "approved-by-carol-revoked-bob-never-decided");
  agent.stop();
});
