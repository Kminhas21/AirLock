import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { REPO_ROOT } from "./helpers/traces";
import { forwardStderr } from "./helpers/stderr";

// D48: "Connect your first agent", followed literally with a real proxy (stage "browser inbox").
test.skip(process.env.INBOX_STAGE !== "1", "inbox stage only (INBOX_STAGE=1)");

test("the snippets on the page really connect an agent, and its first call shows up", async ({ page }) => {
  await page.goto("/");
  await page.click('[data-testid="tab-inbox"]');
  await expect(page.locator('[data-testid="connect-agent"]')).toBeVisible();
  const read = async (n: string) => JSON.parse((await page.locator(`[data-testid="snippet-${n}"]`).textContent())!);
  const proxy = await read("proxy.json");
  const client = (await read("MCP config")).mcpServers.sentinel;
  expect(client.args.slice(0, 3)).toEqual(["-m", "sentinel_proxy", "--config"]);
  expect(JSON.stringify([proxy, client]), "the page's own token is not in a snippet").not.toContain(process.env.INBOX_TOKEN);

  // the user's part: a tool server, the real paths, the token
  proxy.servers.files = { command: "python", args: [path.join(REPO_ROOT, "tests/proxy/fake_downstream.py")] };
  const cfg = path.join(mkdtempSync(path.join(tmpdir(), "onb-")), "proxy.json");
  writeFileSync(cfg, JSON.stringify(proxy));
  expect(Object.keys(client.env)).toEqual(["PYTHONPATH", "SENTINEL_WS_TOKEN"]);
  const agent = spawn("python", [path.join(REPO_ROOT, "tests/proxy/agent_cli.py"), cfg, "echo", '{"text":"hi"}'],
    { cwd: REPO_ROOT, env: { ...process.env, PYTHONPATH: REPO_ROOT, SENTINEL_WS_TOKEN: process.env.INBOX_TOKEN } });
  forwardStderr(agent, "agent onboarding.spec");
  const done = new Promise((r) => agent.on("close", r));
  const card = page.locator('[data-testid="inbox-pending"]').first();
  await expect(card).toBeVisible({ timeout: 30_000 });
  await expect(page.locator('[data-testid="connect-agent"]')).toHaveJSProperty("open", false);
  await card.locator('[data-testid="inbox-approve"]').click();
  await done;
  await expect(page.locator('[data-testid="inbox-resolved"]').first()).toContainText("echo");
});
