import { defineConfig } from "@playwright/test";
import { BASE_URL } from "./container.ts";

// CI uses the Chrome already on the runner; locally CHROME_PATH points at a Chromium. Browsers are never downloaded.
const chromePath = process.env.CHROME_PATH;

export default defineConfig({
  testDir: ".",
  testMatch: "**/*.e2e.ts",
  workers: 1,
  retries: 0,
  fullyParallel: false,
  timeout: 180_000,
  expect: { timeout: 30_000 },
  globalSetup: "./global-setup.ts",
  globalTeardown: "./global-teardown.ts",
  reporter: [["list"], ["html", { open: "never", outputFolder: "../playwright-report" }]],
  outputDir: "../test-results",
  use: {
    baseURL: BASE_URL,
    headless: true,
    // A missing element fails within half a minute instead of at the end of the test's 10 minutes.
    actionTimeout: 30_000,
    viewport: { width: 1280, height: 900 },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    ...(chromePath
      ? { launchOptions: { executablePath: chromePath, args: ["--no-proxy-server"] } }
      : { channel: "chrome", launchOptions: { args: ["--no-proxy-server"] } }),
  },
});
