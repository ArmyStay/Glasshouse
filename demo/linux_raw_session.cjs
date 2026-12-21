"use strict";

const { chromium } = require("playwright");
const readline = require("readline");

async function main() {
  const input = readline.createInterface({ input: process.stdin });
  const lines = input[Symbol.asyncIterator]();
  const startup = await lines.next();
  const { url, marker, cookieValue } = JSON.parse(startup.value);
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(url, { waitUntil: "domcontentloaded" });
  const note = page.locator("#note");
  await note.fill(marker);
  const save = page.locator("#save");
  await save.click();
  const result = page.locator("#result");
  await result.innerText();
  await page.title();
  await context.addCookies([{ name: "demo_only", value: cookieValue, url }]);
  await context.cookies();
  const cdp = await context.newCDPSession(page);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");
  await cdp.send("Runtime.evaluate", { expression: "document.title" });
  await cdp.send("Storage.getCookies");
  await cdp.send("Browser.getVersion");
  await cdp.send("Page.captureScreenshot", { format: "png" });
  await cdp.send("Page.navigate", { url });
  await page.screenshot();
  process.stdout.write("READY\n");
  await lines.next(); // hold until the host sends "capture"
  await context.close();
  input.close();
  await browser.close();
}

main().catch((error) => {
  process.stderr.write(String(error && error.stack || error) + "\n");
  process.exitCode = 1;
});
