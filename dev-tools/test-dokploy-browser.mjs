import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {mkdir, writeFile} from "node:fs/promises";
import {fileURLToPath} from "node:url";

const require = createRequire(new URL("../ui/package.json", import.meta.url));
const {chromium, expect} = require("@playwright/test");
const baseURL = process.env.DOKPLOY_TEST_URL;
assert.ok(baseURL && process.env.KESTRA_OWNER_EMAIL && process.env.KESTRA_OWNER_PASSWORD);

const browser = await chromium.launch({headless: true, channel: process.env.DOKPLOY_TEST_BROWSER_CHANNEL || undefined});
try {
    const page = await browser.newPage({baseURL, viewport: {width: 1440, height: 1000}});
    const errors = [];
    const failedRequests = [];
    page.on("pageerror", error => errors.push(error.stack || error.message));
    page.on("requestfailed", request => {
        const url = new URL(request.url());
        failedRequests.push({url: url.origin + url.pathname, error: request.failure()?.errorText});
    });
    page.on("response", response => {
        if (response.status() >= 500) errors.push(`HTTP ${response.status()} ${new URL(response.url()).pathname}`);
    });
    await page.route(url => url.origin === "https://api.kestra.io" &&
        ["/v1/config", "/v1/feeds", "/v1/reports/events"].includes(url.pathname), async route => {
        const request = route.request();
        const headers = {
            "access-control-allow-origin": new URL(baseURL).origin,
            "access-control-allow-credentials": "true",
            "access-control-allow-methods": "GET, POST, OPTIONS",
            "access-control-allow-headers": "content-type",
        };
        if (request.method() === "OPTIONS" || new URL(request.url()).pathname === "/v1/reports/events") {
            await route.fulfill({status: 204, headers});
        } else {
            await route.fulfill({headers, json: new URL(request.url()).pathname === "/v1/feeds"
                ? {feeds: [], version: "0.0.0"} : {id: "dokploy-test"}});
        }
    });
    await page.goto("/", {waitUntil: "domcontentloaded"});
    await expect(page).toHaveURL(/\/login(?:\?|$)/, {timeout: 30000});
    const uiURL = new URL("./", page.url());
    await page.goto(new URL("setup", uiURL).href, {waitUntil: "domcontentloaded"});
    await expect(page).toHaveURL(/\/login(?:\?|$)/, {timeout: 30000});
    await page.locator("input[name=username]").fill(process.env.KESTRA_OWNER_EMAIL);
    await page.locator("input[name=password]").fill(process.env.KESTRA_OWNER_PASSWORD);
    const login = page.waitForResponse(response => new URL(response.url()).pathname === "/api/v1/login");
    await page.locator("button[type=submit]").click();
    assert.equal((await login).status(), 204);
    await expect(page.locator("input[name=password]")).toHaveCount(0, {timeout: 30000});

    const routes = [
        ["/main/identity/users", "create-account"],
        ["/main/identity/service-accounts", "create-service-account"],
        ["/main/secrets", "create-secret"],
        ["/main/admin/auditlogs", "audit-search"],
    ];
    for (const [route, control] of routes) {
        await page.goto(new URL(route.slice(1), uiURL).href, {waitUntil: "domcontentloaded"});
        await expect(page.locator(`[data-test="${control}"]`)).toBeVisible({timeout: 30000});
    }
    const output = new URL("../build/dokploy-validation/browser/", import.meta.url);
    await mkdir(output, {recursive: true});
    await page.screenshot({path: fileURLToPath(new URL("audit-page.png", output)), fullPage: true});
    await writeFile(new URL("diagnostics.json", output), JSON.stringify({errors, failedRequests}, null, 2));
    assert.deepEqual(errors, [], "The packaged UI produced browser errors");
    console.log("Packaged UI login, accounts, service accounts, secrets, and audit pages passed.");
} finally {
    await browser.close();
}
