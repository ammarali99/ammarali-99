/* Every page of the owner in Chromium, on a phone and on a computer: node pages.mjs ADDRESS PASSWORD [folder for pictures]
   Nothing may stick out sideways or be cut off, everything to press must be big enough for a finger, and the browser may report no fault. Prints what's wrong.
   Which font a computer has decides how wide the words are. So all of it also runs with letters that are wider than in any usual font. */
import { createRequire } from "module";
import { existsSync } from "fs";
const folders = [process.env.PLAYWRIGHT, "/opt/node-tools/node_modules"].filter((f) => f && existsSync(f));
const { chromium } = createRequire(folders.length ? `${folders[0]}/` : import.meta.url)("playwright");
const [address, password, pictures] = process.argv.slice(2), browser = await chromium.launch(), wrong = [], seen = [];
const WIDE = '\n* { font-family: "DejaVu Sans", Verdana, sans-serif !important; letter-spacing: .1em !important; }\n';
const phone = { viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true, deviceScaleFactor: 2 }, small = { viewport: { width: 320, height: 600 }, isMobile: true, hasTouch: true };

for (const [name, { wide, ...options }] of Object.entries({
  phone, small, desktop: { viewport: { width: 1200, height: 850 } }, "phone-dark": { ...phone, colorScheme: "dark" },
  "phone-wide": { ...phone, wide: true }, "small-wide": { ...small, wide: true }, "desktop-wide": { viewport: { width: 720, height: 850 }, wide: true },
})) {
  const context = await browser.newContext(options);
  if (wide) {  // In the server's own style sheet: the page's rules allow no other.
    await context.route("**/static/admin.css", async (route) => {
      const own = await route.fetch();
      await route.fulfill({ response: own, body: await own.text() + WIDE });
    });
  }
  const page = await context.newPage();
  page.on("console", (m) => m.type() === "error" && wrong.push(`${name} ${page.url()}: ${m.text()}`));
  page.on("pageerror", (e) => wrong.push(`${name}: ${e}`));
  page.on("request", (r) => !r.url().startsWith(address) && wrong.push(`${name}: asked for ${r.url()}`));
  const look = async (title) => {
    await page.waitForLoadState("load");
    const found = await page.evaluate(() => {
      const wide = document.documentElement.scrollWidth - document.documentElement.clientWidth;
      const small = [...document.querySelectorAll("button, nav a, .filter a, summary, select, input:not([type=hidden])")].filter((e) => {
        const box = (e.matches("[type=checkbox]") ? e.closest("label") : e).getBoundingClientRect();
        return box.width > 0 && (box.height < 34 || box.width < 34);
      }).map((e) => e.outerHTML.slice(0, 80));
      const unnamed = [...document.querySelectorAll("input:not([type=hidden]), select, textarea")].filter((e) => !e.labels.length && !e.ariaLabel).map((e) => e.name);
      const cut = [...document.querySelectorAll("button, .button, nav a, .chip, .role span, td, h1, h2")].filter((e) => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== "inline")
        .map((e) => e.textContent.trim().slice(0, 60));
      return { wide, small, unnamed, cut, spaced: getComputedStyle(document.body).letterSpacing !== "normal", styled: getComputedStyle(document.body).margin === "0px" };
    });
    if (found.wide > 0) { wrong.push(`${name} ${title}: ${found.wide} px stick out`); }
    if (found.cut.length) { wrong.push(`${name} ${title}: wider than its place ${found.cut}`); }
    if (found.spaced !== Boolean(wide)) { wrong.push(`${name} ${title}: the wide letters are missing`); }
    if (found.small.length) { wrong.push(`${name} ${title}: too small ${found.small}`); }
    if (found.unnamed.length) { wrong.push(`${name} ${title}: without a name ${found.unnamed}`); }
    if (!found.styled) { wrong.push(`${name} ${title}: the styles didn't load`); }
    seen.push(`${name} ${title}`);
    if (pictures) { await page.screenshot({ path: `${pictures}/${name}-${title}.png`, fullPage: true }); }
  };
  await page.goto(address);
  await look("sign-in");
  await page.fill("#name", "owner");
  await page.fill("#password", password);
  await page.click("button.main");
  await page.waitForURL(`${address}/`);
  await look("situations");
  await page.click(".group");
  await page.waitForURL("**/situations/*");
  await look("situation");
  await page.goto(`${address}/cards`);
  await look("cards");
  await page.goto(`${address}/cards/company_light`);
  await look("card");
  await page.locator("details").evaluateAll((all) => all.forEach((d) => { d.open = true; }));
  await look("card-open");
  await page.goto(`${address}/version`);
  await look("version");
  await page.goto(`${address}/versions`);
  await look("versions");
  await page.goto(`${address}/tests`);
  await look("tests");
  await page.goto(`${address}/versions`);
  const release = page.locator("table a").first();
  if (await release.count()) { await release.click(); await page.waitForURL("**/versions/*"); await look("release"); }
  await page.goto(`${address}/situations/none`);
  await look("message");
  wrong.splice(0, wrong.length, ...wrong.filter((w) => !w.includes("/situations/none: Failed to load resource")));  // That 404 is meant.
  // The session ends while a card is being changed. What was typed comes along.
  await page.goto(`${address}/cards/company_light`);
  const title = `Typed on ${name}`, saved = (path) => page.waitForURL((url) => url.pathname === path);
  await page.fill('[name="title en"]', title);
  await context.clearCookies();
  await page.click(".save button.main");
  await page.waitForSelector("text=what you typed isn't lost");
  await look("signed-out");
  await page.fill("#name", "owner");
  await page.fill("#password", password);
  await page.click("button.main");
  await page.waitForSelector("h1:text('Not saved yet')");
  await look("again");
  await page.click("button.main");
  await saved("/cards");
  if (!(await page.innerText("#company_light")).includes(title)) { wrong.push(`${name}: what was typed is gone`); }
  // Another window was quicker.
  const other = await context.newPage();
  await Promise.all([page, other].map((p) => p.goto(`${address}/cards/company_light`)));
  await other.fill('[name="title en"]', "The other window");
  await other.click(".save button.main");
  await other.close();
  await page.fill('[name="title en"]', title);
  await page.click(".save button.main");
  await page.waitForSelector("text=changed in another window");
  await look("conflict");
  await page.click(".save button.main");
  await saved("/cards");
  wrong.splice(0, wrong.length, ...wrong.filter((w) => !/\/cards\/company_light: Failed to load resource.* (401|409)/.test(w)));  // These are meant too.
  await page.click("header button");
  await page.waitForURL(`${address}/sign-in`);
  await context.close();
}
await browser.close();
console.log(JSON.stringify({ wrong, seen: seen.length }));
