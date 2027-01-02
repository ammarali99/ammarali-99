/* Uses sign.html as the owner does, in Chromium and opened from a file. For test_sign.py and circle.py:
     node sign.mjs make PASSWORD KEY_FILE                      prints {"says", "public"}
     node sign.mjs sign PASSWORD KEY_FILE CARDS_FILE OUT_FILE [LAST_FILE]
                                                               prints {"says", "what", "titles", "cards", "step", "loud", "compared", "changes"}
   PLAYWRIGHT: the folder node_modules with Playwright in it, if it can't be found without. */
import { createRequire } from "module";
import { fileURLToPath } from "url";
import { existsSync } from "fs";
const folders = [process.env.PLAYWRIGHT, "/opt/node-tools/node_modules"].filter((f) => f && existsSync(f));
const { chromium } = createRequire(folders.length ? `${folders[0]}/` : import.meta.url)("playwright");
const [what, password, keyFile, cardsFile, out, lastFile] = process.argv.slice(2);
const browser = await chromium.launch(), page = await (await browser.newContext({ acceptDownloads: true })).newPage(), wrong = [];
page.on("console", (m) => m.type() === "error" && wrong.push(m.text()));
page.on("pageerror", (e) => wrong.push(String(e)));
page.on("request", (r) => !/^(file|blob):/.test(r.url()) && wrong.push(`asked for ${r.url()}`));
await page.goto(new URL("../sign.html", import.meta.url).href);

async function press(button, box, file) {
  const saved = page.waitForEvent("download", { timeout: 60000 }).then((d) => d.saveAs(file).then(() => d.suggestedFilename())).catch(() => null);
  const says = page.locator(box);
  await page.click(button);
  await page.waitForFunction((b) => !["", "One moment..."].includes(document.querySelector(b).textContent), box, { timeout: 60000 });
  const bad = (await says.getAttribute("class")) === "bad";
  return { says: await says.textContent(), bad, name: bad ? null : await saved };
}

const answer = {};
if (what === "make") {
  await page.fill("#new", password);
  await page.fill("#again", password);
  Object.assign(answer, await press("#make", "#make-says", keyFile), { public: await page.textContent("#public") });
} else {
  await page.setInputFiles("#key-file", keyFile);
  await page.fill("#password", password);
  if (lastFile) { await page.setInputFiles("#last-file", lastFile); }
  await page.setInputFiles("#cards-file", cardsFile);
  await page.waitForFunction(() => !document.querySelector("#sign").disabled || document.querySelector("#sign-says").textContent, null, { timeout: 10000 });
  if (await page.isEnabled("#sign")) {
    const lines = (list) => page.locator(`${list} > li`).evaluateAll((all) => all.map((li) => [...li.childNodes].map((n) => n.textContent).join("\n")));
    const step = page.locator("#step"), loud = (await step.isVisible()) && (await step.getAttribute("class")) === "bad";
    Object.assign(answer, { cards: await lines("#titles"), step: await step.textContent(), loud, compared: await page.textContent("#compared"), changes: await lines("#changes") });
    // On a small phone, also with letters wider than in any usual font.
    await page.locator("details").evaluateAll((all) => all.forEach((d) => { d.open = true; }));
    for (const spacing of ["normal", "0.1em"]) {
      await page.setViewportSize({ width: 320, height: 700 });
      const out = await page.evaluate((s) => { document.body.style.letterSpacing = s; return document.documentElement.scrollWidth - document.documentElement.clientWidth; }, spacing);
      if (out > 0) { wrong.push(`${out} px stick out with letter-spacing ${spacing}`); }
    }
    Object.assign(answer, { what: await page.textContent("#what"), titles: await page.locator("#titles li").evaluateAll((all) => all.map((li) => li.firstChild.textContent)) }, await press("#sign", "#sign-says", out));
  } else {
    Object.assign(answer, { says: await page.textContent("#sign-says"), bad: true });
  }
}
if (process.env.PICTURE) { await page.screenshot({ path: process.env.PICTURE, fullPage: true }); }
console.log(JSON.stringify({ ...answer, wrong }));
await browser.close();
