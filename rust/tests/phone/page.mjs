/* Tests of the phone page (rust/phone.html) in Chromium with the pretend engine: node page.mjs [folder of the global node modules]
   Needs Playwright. The page is served as the Android shell does it: from the same address, with the same rules, nothing else. */
import { createRequire } from "module";
import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import assert from "assert/strict";
const here = fileURLToPath(new URL(".", import.meta.url));
const { chromium } = createRequire(`${process.argv[2] || "/opt/node22/lib/node_modules"}/`)("playwright");
const browser = await chromium.launch(), demo = readFileSync(`${here}demo.js`, "utf8"), html = readFileSync(`${here}../../phone.html`, "utf8");
const HOME = "https://appassets.androidplatform.net/";

async function open({ size = [360, 800], dark = false, font = 100, calm = false, ...story } = {}) {
  const context = await browser.newContext({ viewport: { width: size[0], height: size[1] }, colorScheme: dark ? "dark" : "light", hasTouch: true, isMobile: true, reducedMotion: calm ? "reduce" : "no-preference" });
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  page.wrong = [];
  page.on("console", (m) => ["error", "warning"].includes(m.type()) && page.wrong.push(m.text()));
  page.on("pageerror", (e) => page.wrong.push(`${e} ${e.stack}`));
  await page.route("**/*", (route) => {
    if (route.request().url() !== HOME) {
      page.wrong.push(`request: ${route.request().url()}`);
      return route.fulfill({ status: 403, body: "" });
    }
    const nonce = randomBytes(18).toString("base64url"); // As in MainActivity.java.
    return route.fulfill({ contentType: "text/html; charset=utf-8", body: html.replaceAll("NONCE", nonce), headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` } });
  });
  await page.addInitScript({ content: `window.DEMO = ${JSON.stringify({ speed: 25, ...story })};\n${demo}` });
  await page.goto(HOME);
  if (font !== 100) {
    await page.evaluate((f) => { document.documentElement.style.fontSize = `${f}%`; }, font);
  }
  await page.waitForTimeout(150);
  page.key = (k) => page.click(`[data-k="${k}"]`);
  page.title = () => page.textContent("main:not([hidden]) h1").then((x) => x.replaceAll("\u2060", ""));
  page.says = (text) => page.waitForFunction((x) => [...document.querySelectorAll("dialog[open] h1, main:not([hidden]) h1")].some((h) => h.textContent.replaceAll("\u2060", "").includes(x)), text);
  page.sent = () => page.evaluate(() => window.demoSent);
  page.back = () => page.evaluate(() => history.back());
  return page;
}

const TESTS = {
  async "first start: language, Zajil, permission, first check"() {
    const p = await open({ welcomed: false, permissions: { nearby: "ask" } });
    await p.key("ar");
    assert.equal(await p.getAttribute("html", "dir"), "rtl");
    await p.says("هذا زاجل");
    assert.equal(await p.isVisible("nav"), false);
    await p.key("big-main");
    await p.says("هل تسمح له");
    assert(!(await p.sent()).some((c) => c.do === "ask_permission"), "explained before asking");
    await p.key("big-main");
    await p.says("هاتفك يقول");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "settings", welcomed: true }]);
    await p.key("big-check");
    await p.says("كل شيء يعمل");
    return p;
  },
  async "first start without a permission to ask goes straight to the check"() {
    const p = await open({ welcomed: false });
    await p.key("en");
    await p.says("This is Zajil");
    await p.key("big-main");
    await p.says("Everything works");
    assert.deepEqual((await p.sent()).slice(-2), [{ do: "settings", welcomed: true }, { do: "check" }]);
    return p;
  },
  async "with a VPN the router is left out, not broken"() {
    const p = await open({ checked: true });
    await p.evaluate(() => { const path = { phone: "good", link: "good", router: "unknown", internet: "good", websites: "good" }; window.receive({ type: "state", busy: false, settings: { lang: "en" }, map: null, history: [], report: { status: "good", summary: { en: "x" }, problems: [], scanned_at: "", facts: { internet: true, connection: "wifi", path } } }); });
    assert.equal(await p.getAttribute("#at-router", "data-value"), "left_out");
    await p.click("#at-router");
    await p.waitForSelector("text=That's not a fault");
    return p;
  },
  async "a check shows its steps and ends"() {
    const p = await open({ speed: 6 });
    await p.key("big-check");
    for (const words of ["Zajil starts at your phone", "looks around your home", "listens to your Wi-Fi", "flies out to the internet", "asks your router"]) {
      await p.says(words);
    }
    assert.equal(await p.getAttribute("#tiles", "role"), "progressbar");
    await p.says("Everything works");
    assert.equal(await p.getAttribute("#tiles", "role"), null);
    return p;
  },
  async "take me there: question, waiting, solved"() {
    const p = await open({ scenario: "nowifi", checked: true, speed: 8 });
    assert.equal(await p.title(), "Wi-Fi is switched off");
    await p.key("big-main");
    await p.says("Turn Wi-Fi on");
    assert.equal(await p.locator("dialog li").count(), 3);
    await p.click("dialog .big");
    await p.says("Your turn");
    await p.says("Solved!");
    assert.equal(await p.locator(".flock i").count(), 11);
    await p.key("big-main");
    assert.equal(await p.getAttribute("#at-internet", "data-value"), "good");
    await p.says("Everything works");
    return p;
  },
  async "not solved yet leads to the steps"() {
    const p = await open({ scenario: "dns", checked: true, after: "not-yet" });
    await p.key("big-main");
    await p.click("dialog .big");
    await p.says("Not solved yet");
    await p.key("big-main");
    await p.says("Tap Private DNS");
    return p;
  },
  async "Back means no, then closes one thing at a time, then leaves"() {
    const p = await open({ scenario: "nowifi", checked: true });
    await p.key("big-main");
    await p.says("Turn Wi-Fi on");
    await p.back();
    await p.waitForFunction(() => window.demoSent.some((c) => c.do === "answer" && c.yes === false));
    await p.says("Wi-Fi is switched off");
    await p.waitForTimeout(200);
    await p.key("nav-more");
    await p.key("history");
    await p.says("History");
    await p.back();
    await p.says("More");
    await p.back();
    await p.says("Wi-Fi is switched off");
    assert.equal(await p.evaluate(() => window.goBack()), false, "nothing left to close");
    await p.key("nav-more");
    assert.equal(await p.evaluate(() => window.goBack()), true);
    await p.waitForTimeout(100);
    assert.equal(await p.evaluate(() => window.goBack()), false);
    return p;
  },
  async "opening and closing quickly keeps Back right"() {
    const p = await open({ checked: true });
    await p.evaluate(() => { for (let i = 0; i < 9; i += 1) { document.querySelector("#at-phone").click(); window.goBack(); } document.querySelector("#at-router").click(); });
    await p.waitForTimeout(300);
    await p.says("Router");
    await p.back();
    await p.waitForFunction(() => !document.querySelector("dialog").open);
    return p;
  },
  async "steps one at a time, with the clock"() {
    const p = await open({ scenario: "provider", checked: true });
    await p.key("big-main");
    await p.says("Look at the router");
    await p.key("big-main");
    await p.key("second-Count the seconds for me");
    await p.waitForFunction(() => document.getElementById("left").textContent === "0:28");
    await p.key("big-main");
    await p.says("call your internet provider");
    await p.key("text-Step before");
    await p.says("Unplug");
    return p;
  },
  async "undo from the history"() {
    const p = await open({ checked: true });
    await p.key("nav-more");
    await p.key("history");
    await p.key("second-undo-1");
    await p.says("Put the earlier setting back");
    await p.click("dialog .big");
    await p.waitForSelector("text=Put back as it was");
    assert.equal(await p.locator('[data-k="second-undo-1"]').count(), 0);
    return p;
  },
  async "a repair that is cut off leads to the history"() {
    const p = await open({ scenario: "cutoff", checked: true });
    await p.key("big-main");
    await p.click("dialog .big");
    await p.says("Something went wrong");
    await p.key("big-main");
    await p.waitForSelector("text=Interrupted before it finished");
    return p;
  },
  async "an engine error can be tried again"() {
    const p = await open({ scenario: "error" });
    await p.key("big-check");
    await p.says("Something went wrong");
    assert.equal(await p.isEnabled('[data-k="big-check"]'), true);
    return p;
  },
  async "hostile names stay text"() {
    const p = await open({ scenario: "many", checked: true, lang: "ar" });
    assert.equal(await p.locator("#live b").count(), 0);
    await p.key("nav-devices");
    await p.click(".windows .text");
    assert.equal(await p.locator(".windows .frame").count(), 61);
    assert.equal(await p.evaluate(() => window.hacked), undefined);
    assert.equal(await p.locator("#page img, #page script").count(), 0);
    const names = await p.locator(".windows b").allTextContents();
    assert(names.some((n) => n.includes("<img src=x")), "shown as it is");
    assert(!names.some((n) => /[\u202a-\u202e\u0000-\u001f]/.test(n)) && names.every((n) => n.length > 0 && n.length <= 48));
    assert(await p.evaluate(() => { const s = document.getElementById("scroll"); return s.scrollWidth <= s.clientWidth; }));
    return p;
  },
  async "the page can start in the middle of a job"() {
    const p = await open({ scenario: "nowifi", checked: true });
    await p.evaluate(() => { const s = { type: "state", busy: true, settings: { lang: "en" }, report: null, map: null, history: [], features: {}, now: { type: "check", stage: "router" } }; window.receive(s); });
    await p.says("asks your router");
    await p.evaluate(() => window.receive({ type: "repair", finding_id: "x", text: { en: "Clear the remembered addresses...", ar: "" } }));
    await p.says("small things");
    await p.evaluate(() => window.receive({ type: "idle" }));
    await p.waitForFunction(() => !document.querySelector("#tiles").classList.contains("counting"));
    return p;
  },
  async "language, look and sharing"() {
    const p = await open({ checked: true });
    await p.key("nav-more");
    await p.key("pick-Light or dark-dark");
    assert.equal(await p.getAttribute("html", "data-look"), "dark");
    await p.key("pick-Language-ar");
    await p.says("المزيد");
    await p.key("share");
    await p.key("big-main");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "share_report" }]);
    await p.key("text-احفظها كملف");
    await p.waitForSelector("text=network-report-2026-12-30.html");
    return p;
  },
  async "tells the shell its colours and about Back"() {
    for (const dark of [false, true]) {
      const p = await open({ scenario: "nowifi", checked: true, dark, calm: true });
      const shell = async (back) => {
        await p.waitForTimeout(450);
        const said = await p.evaluate(() => window.demoShell), shot = `data:image/png;base64,${(await p.screenshot()).toString("base64")}`;
        const [top, bottom] = await (await p.context().newPage()).evaluate(async (src) => {
          const image = new Image();
          image.src = src;
          await image.decode();
          const canvas = document.createElement("canvas");
          Object.assign(canvas, { width: image.width, height: image.height });
          const pen = canvas.getContext("2d");
          pen.drawImage(image, 0, 0);
          return [1, image.height - 2].map((y) => [...pen.getImageData(1, y, 1, 1).data].slice(0, 3));
        }, shot);
        for (const [name, seen] of [["top", top], ["bottom", bottom]]) {
          const told = said[name].match(/[0-9a-f]{2}/g).map((x) => parseInt(x, 16));
          assert(told.every((v, i) => Math.abs(v - seen[i]) <= 2), `${dark ? "dark" : "light"} ${name}: told ${told}, seen ${seen}`);
        }
        assert.equal(said.back, back);
      };
      await shell(false);
      await p.key("big-main");
      await p.says("Turn Wi-Fi on");
      await shell(true);
      await p.back();
      await p.waitForFunction(() => !document.querySelector("dialog").open);
      await p.key("nav-devices");
      await shell(true);
      await p.key("nav-more");
      await shell(true);
      await p.key("history");
      await shell(true);
      await p.key("nav-home");
      await shell(false);
    }
    const p = await open({ scenario: "provider", checked: true, calm: true });
    await p.key("big-main");
    await p.says("Look at the router");
    assert.deepEqual(await p.evaluate(() => window.demoShell), { top: "#fffcf4", bottom: "#fffcf4", back: true });
    return p;
  },
  async "odd events do no harm"() {
    const p = await open({ checked: true });
    await p.evaluate(() => { for (const e of [null, {}, { type: "toString" }, { type: "question", text: null }, { type: "phone" }, { type: "restore" }, { type: "check", stage: "new one" }, { type: "idle" }]) { window.receive(e); } });
    await p.says("Everything works");
    return p;
  },
};

/** Every screen in both languages, both looks and three sizes: nothing sticks out, nothing too small to touch, enough contrast. */
const SCREENS = { home: [], start: [], problem: ["about"], guide: ["big-main"], devices: ["nav-devices"], more: ["nav-more"], history: ["nav-more", "history"], share: ["share"], place: ["#at-company"], question: ["big-main"] };
async function look(name, options) {
  const p = await open({ scenario: name === "question" ? "nowifi" : name === "devices" ? "many" : "provider", checked: name !== "start", calm: true, ...options });
  for (const k of SCREENS[name]) {
    await (k === "about" ? p.click("#panel .text") : k.startsWith("#") ? p.locator(k).click() : p.key(k));
    await p.waitForTimeout(120);
  }
  const found = await p.evaluate(() => {
    const wrong = [], root = document.querySelector("dialog[open]") || document.body, wide = document.getElementById("scroll");
    if (wide.scrollWidth > wide.clientWidth || document.documentElement.scrollWidth > innerWidth) { wrong.push("sticks out"); }
    const rgb = (c) => (c.match(/[\d.]+/g) || []).map(Number), light = ([r, g, b]) => [r, g, b].map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
    const behind = (n) => { for (; n; n = n.parentElement) { const c = rgb(getComputedStyle(n).backgroundColor); if (c.length === 3 || c[3] === 1) { return c; } } return [255, 255, 255]; };
    for (const n of root.querySelectorAll("button, summary")) {
      const r = n.getBoundingClientRect();
      if (r.width && (r.height < 47.5 || r.width < 47.5)) { wrong.push(`small: ${n.dataset.k || n.id} ${Math.round(r.width)}x${Math.round(r.height)}`); }
      if (r.width && !(n.getAttribute("aria-label") || n.textContent).trim()) { wrong.push("no name"); }
    }
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const n = walk.currentNode.parentElement;
      if (!walk.currentNode.data.trim() || !n.getClientRects().length || n.closest(".away, script, style, :disabled")) { continue; }
      const s = getComputedStyle(n), a = light(rgb(s.color)), b = light(behind(n)), ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      if (ratio < 4.5) { wrong.push(`contrast ${ratio.toFixed(1)}: ${n.textContent.slice(0, 30)}`); }
    }
    return [...new Set(wrong)];
  });
  assert.deepEqual([...found, ...p.wrong], []);
  await p.context().close();
}
for (const name of Object.keys(SCREENS)) {
  TESTS[`${name}: sizes, letters, touch, contrast`] = async () => {
    for (const lang of ["en", "ar"]) {
      for (const dark of [false, true]) {
        for (const [size, font] of [[[360, 800], 100], [[320, 568], 200], [[320, 640], 130], [[800, 360], 100], [[900, 1200], 100]]) {
          await look(name, { lang, dark, size, font }).catch((e) => { throw new Error(`${lang} ${dark ? "dark" : "light"} ${size} ${font}%: ${e.message}`); });
        }
      }
    }
  };
}

let failed = 0;
await Promise.all(Object.entries(TESTS).map(async ([name, run], i) => {
  await new Promise((r) => setTimeout(r, i * 150));
  try {
    const page = await run();
    if (page) {
      assert.deepEqual(page.wrong, []);
    }
    console.log(`ok    ${name}`);
  } catch (e) {
    failed += 1;
    console.log(`FAIL  ${name}\n      ${String(e.message).slice(0, 700)}`);
  }
}));
await browser.close();
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
