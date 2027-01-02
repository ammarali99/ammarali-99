/* Tests of the phone page (rust/phone.html) in Chromium with the pretend engine: node page.mjs [folder of the global node modules]
   Needs Playwright. The page is served as the Android shell does it: from the same address, with the same rules, nothing else. */
import { createRequire } from "module";
import { randomBytes } from "crypto";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import assert from "assert/strict";
const here = fileURLToPath(new URL(".", import.meta.url));
const { chromium } = createRequire(`${process.argv[2] || "/opt/node22/lib/node_modules"}/`)("playwright");
const browser = await chromium.launch(), demo = readFileSync(`${here}demo.js`, "utf8"), html = readFileSync(`${here}../../phone.html`, "utf8").replace("<!-- DRAWINGS -->", readFileSync(`${here}../../data/drawings.svg`, "utf8"));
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
  page.key = async (k) => {
    if (k === "big-auto" && !await page.locator(`[data-k="${k}"]`).count()) { // It stands behind "Fix it", with the other ways.
      await page.click('[data-k="big-ways"]');
    }
    await page.click(`[data-k="${k}"]`);
  };
  page.title = () => page.textContent("main:not([hidden]) h1").then((x) => x.replaceAll("\u2060", ""));
  page.says = (text) => page.waitForFunction((x) => [...document.querySelectorAll("dialog[open] h1, main:not([hidden]) h1")].some((h) => h.textContent.replaceAll("\u2060", "").includes(x)), text);
  page.sent = () => page.evaluate(() => window.demoSent);
  page.back = () => page.evaluate(() => history.back());
  /** With `by_hand`: the pretend engine takes its next step. */
  page.next = () => page.evaluate(() => window.demoNext());
  /** The clock goes on from the `from` seconds that the engine said, however slow this computer is, and it's never missing, whatever else is drawn. */
  page.clock = async (from) => {
    await page.evaluate(() => { window.without = 0; window.watch = new MutationObserver(() => { window.without += document.getElementById("since") ? 0 : 1; }); window.watch.observe(document.querySelector("#panel"), { childList: true, subtree: true }); });
    for (let last = -1, i = 0; i < 2; i += 1) {
      const [text, passed] = await page.evaluate(() => [document.getElementById("since").textContent, (performance.now() - heardAt) / 1000]), [, minutes, seconds] = text.match(/^(\d+):(\d\d)$/), shown = 60 * minutes + Number(seconds);
      assert(shown > last && shown >= from && shown <= from + passed, `${text} is wrong, ${passed} seconds after ${from}`);
      last = shown;
      await page.evaluate(() => { window.receive({ type: "phone", ...phone, connection: "mobile", wifi: null }); draw(); });
      await page.waitForFunction((x) => document.getElementById("since").textContent !== x, text);
    }
    assert.equal(await page.evaluate(() => { window.watch.disconnect(); return window.without; }), 0, "the clock was gone for a moment");
  };
  return page;
}

/* ---- The auto fix run, in the words of A5. The pretend engine has none, so the tests say what the engine would. ---- */
const both = (en, ar) => ({ en, ar });
const ROWS = {
  "look:router": [both("Look inside the router", "انظر داخل الراوتر"), both("The app signs in and reads how the line is. It changes nothing.", "يدخل التطبيق إلى الراوتر ويقرأ حالة الخط، ولا يغيّر شيئاً."), both("Looking inside the router...", "جارٍ النظر داخل الراوتر...")],
  "do:restart_router": [both("Restart the router", "أعد تشغيل الراوتر"), both("Everyone on this Wi-Fi is offline for about 3 minutes.", "ينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق."), both("Restarting the router...", "جارٍ إعادة تشغيل الراوتر...")],
  ai: [both("Smart fix", "إصلاح ذكي"), both("The app picks what it can still do by itself, one step after the other.", "يختار التطبيق ما يستطيع فعله بنفسه، خطوة بعد خطوة."), both("Choosing the next step...", "جارٍ اختيار الخطوة التالية...")],
  "check:full": [both("Check everything", "افحص كل شيء"), both("The app looks at the whole way to the internet.", "ينظر التطبيق إلى الطريق كله حتى الإنترنت."), both("Checking everything...", "جارٍ فحص كل شيء...")],
  "wait:line": [both("Watch whether the internet comes back", "راقب إن كان الإنترنت سيعود"), both("The app looks every 10 seconds, for 2 minutes.", "ينظر التطبيق كل 10 ثوانٍ، لمدة دقيقتين."), both("Waiting for the internet...", "بانتظار الإنترنت...")],
};
const SAID = { no: both("It didn't help.", "لم يفد ذلك."), yes: both("That solved it.", "هذا حل المشكلة."), skipped: both("You stopped it.", "أوقفتها أنت.") };
const TOLD = both("The router says it has no connection to the internet company.", "يقول الراوتر إنه غير متصل بشركة الإنترنت.");
const ENDS = {
  solved: both("The internet came back by itself. The app only watched.", "عاد الإنترنت من نفسه. التطبيق راقب فقط."), only_you: both("The app did everything it can by itself. The next step is yours.", "فعل التطبيق كل ما يستطيع فعله بنفسه. الخطوة التالية عليك."),
  company: both("The app did everything it can by itself. Now only the internet company can help.", "فعل التطبيق كل ما يستطيع فعله بنفسه. الآن لا يساعدك إلا شركة الإنترنت."), stopped: both("You stopped the auto fix.", "أوقفت الإصلاح التلقائي."),
  cut_off: both("It looks like the phone isn't on your Wi-Fi any more, so the app stopped. Join it and check again.", "يبدو أن الهاتف لم يعد على شبكتك، لذلك توقف التطبيق. اتصل بها ثم افحص مرة أخرى."),
};
const aStep = (id, state, more = {}) => ({ id, state, kind: id === "ai" ? "ai" : "ready", text: ROWS[id][0], about: ROWS[id][1], now: ROWS[id][2], said: SAID[state] || null, ...more });
const aRun = (steps, end = null, more = {}) => ({ id: "1-1", finding_id: "verdict", can: !end, why: null, running: !end, since_s: 41, by: "rules-1", steps, end: end && { kind: end, text: ENDS[end], by_step: null, open: null }, ...more });
const OFFERED = aRun([aStep("look:router", "waiting"), aStep("ai", "waiting", { picked: [] })], null, { id: null, running: false });
const IN_RUN = aRun([aStep("look:router", "yes", { said: TOLD }), aStep("ai", "now", { picked: [aStep("do:restart_router", "no"), aStep("check:full", "no"), aStep("wait:line", "now")] })]);
const over = (end) => aRun([aStep("look:router", "yes", { said: TOLD }), aStep("ai", end === "solved" ? "yes" : "no", { picked: [aStep("do:restart_router", "no"), aStep("check:full", "no"), aStep("wait:line", end === "solved" ? "yes" : end === "stopped" ? "skipped" : "no")] })], end);
const LOGIN = { router: "TP-Link Archer C6", saved: false, asks_name: true, name: "admin", can_remember: true, wifi_unknown: false };
const ASKS = { type: "question", kind: "auto", undo: false, finding_id: "verdict", text: both("Start the auto fix?", "هل تريد بدء الإصلاح التلقائي؟"), yes: both("Start", "ابدأ"), without: null, restart: null,
  about: both("The app checks everything and watches whether the internet comes back. This takes a few minutes, and nothing is changed. You can stop it at any time.", "يفحص التطبيق كل شيء ويراقب إن كان الإنترنت سيعود. يستغرق ذلك بضع دقائق ولا يتغير أي شيء. يمكنك إيقافه في أي وقت.") };
const ASKS_KEY = { ...ASKS, without: both("Start without the router", "ابدأ دون الراوتر"), restart: LOGIN,
  about: both("The app signs in to your router and reads how the internet line is, which DNS it uses and how many devices it has. Names and passwords that stand there aren't kept. So it sees whether the fault is in the router or after it. Then it may let the router connect again or restart it: everyone on this Wi-Fi is offline for about 3 minutes. If only the names of websites aren't found, it may change one setting, the router's DNS, and puts it back if that doesn't help. You can stop it at any time.", "يدخل التطبيق إلى الراوتر ويقرأ حالة خط الإنترنت، وأي DNS يستخدم، وكم جهازاً متصلاً به. لا يحتفظ بالأسماء وكلمات المرور الموجودة هناك. هكذا يرى إن كان العطل في الراوتر أو بعده. ثم قد يجعل الراوتر يتصل من جديد أو يعيد تشغيله: ينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. إذا كانت أسماء المواقع وحدها لا تعمل، فقد يغيّر إعداداً واحداً هو DNS في الراوتر، ويعيده كما كان إذا لم يفد ذلك. يمكنك إيقافه في أي وقت.") };
/** The engine says this about a run. */
const tells = (p, run, more = {}) => p.evaluate(([r, m]) => window.receive({ ...state, type: "state", busy: Boolean(r && r.running), run: r, ...m }), [run, more]);

const TESTS = {
  async "auto fix: offered first, asked once, and the steps while it runs"() {
    const p = await open({ scenario: "restart", checked: true, answers: { light: "fine" }, lang: "en" });
    assert.equal(await p.locator('[data-k="big-auto"]').count(), 0, "nothing without a run");
    await tells(p, OFFERED);
    const filled = () => p.evaluate(() => [...document.querySelectorAll("#panel .big")].filter((b) => getComputedStyle(b).boxShadow !== "none").map((b) => b.textContent));
    assert.deepEqual(await filled(), ["Fix it"], "one thing to press");
    await p.click("#at-company"); // The red part leads to the same place.
    assert.deepEqual(await p.$$eval("[data-step]", (all) => all.map((n) => n.dataset.step)), ["look:router", "ai"], "the ready fixes and the AI together");
    assert.deepEqual(await p.$$eval("#panel .pair button", (all) => all.map((n) => n.textContent)), ["Tell the company", "Do it yourself"]);
    await p.back();
    await p.key("big-ways");
    assert.deepEqual(await filled(), ["Start auto fix"], "one thing to press");
    await p.key("big-auto");
    const id = await p.evaluate(() => unsolved()[0].finding_id);
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "auto", finding_id: id }]);
    await p.evaluate((q) => window.receive(q), ASKS);
    await p.says("Start the auto fix?");
    assert.equal(await p.locator("dialog input").count(), 0);
    await p.click("dialog .big");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true }]);
    await p.evaluate((run) => window.receive({ type: "run", run }), IN_RUN);
    await p.says("The auto fix is running");
    assert.deepEqual(await p.$$eval("[data-step]", (all) => all.map((n) => `${n.dataset.step} ${n.dataset.state}`)), ["look:router yes", "ai now", "do:restart_router no", "check:full no", "wait:line now"]);
    assert.match(await p.textContent("#aloud"), /Waiting for the internet/);
    // What the checks and waits in it say by themselves doesn't take its place, or count as its end.
    for (const e of [{ type: "check", stage: "internet" }, { type: "repair", finding_id: id, text: both("x", "x") }, { type: "repair", finding_id: id, step: "restarting", since: 5, text: both("x", "x") }]) {
      await p.evaluate((x) => window.receive(x), e);
      await p.says("The auto fix is running");
    }
    await p.clock(5);
    await p.key("nav-more");
    await p.key("nav-home");
    await p.says("The auto fix is running");
    await p.key("second-run-stop");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "auto_stop" }]);
    assert(await p.isDisabled('[data-k="second-run-stop"]'));
    await tells(p, over("stopped"));
    await p.waitForSelector("text=You stopped the auto fix.");
    assert.equal(await p.locator('[data-k="big-auto"], [data-k="second-run-stop"]').count(), 0);
    return p;
  },
  async "auto fix: every end, and nothing is called solved that isn't"() {
    for (const [end, text] of Object.entries(ENDS)) {
      const p = await open({ scenario: "light", checked: true, answers: { light: "fine" }, lang: "ar" });
      await tells(p, IN_RUN, { now: { type: "check", stage: "router" } });
      await p.says("الإصلاح التلقائي يعمل");
      await p.evaluate((run) => window.receive({ type: "run", run }), over(end));
      await tells(p, over(end));
      const words = await p.innerText("#panel");
      assert(words.includes(text.ar), words);
      assert.equal(words.split(text.ar).length, 2, "said once");
      assert.equal(words.includes("تم حل المشكلة"), end === "solved");
      if (end !== "solved") {
        assert((await p.title()).includes("شركة الإنترنت"), "the verdict stays");
        await p.key("fold-run");
        assert(await p.isVisible("text=لم يفد ذلك."));
        assert(await p.isVisible('[data-k="second-message"]'), "what the person can do is below it");
      }
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
  },
  async "auto fix: the phone is on another network at the end, and that's still said"() {
    const p = await open({ scenario: "light", checked: true, answers: { light: "fine" } });
    await tells(p, IN_RUN);
    await p.evaluate(() => window.receive({ type: "phone", ...phone, connection: "mobile", wifi: null }));
    await p.says("The auto fix is running");
    await tells(p, over("cut_off"));
    assert((await p.innerText("#panel")).includes(ENDS.cut_off.en));
    return p;
  },
  async "auto fix: the password, or without the restart"() {
    const p = await open({ scenario: "restart", checked: true, answers: { light: "fine" } });
    const ask = async (more = {}) => {
      await tells(p, OFFERED);
      await p.key("big-auto");
      await p.evaluate((q) => window.receive(q), { ...ASKS_KEY, ...more });
      await p.says("Start the auto fix?");
    };
    await ask();
    assert.equal(await p.evaluate(() => window.demoShell.secret), true, "no pictures of the screen");
    assert(await p.isDisabled("dialog .big"));
    await p.fill('[data-k="router-password"]', "geheim");
    await p.evaluate((q) => window.receive(q), ASKS_KEY); // Told again: what is typed stays.
    await p.click("dialog .big");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true, password: "geheim", name: "admin", remember: true }]);
    await tells(p, over("only_you"));
    await ask();
    await p.fill('[data-k="router-password"]', "geheim");
    await p.key("second-without");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true, without: true }]);
    await tells(p, over("only_you"));
    await ask({ restart: { ...LOGIN, saved: true } });
    assert.equal(await p.evaluate(() => window.demoShell.secret), false);
    await p.click("dialog .text");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: false }]);
    await tells(p, OFFERED);
    await p.waitForSelector('[data-k="big-ways"]');
    return p;
  },
  async "first start: language, welcome, permission, first check"() {
    const p = await open({ welcomed: false, permissions: { nearby: "ask" } });
    await p.key("ar");
    assert.equal(await p.getAttribute("html", "dir"), "rtl");
    await p.says("شبكتك، مرسومة بالضوء");
    assert.equal(await p.isVisible("nav"), false);
    await p.key("big-main");
    await p.says("هل تسمح للتطبيق");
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
    await p.says("Your network, in light");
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
  async "what is known about a router: every light in both languages, its file, and the switch"() {
    const { routers } = JSON.parse(readFileSync(new URL("../../data/routers.json", import.meta.url), "utf8")), p = await open({ scenario: "good", checked: true, lang: "ar" });
    await p.key("nav-more");
    assert.equal(await p.locator('[data-k="routers"]').count(), 0, "not without the engine's word");
    const seen = [{ name: "TP-Link Archer C6", last: "2027-01-01T10:00:00Z", has: "model" }, { name: "Huawei X1", last: "2027-01-01T10:00:00Z", has: "maker" }, { name: "Nokia", last: "2027-01-01T10:00:00Z", has: null }];
    await p.evaluate((routers) => window.receive({ ...state, routers }), { on: true, seen, facts: null });
    assert((await p.textContent("#page")).includes("ملفات صغيرة عن طراز الراوتر"), "the privacy text says it");
    await p.key("routers");
    const labels = new Set(routers.flatMap((r) => r.lights.map((l) => l.label)).filter(Boolean));
    for (const lang of ["ar", "en"]) {
      await p.evaluate((to) => { lang = state.settings.lang = to; draw(); }, lang);
      for (const r of routers) {
        const rows = await p.evaluate((facts) => { state.routers.facts = facts; draw(); return [...document.querySelectorAll(".lights-of li")].map((li) => [li.textContent, [...li.querySelectorAll("bdi")].map((b) => b.textContent)]); }, { name: `${r.maker} ${r.models[0]}`, lights: r.lights, faults: r.faults, starts_s: r.starts_s });
        assert.equal(rows.length, r.lights.filter((l) => l.good || l.bad).length + r.faults.length, r.id);
        for (const [text, names] of rows) {
          assert(names.every((name) => labels.has(name)), `${r.id}: ${names}`);
          const rest = names.reduce((left, name) => left.replace(name, ""), text);
          assert(!/undefined|null/.test(rest) && (lang === "en" || !/[a-z]{2}/i.test(rest.replace("PIN", ""))), `${r.id}: ${text}`);
        }
      }
    }
    assert.deepEqual(await p.locator("#page .rows:not(.lights-of) small").allTextContents(), ["Its file is here", "No file for this model. The one for all of Huawei is here.", "No file yet. The app uses what it knew from the start."]);
    await p.key("second-routers-switch");
    assert.deepEqual(await p.evaluate(() => window.demoSent.at(-1)), { do: "routers", what: "off" });
    await p.evaluate(() => window.receive({ type: "routers", routers: { ...state.routers, on: false } }));
    assert((await p.textContent("#page")).includes("The app loads nothing."));
    await p.evaluate((its) => { state.routers.facts = { ...its, name: "Huawei EG8145V5" }; window.goBack(); tab = "home"; draw(); pick("router"); }, routers.find((r) => r.id === "huawei_eg8145v5"));
    await p.key("second-lights");
    await p.says("What the app knows about your router");
    return p;
  },
  async "the picture: each state has its light, its broken part, and the tap that leads on"() {
    const seen = (p) => p.evaluate(() => [shown.tone, shown.sore || null, shown.cut, ...MAIN.map((id) => N[id].state)].join(" "));
    for (const [story, is, pill] of [
      [{ scenario: "good" }, "green   won won won won", null], [{ scenario: "slow" }, "amber router  ok weak ok ok", "What to do"], [{ scenario: "dns" }, "red internet  ok ok ok bad", "Fix"],
      [{ scenario: "nowifi" }, "red  phone ok off off off", "Fix"], [{ scenario: "airplane" }, "red phone phone bad off off off", "Fix"], [{ scenario: "mobile" }, "green   won gone won won", null],
      [{ scenario: "frozen" }, "red router router ok bad off off", "What to do"], [{ scenario: "light" }, "red  router ok ok off off", "What to do"],
      [{ scenario: "restart", answers: { light: "fine" } }, "red company company ok ok bad off", "Fix"]]) {
      const p = await open({ checked: true, ...story });
      assert.equal(await seen(p), is, story.scenario);
      assert.deepEqual(await p.locator("#stops em").allTextContents(), pill ? [pill] : [], story.scenario);
      if (pill) {
        await p.click("#stops em");
        await p.waitForFunction(() => view && view.name === "ways" && shown.form);
        assert(await p.locator("#panel .big, #panel .second").count() > 0, "a way to go on");
        assert.equal(await p.evaluate(() => window.goBack()), true);
        assert.equal(await seen(p), is);
      }
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
    const p = await open({ checked: true }), at = (id) => p.evaluate((x) => [N[x].x, N[x].y], id), box = await p.locator("#area").boundingBox();
    p.setDefaultTimeout(20000); // A busy computer draws few pictures a second, so everything takes longer to come to rest.
    await p.waitForFunction(() => Math.abs(spin) < .0005);
    const [x, y] = await at("router"), before = await at("phone");
    await p.mouse.move(box.x + x, box.y + y);
    await p.mouse.down();
    await p.mouse.move(box.x + x + 30, box.y + y - 40, { steps: 4 });
    await p.waitForFunction(([a, b]) => N.router.x > a + 15 && N.router.y < b - 20, [x, y]);
    await p.mouse.up();
    assert.equal(await p.evaluate(() => view), null, "pulling isn't a tap");
    await p.waitForFunction(([a, b]) => Math.hypot(N.router.x - a, N.router.y - b) < 12, [x, y]);
    await p.mouse.dblclick(box.x + 12, box.y + box.height - 12); // Close up, the addresses can be read.
    await p.waitForFunction(() => cam.s > 1.8 && getComputedStyle(document.querySelector("#at-router bdi"), "::after").content.includes("192.168.1.1"));
    await p.mouse.dblclick(box.x + 12, box.y + box.height - 12);
    await p.waitForFunction(() => cam.s < 1.02);
    assert(Math.hypot((await at("phone"))[0] - before[0], (await at("phone"))[1] - before[1]) < 12, "and back");
    await p.click("#at-router");
    await p.waitForSelector("#panel >> text=192.168.1.1");
    await p.click("#area"); // A tap on the picture closes it.
    await p.waitForFunction(() => !view);
    return p;
  },
  async "a check shows its steps and ends"() {
    const p = await open({ by_hand: "check" });
    await p.key("big-check");
    for (const words of ["Starting at your phone", "Looking around you", "Listening to your Wi-Fi", "Going out to the internet", "Asking your router", "Putting it all together"]) {
      await p.says(words);
      assert.equal(await p.getAttribute("#tiles", "role"), "progressbar");
      await p.next();
    }
    await p.says("Everything works");
    assert.equal(await p.getAttribute("#tiles", "role"), null);
    return p;
  },
  async "take me there: question, waiting, solved"() {
    const p = await open({ scenario: "nowifi", checked: true, speed: 8 });
    assert.equal(await p.title(), "Wi-Fi is switched off");
    await p.key("big-main");
    await p.says("Turn Wi-Fi on");
    assert.deepEqual(await drawn(p, "dialog li svg"), ["do-switch", "do-wifi_list"]);
    await p.click("dialog .big");
    await p.says("Your turn");
    await p.says("Solved!");
    assert.deepEqual(await p.evaluate(() => [shown.form, shown.tone]), ["i-done", "green"]);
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
  async "the rows for helping others and for the AI only show when the engine has them"() {
    const p = await open({ checked: true });
    await p.key("nav-more");
    assert.equal(await p.locator('[data-k="help"], [data-k="ai"]').count(), 0);
    assert.equal(await p.evaluate(() => state.help === null && state.ai === null), true);
    assert(!(await p.textContent("#page")).includes("loads its AI"), "the privacy text doesn't mention it either");
    await p.evaluate(() => window.receive({ ...state, help: {}, ai: { state: "soon", why: null, name: "Gemma 4 E2B", size_mb: 2589, have_mb: 0, needs_mb: 4089, licence: "apache" } }));
    assert.deepEqual(await p.locator('[data-k="help"] b, [data-k="ai"] b').allTextContents(), ["Help the app learn", "AI"]);
    assert((await p.textContent("#page")).includes("The website that keeps it sees this phone's internet address"));
    return p;
  },
  async "a model: comes by itself after the first check, pause, and no bar any more once it works"() {
    const p = await open({ scenario: "good", speed: 2, ai: {} });
    await p.key("nav-more");
    await p.key("ai");
    await p.waitForSelector("text=2.6 GB are loaded once, by itself");
    assert(!(await p.textContent("#page")).includes("Gemma Terms"), "this one has another licence");
    await p.key("ai-terms");
    await p.waitForSelector(".legal p");
    assert.equal(await p.getAttribute(".legal", "dir"), "ltr");
    await p.back();
    await p.evaluate(() => send({ do: "check" }));
    await p.waitForFunction(() => document.querySelector(".loads")?.getAttribute("aria-valuenow") > 10, null, { timeout: 20000 });
    await p.waitForSelector("text=The loading goes on.");
    await p.key("second-ai-pause");
    await p.waitForSelector("text=The loading is paused");
    await p.key("big-ai-get");
    await p.waitForSelector("text=Testing whether it really");
    await p.waitForSelector("text=Loaded successfully");
    await p.waitForSelector("text=ready to be used");
    assert.equal(await p.locator('.loads, [data-k="second-ai-pause"], [data-k="big-ai-get"]').count(), 0, "nothing is left of the loading");
    assert.deepEqual((await p.sent()).filter((c) => c.do === "ai").map((c) => c.what), ["terms", "pause", "get"]);
    await p.key("nav-more");
    assert.equal(await p.locator('[data-k="ai"] small').textContent(), "Loaded successfully");
    return p;
  },
  async "the speed that is paid for: typed once, measured, compared"() {
    const p = await open({ scenario: "good", checked: true, lang: "ar" }), tell = (speed) => p.evaluate((speed) => window.receive({ ...state, speed }), speed);
    await p.key("nav-more");
    assert.equal(await p.locator('[data-k="speed"]').count(), 0, "not without the engine's word");
    await tell({ plan: null, past: [] });
    await p.key("speed");
    assert.equal(await p.locator("#plan-save").isDisabled(), true);
    for (const [typed, off] of [["0", true], ["abc", true], ["12.5", true], ["٥٠", false]]) {
      await p.fill("#plan", typed);
      assert.equal(await p.locator("#plan-save").isDisabled(), off, typed);
    }
    await p.key("plan-save");
    assert.deepEqual((await p.sent()).slice(-2), [{ do: "plan", mbps: 50 }, { do: "check" }]);
    await p.waitForFunction(() => state.report && !state.busy && !waiting, null, { timeout: 30000 });
    const one = (mbps) => ({ at: "2027-01-02T10:00:00+00:00", mbps });
    for (const [past, says] of [[[one(20.04), one(44)], "أقل مما تدفع ثمنه"], [[one(44)], "تحصل على ما تدفع ثمنه"], [[], "لم تُقَس بعد"]]) {
      await tell({ plan: 50, past });
      await p.evaluate(() => { goHome(); tab = "more"; draw(); });
      await p.key("speed");
      assert((await p.textContent("#page")).includes(says), says);
    }
    await tell({ plan: 50, past: [one(20.04), one(44)] });
    return p;
  },
  async "router files: only one's own, or all"() {
    const p = await open({ checked: true }), tell = (more) => p.evaluate((more) => window.receive({ ...state, routers: { on: true, all: false, files: 0, seen: [], facts: null, ...more } }), more);
    await tell({});
    await p.key("nav-more");
    await p.key("routers");
    assert.equal(await p.getAttribute('[data-k="rk-on"]', "aria-checked"), "true");
    await p.key("rk-all");
    assert.deepEqual((await p.sent()).at(-1), { do: "routers", what: "all" });
    await tell({ all: true, files: 151 });
    assert((await p.textContent("#page")).includes("151 files are on this phone"));
    await tell({ on: false });
    assert.equal(await p.locator('[data-k="rk-all"]').count(), 0, "nothing to choose while it's off");
    return p;
  },
  async "nothing flashes while a model loads, or when the same state comes again"() {
    const p = await open({ checked: true, calm: false, ai: { state: "getting", size_mb: 2589, have_mb: 10, goes_on: true } });
    await p.waitForTimeout(700);
    const begun = await p.evaluate(async () => {
      let faded = 0;
      document.addEventListener("animationstart", (e) => { faded += e.animationName === "in" ? 1 : 0; });
      for (let i = 0; i < 6; i += 1) {
        window.receive({ type: "ai", ai: { ...state.ai, have_mb: 10 + 4 * i } });
        window.receive({ ...state });
        await new Promise((done) => setTimeout(done, 40));
      }
      return faded;
    });
    assert.equal(begun, 0);
    return p;
  },
  async "a model over a connection that costs something: only after a yes that names the size"() {
    const p = await open({ checked: true, ai: { state: "getting", why: "wifi", metered: true, size_mb: 294, licence: "gemma", name: "FunctionGemma 270M" } });
    await p.key("nav-more");
    await p.key("ai");
    for (const text of ["By using it you agree to Google's terms for Gemma.", "Gemma is provided under and subject to the Gemma Terms of Use found at ai.google.dev/gemma/terms", "We changed this file: trained to choose the next step of a network repair"]) {
      assert((await p.textContent("#page")).includes(text), text);
    }
    await p.waitForSelector("text=Waiting for a Wi-Fi without a data limit");
    await p.key("second-ai-any");
    await p.says("Load it over this connection?");
    await p.key("second-ai-any-no");
    await p.waitForFunction(() => !document.querySelector("dialog").open);
    await p.key("second-ai-any");
    await p.click("text=Yes, load 294 MB");
    await p.waitForSelector("text=Loaded successfully");
    assert.deepEqual((await p.sent()).filter((c) => c.what === "get"), [{ do: "ai", what: "get", metered: true }]);
    return p;
  },
  async "a model that waits for memory, doesn't work here, or isn't for this phone any more"() {
    const p = await open({ checked: true, ai: { state: "paused", size_mb: 294, ends: "too_slow" } });
    await p.key("nav-more");
    await p.key("ai");
    await p.key("big-ai-get");
    await p.waitForSelector("text=It's too slow here.");
    for (const [ai, text, buttons] of [[{ state: "too_slow", why: "memory" }, "too little free memory", ["big-ai-get"]], [{ state: "too_slow", why: "failed", said: "engine_create: 3 <b>out" }, "engine_create: 3 <b>out", ["big-ai-get"]], [{ state: "broken", why: null }, "It couldn't be loaded.", ["big-ai-get"]],
      [{ state: "soon", why: "space", needs_mb: 594 }, "594 MB are needed", []], [{ state: "getting", why: "space", needs_mb: 595 }, "595 MB are needed", ["second-ai-pause"]], [{ state: "getting", why: null, goes_on: false }, "Leave the app open", ["second-ai-pause"]], [{ state: "loaded", why: "memory" }, "as soon as the phone has enough free memory", ["second-ai-pause"]]]) {
      await p.evaluate((x) => window.receive({ type: "ai", ai: { ...state.ai, ...x } }), ai);
      await p.waitForFunction((x) => document.querySelector("#page").textContent.includes(x), text);
      assert.deepEqual(await p.locator('#page [data-k*="-ai-"]').evaluateAll((all) => all.map((n) => n.dataset.k)), buttons, ai.state);
    }
    assert.equal(await p.locator(".loads").count(), 0, "the whole file is here, so there's no bar");
    for (const nothing of [null, {}, { state: "something new" }]) {
      await p.evaluate((x) => window.receive({ type: "ai", ai: x }), nothing);
      await p.waitForFunction(() => pages.length === 0);
      await p.key("nav-more");
      assert.equal(await p.locator('[data-k="ai"]').count(), 0);
      await p.evaluate(() => { goHome(); window.receive({ type: "ai", ai: { state: "soon", why: null, name: "x", size_mb: 1, have_mb: 0, needs_mb: 1, licence: "apache" } }); go("ai"); });
    }
    return p;
  },
  async "helping: the question, the answer, everything that would be sent, and yes"() {
    const p = await open({ scenario: "light", checked: true, help: { question: "is_it_back" } });
    const order = await p.locator("#panel h1, #panel h2, .helped button").evaluateAll((all) => all.map((n) => n.dataset.k || n.tagName));
    assert.deepEqual([order.slice(0, 2), order.filter((k) => k.startsWith("helped-")).length], [["H2", "helped-not_yet"], 11], "before the old result");
    assert.equal(await p.locator('[data-k="share-case"]').count(), 0);
    await p.evaluate(() => { for (let i = 0; i < 3; i += 1) { document.querySelector('[data-k="helped-paid"]')?.click(); } });
    await p.waitForSelector("#toast >> text=Thank you!");
    await p.key("share-case");
    await p.says("Help the app learn?");
    const seen = await p.innerText("dialog");
    for (const text of ["Exactly this would be sent:", "TP-Link TL-WR840N (tplink_gdpr)", "The LOS light isn't red.", "Solved. I paid or renewed", "Random number", "can't be taken back"]) {
      assert(seen.includes(text), text);
    }
    const [yes, no] = await Promise.all(["yes", "no"].map((x) => p.locator(`[data-k="second-help-${x}"]`).boundingBox()));
    assert.deepEqual([yes.width, yes.height], [no.width, no.height], "yes and no are the same size");
    await p.key("fold-raw-newest");
    assert.equal(JSON.parse(await p.textContent("dialog .technical")).solved_by, "paid");
    assert(!(await p.sent()).some((c) => c.do === "share"));
    await p.key("second-help-yes");
    await p.waitForFunction(() => state.help.share === true && !document.querySelector("dialog").open);
    assert.deepEqual((await p.sent()).filter((c) => c.do !== "show"), [{ do: "case_answer", case: 7, answer: "paid" }, { do: "share", yes: true }], "tapped three times, sent once");
    assert.equal(await p.locator('[data-k="share-case"]').count(), 0);
    assert.equal(await p.evaluate(() => canClose()), false);
    return p;
  },
  async "helping: no, not now, and don't ask"() {
    const p = await open({ checked: true, help: { newest: true, question: "what_helped" } });
    await p.key("text-Not now");
    assert.equal(await p.locator(".helped").count(), 0);
    await p.key("share-case");
    await p.back();
    await p.waitForFunction(() => !document.querySelector("dialog").open);
    await p.key("share-case");
    await p.key("second-help-no");
    await p.waitForFunction(() => state.help.share === false);
    assert.equal(await p.locator('[data-k="share-case"]').count(), 0);
    assert.deepEqual((await p.sent()).filter((c) => c.do !== "show"), [{ do: "share", yes: false }]);
    await p.key("nav-more");
    await p.key("help");
    await p.waitForSelector("text=You aren't helping now. Nothing about your faults is sent.");
    assert.equal(await p.locator('main [data-k^="big"], main [data-k^="second"]').count(), 0, "no yes without a case to look at");
    const q = await open({ checked: true, help: { question: "what_helped" } });
    await q.key("text-Don't ask about this");
    await q.waitForFunction(() => window.demoSent.some((c) => c.do === "case_answer" && c.answer === null));
    return p;
  },
  async "helping: a fault of just now comes first, the question is a row under it"() {
    const p = await open({ scenario: "light", checked: true, help: { question: "is_it_back", under: true } });
    assert.equal(await p.locator(".helped").count(), 0);
    await p.key("helped");
    await p.says("Something was wrong with your internet");
    await p.key("helped-not_yet");
    await p.waitForFunction(() => !document.querySelector("dialog").open && state.help.question === null);
    // While a check runs nothing of it is there.
    const q = await open({ speed: 2, help: { question: "what_helped" } });
    await q.waitForSelector(".helped");
    await q.key("big-check");
    await q.says("Starting at");
    assert.equal(await q.locator(".helped").count(), 0);
    return p;
  },
  async "helping: the page, one case deleted, and stopped"() {
    const p = await open({ checked: true, help: { share: true, waiting: 2, sent: 2, library: 5, is_new: true } });
    await p.key("nav-more");
    assert((await p.innerText("#page")).includes("The app also asks our server for newer advice"));
    await p.key("help");
    assert.deepEqual(await p.locator("[data-case] .second").evaluateAll((all) => all.map((n) => n.getAttribute("aria-label").replace(/[\u2066-\u2069]/g, ""))), ["Delete 1: 2027-01-10", "Delete 2: 2027-01-10"], "for whoever only hears the page");
    for (const text of ["You're helping", "The app has learned something new (version 5).", "Waiting to be sent", "Sent so far: 2"]) {
      await p.waitForSelector(`text=${text}`);
    }
    await p.key("second-drop-11");
    await p.waitForFunction(() => document.querySelectorAll("[data-case]").length === 1);
    await p.key("second-help-stop");
    await p.waitForSelector("text=You aren't helping now");
    assert.equal(await p.locator("[data-case]").count(), 0);
    assert.deepEqual((await p.sent()).filter((c) => c.do !== "show"), [{ do: "case_drop", case: 11 }, { do: "share", yes: false }]);
    // An app without a server says nothing about one.
    const q = await open({ checked: true });
    await q.key("nav-more");
    assert(!/server|Help the app/.test(await q.innerText("#page")));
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
    assert.deepEqual(await drawn(p, ".stage svg"), ["do-los_light"]);
    await p.key("big-main");
    await p.says("Unplug");
    await p.key("second-count");
    await p.waitForFunction(() => document.getElementById("left").textContent === "0:28");
    await p.evaluate(() => { clock.left = 1; });
    await p.waitForSelector(".clock >> text=You can go on");
    await p.key("big-main");
    await p.says("Plug it back in");
    assert.equal(await p.locator('.clock, [data-k="second-count"]').count(), 0, "nothing to wait for");
    await p.key("big-main");
    await p.says("Wait 2 minutes");
    await p.key("second-count");
    await p.waitForFunction(() => document.getElementById("left").textContent === "1:58");
    await p.key("big-main");
    await p.says("call your internet provider");
    await p.key("text-Step before");
    await p.says("Wait 2 minutes");
    return p;
  },
  async "every step has its drawing, in both languages"() {
    const steps = { provider: ["los_light", "plug_out", "plug_in", "wait", "call"], slow: ["closer"], nowifi: ["switch", "wifi_list"], airplane: ["airplane"], portal: ["browser"] };
    for (const lang of ["en", "ar"]) {
      for (const [scenario, names] of Object.entries(steps)) {
        const p = await open({ scenario, checked: true, lang });
        await p.evaluate(() => { const top = state.report.problems.find((x) => !x.solved); go("guide", { id: top.finding_id, i: 0 }); });
        for (const name of names) {
          const box = await p.locator(".stage svg").boundingBox();
          assert(box.width >= 140 && Math.abs(box.width / box.height - 4 / 3) < 0.02, JSON.stringify(box));
          assert.deepEqual(await drawn(p, ".stage svg"), [`do-${name}`]);
          assert.equal(await p.locator('[data-k="there"]').count() + await p.locator('[data-k="second-there"]').count(), ["nowifi", "airplane"].includes(scenario) ? 1 : 0, "the button that leads to the settings");
          await p.key("big-main");
        }
        assert.deepEqual(p.wrong, []);
        await p.context().close();
      }
    }
  },
  async "an unknown drawing, or none, leaves the steps readable"() {
    const p = await open({ scenario: "provider", checked: true });
    for (const picture of ["dragon", null, undefined, "x\" onload=\"", "__proto__"]) {
      await p.evaluate((x) => { const e = structuredClone(state); e.report.problems[0].steps[0].picture = x; window.receive(e); pages.length = 0; go("guide", { id: e.report.problems[0].finding_id, i: 0 }); }, picture);
      assert.deepEqual(await drawn(p, ".stage svg"), ["do-wait"]);
      await p.says("Look at the router");
    }
    return p;
  },
  async "the internet company: asked once, and the person's word stays"() {
    const p = await open({ checked: true, isp: { address: "earthlink" } });
    const last = async () => (await p.sent()).slice(-1)[0];
    assert.equal(await p.innerText('[data-k="company"] small'), "Is this your company?");
    await p.key("company");
    await p.says("Is this your company?");
    await p.key("big-company-yes");
    await p.waitForFunction(() => state.isp.from === "person");
    assert.deepEqual(await last(), { do: "isp", id: "earthlink" });
    assert.equal(await p.locator('#panel [data-k="company"]').count(), 0, "not asked again");
    assert.equal(await p.textContent("#at-company"), "EarthLink", "its name is in the picture");
    await p.click("#at-company");
    assert.equal(await p.innerText('#panel [data-k="company"] b'), "EarthLink");
    await p.key("company");
    await p.says("Who is your internet company?");
    assert.deepEqual(await p.locator('.companies [aria-pressed="true"]').allInnerTexts(), ["EarthLink"]);
    assert(await p.isDisabled('[data-k="company-save"]'));
    await p.fill('[data-k="company-name"]', "  Shabakat Al-Hayy\u202e ");
    await p.evaluate(() => window.receive({ type: "phone", ...phone })); // An event in the middle of typing.
    assert.equal(await p.inputValue('[data-k="company-name"]'), "  Shabakat Al-Hayy\u202e ");
    await p.key("company-save");
    await p.waitForFunction(() => state.isp.name && state.isp.name.en === "Shabakat Al-Hayy");
    assert.deepEqual(await last(), { do: "isp", name: "Shabakat Al-Hayy" });
    for (const [key, said, name] of [["company-zain", "zain", "Zain"], ["second-company-unknown", "another", null], ["text-Forget what I said", null, "EarthLink"]]) {
      await p.key("company"); // The company's part is still open.
      await p.key(key);
      await p.waitForFunction((x) => (state.isp.name ? state.isp.name.en : null) === x, name);
      assert.deepEqual(await last(), { do: "isp", id: said });
    }
    await p.key("close");
    assert.equal(await p.locator('#panel [data-k="company"]').count(), 1, "after forgetting it asks once more");
    await p.key("company");
    await p.key("second-company-other");
    await p.says("Who is your internet company?");
    await p.back();
    await p.waitForFunction(() => !document.querySelector("dialog").open);
    return p;
  },
  async "the internet company: in the message, in Arabic, and where there's nothing to ask"() {
    const p = await open({ scenario: "light", checked: true, lang: "ar", answers: { light: "red" }, isp: { address: "earthlink", said: { id: "zain" } } });
    await p.key("second-message");
    assert((await p.textContent(".letter")).startsWith("مرحباً زين، "));
    await p.key("company");
    await p.fill('[data-k="company-name"]', "شبكة الحي");
    await p.press('[data-k="company-name"]', "Enter");
    await p.waitForFunction(() => document.querySelector(".letter").textContent.startsWith("مرحباً شبكة الحي، "));
    await p.evaluate(() => { const e = structuredClone(state); e.isp.name = { en: "<img src=x onerror=window.hacked=1>\u202e", ar: "<b>" + "ا".repeat(300) }; window.receive(e); });
    assert(await p.evaluate(() => !window.hacked && [...document.querySelector('[data-k="company"] b').textContent].length <= 40));
    for (const isp of [null, {}]) {
      const q = await open({ scenario: "light", checked: true, answers: { light: "red" }, isp });
      await q.click("#at-company");
      assert.equal(await q.locator('#panel [data-k="company"]').count(), isp ? 1 : 0);
      if (isp) {
        assert.equal(await q.innerText('#panel [data-k="company"] b'), "Internet company");
      }
      await q.key("close");
      await q.key("second-message");
      assert((await q.textContent(".letter")).startsWith("Hello, "));
      assert.deepEqual(q.wrong, []);
      await q.context().close();
    }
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
    await p.says("Asking your router");
    await p.evaluate(() => window.receive({ type: "repair", finding_id: "x", text: { en: "Clear the remembered addresses...", ar: "" } }));
    await p.says("small things");
    await p.evaluate(() => window.receive({ type: "idle" }));
    await p.waitForFunction(() => !document.querySelector("#tiles").classList.contains("counting"));
    return p;
  },
  async "language, look and sharing"() {
    const p = await open({ checked: true });
    await p.key("nav-more");
    await p.key("pick-The picture of your network-tree");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "settings", look: "tree" }]);
    await p.key("nav-home");
    await p.waitForFunction(() => Math.abs(N.router.x - N.phone.x) < 2 && N.router.y < N.phone.y && N.company.y < N.router.y);
    await p.key("nav-more");
    await p.key("pick-Language-ar");
    await p.says("المزيد");
    await p.key("share");
    await p.key("big-main");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "share_report" }]);
    await p.key("text-احفظها كملف");
    await p.waitForSelector("text=network-report-2026-12-30.html");
    return p;
  },
  async "the router check: each answer, honest, and shared"() {
    for (const [router, title, unsure] of [[{}, "Your router: Tenda AC10", 0], [{ brand: "TP-Link", model: null, certain: false }, "Your router: TP-Link", 1],
      [{ brand: null, model: null, certain: false }, "The app doesn't know this router yet", 0], [{ brand: null, model: "HG8245H", certain: false }, "Your router: HG8245H", 1]]) {
      const p = await open({ checked: true, router });
      await p.key("nav-more");
      await p.key("router");
      assert.equal((await p.title()).trim(), title);
      assert.equal(await p.locator("text=isn't completely sure").count(), unsure);
      assert.equal(await p.locator("text=can't restart this router by itself yet").count(), 1);
      assert.equal(await p.locator("text=The app can restart this router").count(), 0);
      assert.equal(await p.locator('[data-k="second-forget"]').count(), 0);
      assert((await p.textContent("#page .letter")).startsWith("Router check\n"));
      await p.key("big-main");
      assert.deepEqual((await p.sent()).slice(-1), [{ do: "share_router_check" }]);
      await p.back();
      await p.says("More");
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
    for (const [story, words] of [[{ checked: false }, "start a check"], [{ checked: true, router: null }, "didn't get to a router"], [{ checked: true, scenario: "mobile" }, "didn't get to a router"]]) {
      const p = await open(story);
      await p.key("nav-more");
      await p.key("router");
      await p.says("No router checked yet");
      assert.equal(await p.locator(`text=${words}`).count(), 1);
      assert.equal(await p.locator("text=can restart some Tenda and TP-Link routers").count(), 1);
      assert.equal(await p.locator(".letter").count(), 0);
      await p.context().close();
    }
    const p = await open({ checked: true, router: { brand: "<b>x</b>\u202E", model: "A".repeat(300) } });
    await p.key("nav-more");
    await p.key("router");
    assert.equal(await p.locator("#page h1 b").count(), 0);
    assert((await p.title()).length < 80);
    return p;
  },
  async "a router that the app can restart, and its saved password"() {
    const p = await open({ checked: true, router: { supported: true, saved: true } });
    await p.key("nav-more");
    await p.key("router");
    await p.waitForSelector("text=The app can restart this router.");
    assert.equal(await p.locator("text=can't restart").count(), 0);
    await p.waitForSelector("text=The router's password is saved on this phone.");
    await p.key("second-forget");
    await p.waitForSelector("#toast >> text=The password was deleted.");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "forget_router" }]);
    assert.equal(await p.locator('[data-k="second-forget"]').count(), 0);
    assert.equal(await p.locator("text=password is saved").count(), 0);
    return p;
  },
  async "restart the router: the password, the waiting, solved"() {
    const p = await open({ scenario: "restart", checked: true, speed: 25, by_hand: "restart", answers: { light: "fine" }, router: { model: "<b>Archer</b> C6" } });
    assert.equal(await p.textContent('[data-k="big-main"]'), "Restart the router");
    assert.equal(await p.locator('#panel [data-k="second-guide"]').count(), 1, "the steps stay");
    await p.key("big-main");
    await p.says("Restart the router now?");
    assert.equal(await p.textContent("dialog .its bdi"), "TP-Link <b>Archer</b> C6");
    for (const words of ["offline for about 3 minutes", "For this, the app signs in to your router", "sticker under the router", "The app sends it only to your router", "someone else on this Wi-Fi might be able to read it", "Remember it on this phone"]) {
      assert.equal(await p.locator(`dialog >> text=${words}`).count(), 1, words);
    }
    const secret = () => p.evaluate(() => window.demoShell.secret);
    assert.equal(await p.locator("dialog >> text=only on a Wi-Fi that has a password").count(), 0, "the phone knows that it has one");
    assert.equal(await secret(), true, "no picture of the app while the password can be read");
    const field = p.getByLabel("Password of the router's settings page"), go = p.locator("dialog .big");
    for (const [name, value] of Object.entries({ type: "password", autocomplete: "off", autocapitalize: "off", spellcheck: "false", dir: "ltr" })) {
      assert.equal(await field.getAttribute(name), value);
    }
    assert.equal(await p.locator('[data-k="router-name"]').count(), 0, "only for routers that ask for a name");
    assert.equal(await go.isDisabled(), true);
    await field.press("Enter");
    assert(!(await p.sent()).some((c) => c.do === "answer"), "nothing without a password");
    await field.pressSequentially("gehe");
    assert.equal(await go.isDisabled(), false);
    await p.evaluate(() => { window.receive({ type: "phone", connection: "wifi", wifi: "x", signal: 2, internet: false, airplane: false, vpn: false, sim: true, permissions: {} }); window.receive({ type: "saved", path: "x" }); draw(); });
    assert.equal(await p.evaluate(() => document.activeElement.id), "router-password", "the keyboard stays");
    await p.keyboard.type("im");
    assert.equal(await field.inputValue(), "geheim", "typing survives an event");
    await p.key("second-peek");
    assert.deepEqual([await field.getAttribute("type"), await p.textContent('[data-k="second-peek"]')], ["text", "Hide"]);
    assert.equal(await p.evaluate(() => document.activeElement.id), "router-password");
    const kept = await field.elementHandle();
    await field.press("Enter");
    await p.says("Fixing it");
    assert.deepEqual([await kept.evaluate((n) => n.value), await secret()], ["", false], "cleared as soon as it's sent");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true, password: "geheim", name: "admin", remember: true }]);
    const seen = () => p.evaluate(() => document.documentElement.outerHTML + [...document.querySelectorAll("input, textarea")].map((n) => n.value) + JSON.stringify([state, now, phone, news, outcome, errors, queue, sheet, pages]) + JSON.stringify({ ...localStorage }) + JSON.stringify(history.state) + location);
    assert(!(await seen()).includes("geheim"));
    assert.equal(await p.locator(".clock").count(), 0, "nothing was sent yet");
    await p.next();
    await p.waitForSelector("text=This takes about 3 minutes");
    await p.clock(0);
    assert.equal(await p.locator("#panel button").count(), 0, "what was sent can't be taken back");
    await p.next();
    await p.waitForSelector("text=The router is back");
    await p.clock(110);
    await p.next();
    await p.says("Solved!");
    await p.waitForSelector("text=the internet works again");
    assert(!(await seen()).includes("geheim"));
    await p.key("big-main");
    await p.says("The internet works. Something needs a look.");
    assert.equal((await p.sent()).filter((c) => c.do === "fix").length, 1);
    return p;
  },
  async "restart the router: a saved password, no help, then the question"() {
    const p = await open({ scenario: "restart", checked: true, speed: 12, after: "no_internet", router: { saved: true } });
    const order = await p.locator("#panel .answers button, #panel .second").evaluateAll((all) => all.map((n) => n.dataset.k));
    assert.deepEqual(order.slice(0, 4), ["answer-light-red", "answer-light-fine", "answer-light-none", "second-restart"], "first the question");
    await p.key("second-restart");
    await p.says("Restart the router now?");
    assert.deepEqual([await p.locator("dialog input").count(), await p.evaluate(() => window.demoShell.secret)], [0, false]);
    await p.click("dialog .big");
    await p.says("Fixing it");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true }]);
    await p.says("Starting at your phone");
    await p.waitForSelector("#panel .note >> text=there's still no internet");
    await p.says("No internet reaches your router");
    await p.waitForSelector("#panel .note >> text=there's still no internet");
    assert.equal(await p.locator('[data-k="second-restart"]').count(), 0);
    await p.key("answer-light-fine");
    await p.says("probably at your internet company");
    assert.equal(await p.locator("#panel .note").count(), 0);
    await p.key("big-main");
    await p.says("Send the ready message");
    return p;
  },
  async "the box in front of the router is a part of the picture"() {
    const p = await open({ scenario: "boxed", checked: true });
    await p.waitForSelector("#at-front >> text=Box in front");
    await p.waitForTimeout(2500);
    await p.click("#at-front");
    await p.waitForSelector("#panel >> text=a fibre box or a second router");
    await p.waitForSelector("#panel >> text=Huawei HG8245W5");
    return p;
  },
  async "passwords: saved, looked at, changed and deleted"() {
    const p = await open({ scenario: "good", checked: true });
    await p.click("nav button:last-child");
    await p.key("passwords");
    await p.says("Passwords");
    await p.waitForSelector("text=No password is saved yet");
    await p.key("big-pw-add");
    assert.equal(await p.inputValue("#pw-device"), "192.168.1.1", "the router is the first one that somebody needs");
    await p.waitForSelector("text=repairs small things in it by itself"); // Nobody agrees to what isn't said.
    await p.fill("#pw-device", "8.8.8.8");
    await p.fill("#pw-password", "geheim ");
    await p.key("big-pw-save");
    await p.waitForSelector("text=That isn't the address of a device at home");
    assert.equal(await p.inputValue("#pw-password"), "geheim ", "what was typed is still there");
    await p.fill("#pw-device", "192.168.1.1");
    await p.fill("#pw-name", "Upstairs");
    await p.key("big-pw-save");
    await p.says("Passwords");
    await p.waitForSelector("text=your router now");
    assert(!(await p.evaluate(() => JSON.stringify(state) + document.body.innerHTML)).includes("geheim"), "nowhere on the page");
    await p.click("[data-k^=login-]");
    await p.says("Upstairs");
    await p.waitForSelector("text=even with another address");
    assert.equal(await p.inputValue("#pw-password"), "");
    await p.key("second-pw-look");
    await p.waitForFunction(() => document.querySelector("#pw-password").value === "geheim ");
    await p.key("second-pw-remove");
    await p.waitForSelector("text=No password is saved yet");
    // Passwords that can't be opened are only deleted after a second tap.
    await p.evaluate(() => window.receive({ ...state, logins: { error: "x" } }));
    await p.key("second-pw-erase");
    assert(!(await p.sent()).some((m) => m.do === "forget_logins"));
    await p.waitForSelector("text=Yes, delete all passwords");
    await p.key("second-pw-erase");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "forget_logins" }]);
    return p;
  },
  async "synchronizing: said while it runs, and the router's backup stands in its panel"() {
    const sync = { running: false, can: "yes", at: null, settings: [], changes: [] };
    const p = await open({ scenario: "good", checked: true, sync });
    assert.equal(await p.locator("#sync").count(), 0);
    await p.evaluate(() => window.receive({ type: "sync", running: true }));
    await p.waitForSelector("text=Synchronizing…");
    assert(await p.isEnabled('[data-k="big-check"], [data-k="second-check"]'), "it never holds anything up");
    const made = { ...sync, at: "2026-12-30T10:00:00Z", settings: [both("Wi-Fi channel: 6", "قناة الواي فاي: 6")], changes: [both("DNS: 6.6.6.6 (before: DNS: 8.8.8.8)", "x")] };
    await p.evaluate((s) => { window.receive({ type: "sync", running: false }); window.receive({ ...state, sync: s }); }, made);
    await p.waitForSelector("#sync:has-text('Synchronized')");
    await p.click("#at-router");
    await p.key("fold-backup");
    await p.waitForSelector("text=Wi-Fi channel: 6");
    await p.waitForSelector("text=Changed since the backup before");
    await p.evaluate((s) => window.receive({ ...state, sync: s }), { ...sync, can: "password" });
    await p.waitForSelector("text=the app keeps a backup");
    assert.equal(await p.locator('[data-k="fold-backup"]').count(), 0);
    return p;
  },
  async "the same home: asked once, and its routers stand together"() {
    const here = { place: "upstairs", wifi: "Upstairs", ip: "192.168.1.1", name: "TP-Link Archer C6", here: true };
    const p = await open({ scenario: "good", checked: true, home: { ask: { here: "Upstairs", home: "Ahmed Home" }, routers: [here] } });
    await p.waitForSelector("text=are they in the same home?");
    await p.key("second-same-yes");
    await p.waitForFunction(() => !document.querySelector("[data-k=same-home]"));
    await p.click("nav button:nth-child(2)");
    await p.waitForSelector("text=Routers in this home");
    await p.waitForSelector("text=Ahmed Home");
    await p.click("text=Not in this home");
    await p.waitForFunction(() => !document.body.innerText.includes("Routers in this home"));
    return p;
  },
  async "a small thing in the router is repaired with its button"() {
    const p = await open({ scenario: "small", checked: true, speed: 12 });
    await p.says("Everything works");
    await p.key("fold-info");
    await p.click("[data-k^=problem-]");
    await p.waitForSelector("text=changes this one setting");
    assert.equal(await p.textContent("#page .big"), "Switch WPS off");
    await p.click("#page .big");
    await p.says("Switch WPS off in the router?");
    await p.waitForSelector("dialog >> text=repairs small things in it by itself");
    await p.fill('[data-k="router-password"]', "wrong one");
    await p.click("dialog .big");
    await p.says("The app stopped here");
    await p.key("big-retype");
    await p.fill('[data-k="router-password"]', "geheim");
    await p.click("dialog .big");
    await p.says("Solved!");
    await p.waitForSelector("#panel >> text=WPS is off in the router");
    return p;
  },
  async "restart the router: wrong password, then the right one"() {
    const p = await open({ scenario: "restart", checked: true, speed: 12, answers: { light: "fine" }, router: { asks_name: true } });
    await p.key("big-main");
    await p.key("fold-router-name");
    assert.equal(await p.inputValue('[data-k="router-name"]'), "admin");
    await p.fill('[data-k="router-name"]', "umm ali");
    await p.uncheck('[data-k="router-remember"]');
    await p.fill('[data-k="router-password"]', "wrong one");
    await p.click("dialog .big");
    await p.says("The app stopped here");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true, password: "wrong one", name: "umm ali", remember: false }]);
    await p.waitForSelector("text=didn't accept the password");
    assert.equal(await p.textContent('[data-k="big-retype"]'), "Type it again");
    await p.key("big-retype");
    await p.says("Restart the router now?");
    assert.deepEqual([await p.inputValue('[data-k="router-password"]'), await p.inputValue('[data-k="router-name"]')], ["", "admin"]);
    await p.fill('[data-k="router-password"]', "geheim");
    await p.click("dialog .big");
    await p.says("Solved!");
    return p;
  },
  async "restart the router: every other end"() {
    for (const [after, title, words, first, others] of [
      ["not_back", "Your router works", "hasn't come back yet", null, []], ["other_network", "probably at your internet company", "isn't on your Wi-Fi", "big-wifi", ["second-check"]], ["vpn_on", "probably at your internet company", "VPN is on", "big-check", ["second-guide"]], ["cut_off", "probably at your internet company", "interrupted", "big-check", ["second-guide"]],
      ["still_on", "That didn't solve it", "didn't restart", "big-guide", []], ["locked", "The app stopped here", "too many tries", "big-guide", ["second-retry"]], ["busy", "The app stopped here", "Somebody else", "big-guide", ["second-retry"]],
      ["no_answer", "The app stopped here", "didn't answer", "big-guide", ["second-retry"]], ["no_password", "The app stopped here", "no password", "big-guide", ["second-retry", "second-Open the router's page"]], ["not_understood", "The app stopped here", "well enough", "big-guide", ["second-router"]],
      ["refused", "The app stopped here", "well enough", "big-guide", ["second-router"]], ["stopped", "The app stopped here", "changed its network", "big-check", ["second-guide"]]]) {
      const p = await open({ scenario: "restart", checked: true, speed: 25, answers: { light: "fine" }, after, router: { saved: true } });
      await p.key("big-main");
      await p.click("dialog .big");
      if (after === "not_back") { // The engine looks again by itself.
        await p.says("Starting at your phone");
        await p.waitForSelector(`#panel .note >> text=${words}`);
        await p.says("No internet reaches your router");
        await p.waitForSelector(`#panel .note >> text=${words}`);
        assert((await p.textContent("#aloud")).includes(words), "said aloud too");
      } else {
        await p.says(title);
        await p.waitForSelector(`#panel >> text=${words}`);
        assert.deepEqual(await p.locator("#panel .big, #panel .second").evaluateAll((all) => all.map((n) => n.dataset.k)), [first, ...others], after);
        assert.equal(await p.locator("#panel .note").count(), 0, "said once");
        assert((await p.textContent("#aloud")).includes(words), `who can't see the screen hears why: ${await p.textContent("#aloud")}`);
        await p.key("text-Close");
        await p.says("probably at your internet company");
        assert.equal(await p.locator('#panel .big').textContent(), ["still_on", "not_understood", "refused"].includes(after) ? "Show me step by step" : "Restart the router");
      }
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
  },
  async "restart the router: no, not now, and I don't know the password"() {
    const p = await open({ scenario: "restart", checked: true, answers: { light: "fine" } });
    for (const close of [() => p.key("text-Not now"), () => p.back(), () => p.key("second-unknown")]) {
      await p.key("big-main");
      await p.says("Restart the router now?");
      const field = await p.locator('[data-k="router-password"]').elementHandle();
      await p.fill('[data-k="router-password"]', "geheim");
      await close();
      await p.waitForFunction(() => !document.querySelector("dialog").open);
      assert.deepEqual([await field.evaluate((n) => n.value), await p.evaluate(() => window.demoShell.secret)], ["", false], "cleared when the sheet closes");
      assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: false }]);
      await p.waitForTimeout(200);
    }
    await p.says("Unplug the router");
    return p;
  },
  async "restart the router: one that can't be told from another, on an old phone"() {
    for (const saved of [false, true]) {
      const p = await open({ scenario: "restart", checked: true, answers: { light: "fine" }, router: { can_remember: false, wifi_unknown: true, saved } });
      await p.key("big-main");
      await p.waitForSelector("dialog >> text=Do this only on a Wi-Fi that has a password.");
      assert.equal(await p.locator('[data-k="router-remember"]').count(), 0, "nothing to promise");
      if (!saved) {
        await p.fill('[data-k="router-password"]', "geheim");
        await p.click("dialog .big");
        await p.says("Fixing it");
        assert.deepEqual((await p.sent()).slice(-1), [{ do: "answer", yes: true, password: "geheim", name: "admin", remember: false }]);
      }
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
  },
  async "restart the router: blocked says why, and the steps stay"() {
    for (const [answers, words, blocked] of [[{}, "twice today", "twice"], [{ light: "fine" }, "couldn't sign in to the router 3 times", "tries"]]) {
      const p = await open({ scenario: "restart", checked: true, answers, blocked });
      await p.waitForSelector(`#panel .soft >> text=${words}`);
      assert.equal(await p.locator("text=Restart the router").count(), 0);
      await p.click('#panel [data-k="second-guide"], #panel [data-k="big-main"]');
      await p.says("Unplug the router");
      assert.deepEqual(p.wrong, []);
      await p.context().close();
    }
  },
  async "restart the router: the phone left the Wi-Fi, and a page opened in the middle"() {
    const p = await open({ scenario: "restart", checked: true, speed: 25, by_hand: "restart", join: true, router: { saved: true } });
    await p.key("second-restart");
    await p.click("dialog .big");
    await p.says("Fixing it");
    await p.next();
    await p.waitForSelector("text=This takes about 3 minutes");
    await p.next();
    await p.waitForSelector("text=The phone left your Wi-Fi");
    await p.says("Your turn");
    await p.key("big-wifi");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "open", what: "wifi" }]);
    await p.next();
    await p.waitForSelector("text=The router is back");
    await p.next();
    await p.says("Solved!");
    const q = await open({ scenario: "restart", checked: true });
    const event = { type: "repair", finding_id: "verdict", text: { en: "The router is restarting.", ar: "x" }, step: "restarting", since: 83, join: false };
    await q.evaluate((now) => window.receive({ ...state, busy: true, now }), event);
    await q.says("Fixing it");
    await q.clock(83);
    // The question may be open too, and a state that tells it again leaves what is typed.
    const asks = { type: "question", kind: "restart", text: { en: "Restart?", ar: "x" }, yes: null, router: null, saved: false, asks_name: true };
    const r = await open({ scenario: "restart", checked: true });
    await r.evaluate((now) => window.receive({ ...state, busy: true, now }), asks);
    await r.fill('[data-k="router-password"]', "half");
    await r.evaluate((now) => window.receive({ ...state, busy: true, now }), asks);
    assert.equal(await r.inputValue('[data-k="router-password"]'), "half");
    await r.evaluate(() => window.receive({ type: "question", text: null }));
    await r.waitForFunction(() => !document.querySelector("dialog").open && !document.querySelector("dialog input"));
    assert.deepEqual([...p.wrong, ...q.wrong], []);
    return r;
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
    assert.deepEqual(await p.evaluate(() => window.demoShell), { top: "#000000", bottom: "#050608", back: true, secret: false });
    return p;
  },
  async "on mobile data it asks first what should be fixed"() {
    const p = await open({ scenario: "out" });
    await p.key("big-check");
    await p.says("What do you want to fix?");
    assert(!(await p.sent()).some((c) => c.do === "check"), "nothing starts before the answer");
    await p.back();
    await p.waitForFunction(() => !document.querySelector("dialog").open);
    await p.key("big-check");
    await p.key("goal-home");
    await p.says("Your Wi-Fi isn't in sight");
    assert.deepEqual((await p.sent()).filter((c) => c.do === "check"), [{ do: "check", goal: "home" }]);
    await p.waitForSelector("text=Bayt Umm Ali");
    assert.equal(await p.textContent("#at-company"), "Internet company", "the wire at home, not the mobile company");
    await p.key("answer-at_home-yes");
    await p.says("The router or its Wi-Fi is probably off");
    assert.equal(await p.textContent(".blame"), "Probably: the router");
    assert.equal(await p.getAttribute("#at-router", "data-value"), "bad");
    await p.key("second-check"); // The same question isn't asked twice.
    await p.says("Your Wi-Fi isn't in sight");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "check", goal: "home" }]);
    await p.key("answer-at_home-no");
    await p.says("only be checked at home");
    await p.key("text-Check something else");
    await p.key("goal-mobile");
    await p.says("Everything works");
    assert.equal(await p.textContent("#at-company"), "Mobile company");
    return p;
  },
  async "on Wi-Fi, in airplane mode, with a VPN and without a SIM card it doesn't ask"() {
    const p = await open({ checked: true });
    const phone = { connection: "none", airplane: false, vpn: false, sim: true, permissions: {} };
    for (const [change, asks] of [[{ connection: "wifi" }, false], [{ airplane: true }, false], [{ connection: "mobile", vpn: true }, false], [{ sim: false }, false], [{}, true]]) {
      const before = (await p.sent()).filter((c) => c.do === "check").length;
      await p.evaluate((e) => window.receive(e), { type: "phone", ...phone, ...change });
      await p.click('[data-k$="-check"]');
      await p.waitForTimeout(700);
      assert.equal((await p.sent()).filter((c) => c.do === "check").length - before, asks ? 0 : 1, JSON.stringify(change));
      assert.equal(await p.locator("dialog[open]").count(), asks ? 1 : 0);
    }
    return p;
  },
  async "a question, its answer, who is at fault, and the message for the company"() {
    const p = await open({ scenario: "light", checked: true, speed: 1 });
    assert.equal(await p.title(), "No internet reaches your router");
    assert.equal(await p.textContent(".blame"), "Not certain yet");
    const company = () => p.getAttribute("#at-company", "data-value");
    assert.equal(await company(), "unclear", "the way stops there, but nobody is blamed");
    assert.equal(await p.locator('[data-k="second-message"]').count(), 0, "first the question");
    assert.deepEqual(await drawn(p, "#panel .drawing"), ["do-los_light"], "the light to look for");
    await p.click('[data-k="second-guide"]');
    for (const step of ["Plug it back in", "Wait 2 minutes", "Send the ready message"]) {
      await p.key("big-main");
      await p.says(step);
    }
    await p.key("second-message");
    assert(!(await p.textContent(".letter")).includes("LOS"));
    await p.back();
    await p.back();
    await p.evaluate(() => { for (let i = 0; i < 3; i += 1) { document.querySelector('[data-k="answer-light-red"]').click(); } });
    await p.says("The fibre line has no signal");
    assert.deepEqual((await p.sent()).filter((c) => c.do !== "show"), [{ do: "tell", scan_id: 1, question: "light", answer: "red" }], "tapped three times, sent once");
    assert.equal(await p.textContent(".blame"), "Certain: the line or the fibre box");
    assert.equal(await company(), "unclear", "it's the line");
    assert.equal(await p.locator(".signs li").count(), 3);
    await p.key("second-message");
    await p.says("Message for the company");
    assert((await p.textContent(".letter")).includes("The LOS light is red."));
    await p.key("big-main");
    assert.deepEqual((await p.sent()).slice(-1), [{ do: "share_message", scan_id: 1 }]);
    await p.back();
    await p.says("The fibre line has no signal");
    await p.click("#panel .text >> text=What does this mean?");
    await p.waitForSelector("text=How the app knows");
    assert.equal(await p.locator(".signs li").count(), 4);
    await p.back();
    await p.key("text-Change my answer");
    await p.says("No internet reaches your router");
    await p.key("answer-light-fine");
    await p.says("probably at your internet company");
    assert.equal(await company(), "bad");
    await p.key("big-main");
    await p.says("Unplug");
    for (const step of ["Plug it back in", "Wait 2 minutes", "Send the ready message"]) {
      await p.key("big-main");
      await p.says(step);
    }
    assert.deepEqual(await drawn(p, ".stage svg"), ["do-call"]);
    await p.key("second-message");
    await p.says("Message for the company");
    return p;
  },
  async "what to try next: one step, its button, and what it asks for"() {
    let p;
    const its = async (next, more = {}) => {
      p = await open({ scenario: "restart", checked: true, answers: { light: "none" }, next, ...more });
      assert.equal(await p.locator("#panel .big").count() + (await p.locator("#panel .answers").count() ? 1 : 0), 1, `${next}: one thing to do`);
      const blame = await p.locator(".next").allInnerTexts();
      assert(!/Certain:|Probably:/.test(blame.join()), "a suggestion blames nobody");
      return (await p.locator("#panel .big").allInnerTexts()).join();
    };
    // The verdict's own button and question stay where they are, with a line above.
    assert.equal(await its("own"), "Restart the router");
    assert.deepEqual([await p.innerText('[data-k="next"]'), await p.locator(".next").count()], ["What to try next", 0]);
    await its("own", { answers: {} });
    const order = await p.locator('#panel [data-k="next"], #asked, #panel .answers').evaluateAll((all) => all.map((n) => n.dataset.k || n.id || n.className));
    assert.deepEqual(order, ["next", "asked", "choice answers"]);

    assert.equal(await its("card"), "Check again");
    assert.match(await p.innerText(".next"), /^What to try next\. Perhaps:\s+The wire between[^]*1\s+Push both ends[^]*Check again$/);
    assert.deepEqual([await p.locator('[data-k$="-check"]').count(), await p.locator('[data-k="second-restart"]:enabled').count(), await p.locator('[data-k="second-message"]').count()], [1, 1, 1], "the rest stays within reach");
    await p.key("big-check");
    assert.deepEqual((await p.sent()).at(-1), { do: "check" });

    assert.equal(await its("check"), "Check again");
    await p.key("big-check");
    assert.deepEqual((await p.sent()).at(-1), { do: "check" }, "a whole one");

    assert.equal(await its("do"), "Restart the router");
    await p.key("big-next");
    assert.deepEqual((await p.sent()).at(-1), { do: "fix", finding_id: "verdict", again: false, action: "restart_router" });
    await p.says("Restart the router now?");

    assert.equal(await its("ask"), "");
    await p.key("answer-light-red");
    assert.deepEqual((await p.sent()).at(-1), { do: "tell", scan_id: 1, question: "light", answer: "red" });

    assert.equal(await its("end"), "Message for the company");
    assert(!(await p.innerText(".next")).includes("What to try next"));
    assert.equal(await p.locator('[data-k="second-message"]').count(), 0, "not twice");
    assert.equal(await p.locator('[data-k="second-check"]').count(), 1);
    await p.key("big-message");
    await p.says("Message for the company");

    // Nobody can be named: then somebody has to see the whole report.
    p = await open({ scenario: "frozen", checked: true, next: "nobody" });
    await p.key("big-send");
    await p.says("Send the result");
    return p;
  },
  async "what to try next: a visit that didn't help leads to it"() {
    const p = await open({ scenario: "list", checked: true, answers: { goal: "home" }, after: "not-yet", next: "check" });
    await p.evaluate(() => { const r = structuredClone(state); r.report.problems[0].verdict.question = null; window.receive(r); });
    await p.key("second-visit");
    await p.click("dialog .big");
    await p.waitForSelector('[data-k="news"]');
    assert.equal(await p.locator("#panel h1").innerText().then((x) => x.includes("Not solved")), false);
    return p;
  },
  async "the Wi-Fi list: the button that leads there stands before the answers"() {
    const p = await open({ scenario: "list", after: "not-yet", speed: 8 });
    await p.key("big-check");
    await p.key("goal-home");
    await p.says("You're using mobile data");
    const order = await p.locator('[data-k="big-main"], .answers button').evaluateAll((all) => all.map((n) => n.dataset.k));
    assert.deepEqual(order, ["big-main", "answer-home_seen-yes", "answer-home_seen-no"]);
    await p.key("text-Let the app look by itself");
    await p.waitForFunction(() => window.demoSent.some((c) => c.do === "ask_permission" && c.what === "wifi_name"));
    await p.waitForFunction(() => !document.querySelector("#panel").textContent.includes("Let the app look by itself"));
    await p.key("big-main");
    await p.click("dialog .big");
    await p.says("Your turn");
    await p.waitForSelector('[data-k="answer-home_seen-no"]'); // Not "not solved yet": the question goes on.
    await p.key("answer-home_seen-no");
    await p.says("isn't in sight");
    return p;
  },
  async "a result without a connection counts only while there's still none"() {
    const p = await open({ scenario: "list", checked: true, answers: { goal: "home" } });
    assert.equal(await p.title(), "You're using mobile data");
    await p.evaluate(() => window.receive({ type: "phone", connection: "wifi", wifi: null, signal: 3, internet: true, airplane: false, vpn: false, sim: true, permissions: {} }));
    await p.says("Your phone says the internet works");
    const q = await open({ scenario: "frozen", checked: true });
    assert.equal(await q.title(), "The router is probably frozen");
    await q.evaluate(() => window.receive({ type: "phone", connection: "none", internet: false, airplane: false, vpn: false, sim: false, permissions: {} }));
    await q.says("Your phone isn't connected");
    return p;
  },
  async "waiting for a router that may be starting"() {
    const p = await open({ scenario: "frozen", speed: 8 });
    await p.key("big-check");
    await p.says("The router isn't answering yet");
    assert.equal(await p.getAttribute("#tiles", "aria-valuenow"), "1");
    assert.equal(await p.locator("text=less than a minute").count(), 0);
    await p.says("The router is probably frozen");
    assert.equal(await p.getAttribute("#at-router", "data-value"), "bad");
    return p;
  },
  async "odd events do no harm"() {
    const p = await open({ checked: true });
    await p.evaluate(() => { for (const e of [null, {}, { type: "toString" }, { type: "question", text: null }, { type: "phone" }, { type: "restore" }, { type: "check", stage: "new one" }, { type: "idle" }]) { window.receive(e); } });
    await p.says("Everything works");
    return p;
  },
};

/** The names of the drawings that are on the screen. */
const drawn = (p, where) => p.locator(`${where} use`).evaluateAll((all) => all.map((n) => n.getAttribute("href").slice(1)));
/** Every screen in both languages, both looks and three sizes: nothing sticks out, nothing too small to touch, enough contrast. */
const SCREENS = { home: [], start: [], problem: ["about"], guide: ["big-main"], devices: ["nav-devices"], more: ["nav-more"], history: ["nav-more", "history"], router: ["nav-more", "router"], "no router": ["nav-more", "router"], share: ["share"], place: ["#at-company"], question: ["big-main"],
  password: ["big-main"], saved: ["big-main"], restart: ["about"], "restart question": [], "restart blocked": [], "router can": ["nav-more", "router"], waiting: ["big-main", "answer"], join: ["big-main", "answer"], failed: ["big-main", "answer"], "wrong password": ["big-main", "answer"],
  "next, own": [], "next, a card": [], "next, a repair": [], "next, the end": [],
  "auto fix": [OFFERED], "auto fix, its question": [OFFERED, ASKS], "auto fix, the password": [OFFERED, ASKS_KEY], "auto fix, running": [IN_RUN], "auto fix, over": [over("company"), "fold-run"], "auto fix, solved": [IN_RUN, over("solved")],
  company: ["company"], companies: ["company", "second-company-other"], "my company": ["#at-company", "company"], "next, own": [], "next, a card": [], "next, a repair": [], "next, the end": [],
  goal: ["big-check"], light: [], fibre: [], message: ["second-message"], fault: ["about"], list: [], helped: [], "helped, a sheet": ["helped"], "share a case": ["share-case", "fold-raw-newest"], helping: ["nav-more", "help", "fold-sent"], "not helping": ["nav-more", "help"],
  "a model": ["nav-more", "ai"], "a model is loaded": ["nav-more", "ai"], "a model is there": ["nav-more", "ai"], "a model, its terms": ["nav-more", "ai", "ai-terms"], "a model, the second yes": ["nav-more", "ai", "second-ai-any"], "a model waits": ["nav-more", "ai"], "a model doesn't work": ["nav-more", "ai"],
  "the speed, empty": ["nav-more", "speed"], "the speed, compared": ["nav-more", "speed"], "all router files": ["nav-more", "routers"], "the app's hand": ["big-main"] };
const CAN = { scenario: "restart", answers: { light: "fine" } };
const PLAYED = { password: { ...CAN, router: { asks_name: true, wifi_unknown: true } }, saved: { ...CAN, router: { saved: true } }, restart: CAN, "restart question": { scenario: "restart" }, "restart blocked": { ...CAN, blocked: "tries" }, "router can": { router: { supported: true, saved: true } },
  waiting: { ...CAN, router: { saved: true }, speed: 1 }, join: { ...CAN, router: { saved: true } }, failed: { ...CAN, router: { saved: true }, after: "not_understood", speed: 100 }, "wrong password": { ...CAN, after: "wrong_password", router: { saved: true }, speed: 100 },
  helped: { scenario: "light", help: { question: "is_it_back" } }, "helped, a sheet": { scenario: "light", help: { question: "is_it_back", under: true } }, "share a case": { help: { newest: true } }, helping: { help: { share: true, waiting: 1, sent: 1, library: 5, is_new: true } }, "not helping": { help: { newest: true } },
  "a model": { ai: { licence: "gemma" } }, "a model is loaded": { ai: { state: "getting", why: "wifi", have_mb: 1234 } }, "a model is there": { ai: { state: "ready" } }, "a model, its terms": { ai: {} }, "a model, the second yes": { ai: { state: "getting", why: "wifi", have_mb: 1234 } }, "a model waits": { ai: { state: "loaded", why: "memory", have_mb: 2589 } }, "a model doesn't work": { ai: { state: "too_slow", why: "failed", said: "litert_lm_engine_create: 13 INTERNAL: it couldn't be loaded into memory" } },
  "next, own": { scenario: "light", next: "own" }, "next, a card": { ...CAN, next: "card" }, "next, a repair": { ...CAN, next: "do" }, "next, the end": { ...CAN, next: "end" },
  ...Object.fromEntries(["", ", its question", ", the password", ", running", ", over", ", solved"].map((k) => [`auto fix${k}`, CAN])),
  company: { scenario: "good", isp: { address: "jazeera" } }, companies: { scenario: "good", isp: { address: "jazeera" } }, "my company": { isp: { said: { name: "Shabakat-Al-Hayy-Al-Jadeed-Al-Kabeer-123" } } },
  "the speed, empty": { paid: { plan: null, past: [] } }, "the speed, compared": { paid: { plan: 100, past: [20.04, 81, 79.5].map((mbps) => ({ at: "2027-01-02T10:00:00+00:00", mbps })) } },
  "all router files": { routers: { on: true, all: true, files: 151, seen: [{ name: "TP-Link Archer AX53", last: "2027-01-02T10:00:00+00:00", has: "model" }], facts: null } }, "the app's hand": { scenario: "nowifi", hand: true },
  question: { scenario: "nowifi" }, devices: { scenario: "many" }, "no router": { router: null }, goal: { scenario: "out", checked: false }, light: { scenario: "light" }, list: { scenario: "list", answers: { goal: "home" } },
  ...Object.fromEntries(["fibre", "message", "fault"].map((k) => [k, { scenario: "light", answers: { light: "red" } }])) };
async function look(name, options) {
  const p = await open({ scenario: "provider", checked: name !== "start", calm: true, ...PLAYED[name], ...options });
  for (const k of SCREENS[name]) {
    if (typeof k === "object") { // What the engine says about a run.
      await (k.steps ? tells(p, k) : p.evaluate((q) => window.receive(q), k));
      await p.waitForTimeout(120);
      continue;
    }
    if (k === "answer") { // The restart itself, stopped where it is looked at.
      await p.click("dialog .big");
      await p.waitForFunction((failed) => (failed ? outcome : now && now.step), ["failed", "wrong password"].includes(name));
      if (["waiting", "join"].includes(name)) {
        await p.evaluate((join) => window.receive({ ...now, step: "restarting", since: 65, join }), name === "join");
      }
      continue;
    }
    await (k === "about" ? p.locator("#panel .text").filter({ hasText: /What does this mean|ماذا يعني هذا/ }).click() : k.startsWith("#") ? p.locator(k).click() : p.key(k));
    await p.waitForTimeout(120);
  }
  const found = await p.evaluate(() => {
    const wrong = [], root = document.querySelector("dialog[open]") || document.body, wide = document.getElementById("scroll");
    if (wide.scrollWidth > wide.clientWidth || document.documentElement.scrollWidth > innerWidth) { wrong.push("sticks out"); }
    const rgb = (c) => (c.match(/[\d.]+/g) || []).map(Number), light = ([r, g, b]) => [r, g, b].map((v) => (v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
    const behind = (n) => { for (; n; n = n.parentElement) { const c = rgb(getComputedStyle(n).backgroundColor); if (c.length === 3 || c[3] === 1) { return c; } } return [255, 255, 255]; };
    for (const n of root.querySelectorAll("button, summary, .field, .check")) {
      const r = n.getBoundingClientRect();
      if (r.width && (r.height < 47.5 || r.width < 47.5)) { wrong.push(`small: ${n.dataset.k || n.id} ${Math.round(r.width)}x${Math.round(r.height)}`); }
      if (r.width && !(n.getAttribute("aria-label") || n.textContent || n.labels && n.labels.length && n.labels[0].textContent).trim()) { wrong.push("no name"); }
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
      for (const dark of [false]) { // There's one look. What the phone's own look is doesn't matter: see "tells the shell its colours".
        for (const [size, font] of [[[360, 800], 100], [[320, 568], 200], [[320, 640], 130], [[800, 360], 100], [[900, 1200], 100]]) {
          await look(name, { lang, dark, size, font }).catch((e) => { throw new Error(`${lang} ${dark ? "dark" : "light"} ${size} ${font}%: ${e.message}`); });
        }
      }
    }
  };
}

let failed = 0;
const waiting = Object.entries(TESTS).filter(([name]) => !process.env.ONLY || process.env.ONLY.split("|").some((part) => name.includes(part))); // A few at a time: the pretend engine doesn't wait for a computer that is too busy to look.
await Promise.all(Array.from({ length: 6 }, async () => {
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    const [name, run] = next;
    try {
      const page = await run();
      if (page) {
        assert.deepEqual(page.wrong, []);
        await page.context().close();
      }
      console.log(`ok    ${name}`);
    } catch (e) {
      failed += 1;
      console.log(`FAIL  ${name}\n      ${String(e.message).slice(0, 700)}`);
    }
  }
}));
await browser.close();
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
