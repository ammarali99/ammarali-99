/* The real engine with the real page (rust/phone.html), walked through as a person would: node seam.mjs [folder of the global node modules] [part of the names of the tests]
   Needs Playwright and cargo. bridge.rs passes everything on between the two; this script plays Android and the network.
   Words are checked in Arabic, because that's what most people will use. */
import { createRequire } from "module";
import { execFileSync, spawn } from "child_process";
import { createInterface } from "readline";
import { createServer } from "http";
import { createHash } from "crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { fileURLToPath } from "url";
import assert from "assert/strict";
const RUST = fileURLToPath(new URL("../..", import.meta.url)), HOME = "https://appassets.androidplatform.net/";
const { chromium } = createRequire(`${process.argv[2] || "/opt/node22/lib/node_modules"}/`)("playwright");
const html = readFileSync(`${RUST}phone.html`, "utf8").replace("<!-- DRAWINGS -->", readFileSync(`${RUST}data/drawings.svg`, "utf8")), sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const built = execFileSync("cargo", ["test", "--locked", "--lib", "--no-default-features", "--features", "test-server", "--no-run", "--message-format=json"], { cwd: RUST, stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1e9 });
const program = built.toString().split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l)).filter((m) => m.executable && m.target.name === "phone").at(-1).executable;
const browser = await chromium.launch();

/* ---- What Android says, and what A1's tests find ---- */
const plain = (x) => Boolean(x) && typeof x === "object" && !Array.isArray(x);
const merge = (a, b) => (plain(a) && plain(b) ? Object.fromEntries([...new Set([...Object.keys(a), ...Object.keys(b)])].map((k) => [k, k in b ? merge(a[k], b[k]) : a[k]])) : b);
const device = (n, hostname = null, open_ports = []) => ({ ip: `192.168.1.${n}`, mac: null, vendor: null, hostname, open_ports });
const GOOD = {
  api: 36, lang: "ar", airplane: false, wifi_on: true, auto_time: true, checked: "wifi", default: "wifi", network: "432902426637", vpn: false, metered: false, data_saver: false, blocked: false, validated: true, captive: false, stage_ms: 20,
  link: { interface: "wlan0", address: "192.168.1.23", prefix: 24, gateway: "192.168.1.1", dns: ["192.168.1.1"], dhcp_server: "192.168.1.1", fixed_address: false, mtu: 1500, private_dns_name: null, proxy: null },
  wifi: { ssid: null, rssi: -61, frequency: 5180, link_mbps: 390, rx_mbps: 433, standard: "802.11ac", open: false }, networks: [], location: "ask",
  found: {
    gateway_latency: { target: "192.168.1.1", sent: 10, received: 10, loss_percent: 0, avg_ms: 4, jitter_ms: 2, answers_tcp: true }, internet: { reachable: true, checks: [] },
    dns_resolution: { servers_tested: [{ server: "192.168.1.1", working: true }], any_working: true, raw_working: true }, captive_portal: { portal_detected: false, status_code: 204, error: null },
    clock_drift: { synchronized: true, offset_seconds: 1 }, throughput: { mbps: 21.5 }, pool_usage: { subnet: "192.168.1.0/24", percent_used: 2.4, used: 6, total_usable: 254 }, devices: [device(1, null, [53, 80]), device(23), device(40)],
    router: { brand: "Tenda", model: "AC10", firmware: null, family: "tenda_ac", certain: true, evidence: ["UPnP says the maker is Tenda", "its page names Tenda"], supported: false },
  },
};
const phone = (facts, ...found) => merge(merge(GOOD, facts), { found: found.reduce(merge, {}) });
const DOWN = { internet: { reachable: false }, dns_resolution: { any_working: false, raw_working: false }, captive_portal: { status_code: null, error: "x" }, clock_drift: { synchronized: null, offset_seconds: null }, throughput: { mbps: null } };
const SILENT = { gateway_latency: { received: 0, loss_percent: 100, avg_ms: null, jitter_ms: null, answers_tcp: false } };
const no_names = (raw_working) => ({ dns_resolution: { any_working: false, raw_working }, captive_portal: { status_code: null, error: "x" } });
const ALONE = { checked: "none", default: "none", network: null, link: null, wifi: null, validated: false };
const MOBILE = { checked: "mobile", default: "mobile", metered: true, wifi: null, link: { interface: "rmnet0", address: "10.23.4.5", prefix: 30, gateway: "10.23.4.6", dns: ["10.0.0.1"], dhcp_server: null, fixed_address: null } };
const WAITED = { gateway_latency: { waited_s: 90, present: true } }, UPNP = (link_status, connection_status, external_ip) => ({ upnp_gateway: { control_url: "http://192.168.1.1:5000/ctl", link_status, connection_status, external_ip } });
const SIM = { mobile: { sim: "ready", data_on: true, level: 3 } }, NEAR = ["Next door", "Shop"].map((ssid) => ({ ssid, frequency: 2437, rssi: -70, capabilities: "[WPA2]" })), SEEN = { location: "granted", look: "fresh" };
const LONG = "شبكة عائلة أبو مصطفى الكرادة الطابق الثاني 5G", around = ["A", "B", "MyHome", "C"].map((ssid, i) => ({ ssid, frequency: 2437, rssi: -50 - i, capabilities: "[WPA2][WPS]" }));

const LINE = "الإنترنت لا يصل إلى الراوتر", COMPANY = "المشكلة على الأغلب عند شركة الإنترنت", FINE = "كل شيء يعمل", LOOK = "وهناك شيء يحتاج إلى انتباهك", NAMES = "لا يمكن العثور على المواقع بأسمائها", SETTING = "أحد إعدادات هذا الهاتف يمنع فتح المواقع";
/** The situation, the words it has to show, and the place that the picture marks ("" = none). `what`: the problem named under "something needs a look". */
const STORIES = {
  healthy: [phone({}), FINE, ""],
  "the router ignores pings": [phone({}, SILENT), FINE, ""],
  "names allowed": [phone({ location: "granted", wifi: { ssid: LONG, frequency: 2437 }, networks: around }), FINE, ""],
  "weak, but no harm": [phone({ wifi: { rssi: -83 } }), FINE, ""],
  "slow router": [phone({}, { gateway_latency: { avg_ms: 240, jitter_ms: 90 } }), FINE, ""],
  "mobile data": [phone({ ...MOBILE, data_saver: true }), FINE, ""],
  "Wi-Fi off, on mobile data": [phone({ ...MOBILE, wifi_on: false }), FINE, ""],
  VPN: [phone({ vpn: true }), FINE, ""],
  proxy: [phone({ link: { proxy: "10.0.0.9:8080" } }), FINE, ""],
  "no password": [phone({ wifi: { open: true } }), FINE, ""],
  "two routers": [phone({}, { upnp_gateway: { external_ip: "192.168.0.10", notes: ["external_ip is a private address"] } }), FINE, ""],
  "Android isn't sure": [phone({ validated: false }), FINE, ""],
  "airplane mode": [phone({ ...ALONE, airplane: true, wifi_on: false }), "وضع الطيران مفعّل", "phone"],
  "Wi-Fi off": [phone({ ...ALONE, wifi_on: false }), "الواي فاي مطفأ", "link"],
  "joined nothing": [phone(ALONE), "الهاتف غير متصل بأي شبكة", "link"],
  "sign-in page": [phone({ validated: false, captive: true }, DOWN, { captive_portal: { portal_detected: true, status_code: 302, error: null } }), "تسجيل الدخول", "internet"],
  "the line is down": [phone({ validated: false }, DOWN), LINE, "internet"],
  "the line is down, with a proxy": [phone({ validated: false, link: { proxy: "10.0.0.9:8080" } }, DOWN), LINE, "internet"],
  "the router says that nothing is connected": [phone({ validated: false }, DOWN, UPNP("Down", "Disconnected", "0.0.0.0")), "الخط الواصل إلى الراوتر مقطوع على الأغلب", "internet"],
  "the router is connected to the company": [phone({ validated: false }, DOWN, UPNP("Up", "Connected", "100.64.3.2")), COMPANY, "internet"],
  "the hotspot of another phone": [phone({ validated: false, metered: true }, DOWN), "يبدو أن هذه الشبكة تأتي من هاتف آخر", "internet"],
  "VPN without internet": [phone({ vpn: true, validated: false }, DOWN), "يوجد VPN يعمل ولا يمر شيء", "internet"],
  "an always-on VPN that isn't running": [phone({ default: "none", blocked: true, validated: false }, DOWN, SILENT), "يمنع هذا التطبيق من الاتصال", "phone"],
  "the phone keeps the app offline": [phone({ network: "1", blocked: true }, DOWN, SILENT), "شيء ما في هذا الهاتف يمنع هذا التطبيق", "phone"],
  "the maker's firewall keeps the app offline": [phone({ network: "1" }, DOWN, SILENT, { gateway_latency: { held_back: true } }), "شيء ما في هذا الهاتف يمنع هذا التطبيق", "phone"],
  "mobile data without internet": [phone({ ...MOBILE, ...SIM, validated: false }, DOWN), "بيانات الموبايل لا تمرر شيئاً", "internet"],
  "mobile data is off": [phone({ ...ALONE, mobile: { sim: "ready", data_on: false, level: 3 } }), "بيانات الموبايل مطفأة", "link"],
  "frozen router": [phone({ validated: false }, DOWN, SILENT, WAITED), "الراوتر متوقف عن الاستجابة على الأغلب", "router"],
  "frozen router, and Android hasn't noticed": [phone({}, DOWN, SILENT, WAITED), "الراوتر متوقف عن الاستجابة على الأغلب", "router"],
  "too far from a silent router": [phone({ validated: false, wifi: { rssi: -84 } }, DOWN, SILENT, WAITED), "الواي فاي هنا أضعف من أن نحكم", "link"],
  "address from another network": [phone({ validated: false, link: { fixed_address: true, dhcp_server: null } }, DOWN, SILENT), "عنوان هذا الهاتف مضبوط يدوياً", "router"],
  "no address": [phone({ validated: false, link: { address: null, gateway: null, dns: [] } }, DOWN), "لم يحصل الهاتف على عنوان من الراوتر", "router"],
  "no DNS": [phone({ link: { dns: [] } }, no_names(null)), "خدمة أسماء المواقع (DNS) غير مضبوطة", "websites"],
  "DNS is down": [phone({ validated: false }, no_names(false)), NAMES, "websites"],
  "DNS is down, and Telnet is open": [phone({ validated: false }, no_names(false), { devices: [device(1, null, [23, 80])] }), NAMES, "websites"],
  "Private DNS is broken": [phone({ validated: false, link: { private_dns_name: "dns.example.net" } }, no_names(true)), SETTING, "websites"],
  "Private DNS with a name that doesn't exist": [phone({ link: { private_dns_name: "nobody.invalid" } }, no_names(false)), SETTING, "websites"],
  slow: [phone({}, { throughput: { mbps: 0.4 } }), "لكنه بطيء", "internet"],
  "everything is slow": [phone({ wifi: { rssi: -84 } }, { gateway_latency: { received: 6, loss_percent: 40, avg_ms: 300, jitter_ms: 120 }, throughput: { mbps: 0.3 } }), "يصلك ضعيفاً", "link"],
  "messages get lost": [phone({ wifi: { rssi: -78 } }, { gateway_latency: { received: 7, loss_percent: 30 } }), LOOK, "router", "غير مستقر"],
  "wrong clock": [phone({}, { clock_drift: { synchronized: false, offset_seconds: -7200 } }), LOOK, "phone", "ساعة هذا الهاتف"],
  "Android avoids the Wi-Fi": [phone({ validated: false, default: "mobile" }), LOOK, "", "بيانات الموبايل"],
  "nearly full": [phone({}, { pool_usage: { percent_used: 97, used: 246, total_usable: 254 } }), LOOK, "", "ممتلئة"],
  Telnet: [phone({}, { devices: [device(1, null, [23, 80])] }), LOOK, "", "192.168.1.1"],
  "large messages get lost": [phone({}, { pmtu_check: { sizes_tested: [], blackhole_suspected: true } }), LOOK, "", "تتوقف"],
  crowded: [phone({ location: "granted", wifi: { ssid: "Very Long Network Name 123456789", rssi: -78 } }, { gateway_latency: { received: 7, loss_percent: 30 }, devices: Array.from({ length: 41 }, (_, i) => device(i + 1, [null, `DESKTOP-ABCDEFGHIJKLMNOP-${i}.local.lan.example`, LONG, null][i % 4])) }), LOOK, "router", "غير مستقر"],
};

/* ---- The engine's program, and the page ---- */
const running = new Set();
class Engine {
  constructor(facts, folder = mkdtempSync(`${tmpdir()}/seam-`), server = null) {
    const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("A7_"))); // Usually an app without a server.
    Object.assign(this, { folder, facts, events: [], calls: [], router: [], thinks: [], page: null, errors: "" });
    this.program = spawn(program, ["bridge::bridge", "--ignored", "--exact", "--nocapture"], { env: { ...env, SEAM_FOLDER: folder, ...(server ? { A7_SERVER: server.address, A7_KEYS: "ab".repeat(32) } : {}) } });
    running.add(this);
    this.program.stderr.on("data", (d) => { this.errors += d; });
    this.gone = new Promise((done) => this.program.on("exit", done));
    this.ready = new Promise((ready) => createInterface({ input: this.program.stdout }).on("line", (line) => {
      const at = line.indexOf("{");
      const said = at < 0 || (this.ended && !line.endsWith("}")) ? {} : JSON.parse(line.slice(at)); // A killed one can stop in the middle of a line.
      if (said.ready) { ready(); }
      if (said.call) { this.calls.push(said.call); }
      if (said.router) { this.router.push(said.router); }
      if (said.thinks) { this.thinks.push(said.thinks); }
      if (said.event) {
        this.events.push(said.event);
        this.page?.evaluate((e) => window.receive && window.receive(e), said.event).catch(() => {});
      }
    }));
    this.write({ facts });
  }
  write(line) { this.program.stdin.write(`${JSON.stringify(line)}\n`); }
  signals(...all) { all.forEach((signal) => this.write({ signal })); }
  /** The person leaves the app, something changes, and they come back. */
  away(facts = this.facts) { this.signals("paused", "stopped"); this.write({ facts }); this.signals("changed", "started", "resumed"); }
  async until(test, from = 0) {
    for (const end = Date.now() + 45000; Date.now() < end; await sleep(30)) {
      const event = this.events.slice(from).find(test);
      if (event) { return event; }
    }
    throw new Error(`the engine didn't say it: ${test} ${this.errors.slice(-400)}`);
  }
  done(from = 0) { return this.until((e) => e.type === "state" && !e.busy && e.report, from); }
  async kill() { this.ended = true; this.program.kill("SIGKILL"); await this.gone; running.delete(this); }
}

/** `slow`: so many milliseconds pass before the engine hears a tap, as on a busy phone. */
async function open(facts, { folder, server, welcomed = true, lang, size = [360, 760], font = 16, calm = true, slow = 0 } = {}) {
  const engine = new Engine(facts, folder, server);
  await engine.ready;
  if (welcomed) {
    engine.write({ do: "settings", welcomed, ...(lang ? { lang } : {}) });
    await engine.until((e) => e.type === "state" && e.settings.welcomed);
  }
  const context = await browser.newContext({ viewport: { width: size[0], height: size[1] }, hasTouch: true, isMobile: true, reducedMotion: calm ? "reduce" : "no-preference" }), p = await context.newPage();
  Object.assign(p, { engine, wrong: [] });
  p.setDefaultTimeout(8000);
  p.on("console", (m) => ["error", "warning"].includes(m.type()) && p.wrong.push(m.text()));
  p.on("pageerror", (e) => p.wrong.push(`${e} ${e.stack}`));
  await p.route("**/*", (route) => (route.request().url() === HOME ? route.fulfill({ contentType: "text/html; charset=utf-8", body: html.replaceAll("NONCE", "seam") }) : route.abort()));
  await p.exposeFunction("toEngine", async (command) => { await sleep(slow); engine.write(JSON.parse(command)); });
  await p.addInitScript(() => { window.ipc = { postMessage: (s) => window.toEngine(s), drawn() {} }; });
  engine.page = p;
  if (font !== 16) {
    await (await context.newCDPSession(p)).send("Page.setFontSizes", { fontSizes: { standard: font } });
  }
  await p.goto(HOME);
  p.key = async (k) => {
    if (["big-auto", "big-main", "big-message"].includes(k) && !await p.locator(`[data-k="${k}"]`).count() && await p.locator('[data-k="big-ways"]').count()) { // It stands behind "Fix it", with the other ways.
      await p.click('[data-k="big-ways"]');
    }
    const among = k === "big-main" ? ["big-main", "second-restart", "second-visit", "second-repair", "second-guide"] : k === "big-message" ? [k, "second-message"] : [k];
    const from = engine.events.length;
    await p.locator(among.map((one) => `[data-k="${one}"]`).join(", ")).first().click();
    if (k.startsWith("answer-")) { await engine.done(from); } // The title can stay the same, so nothing on the page tells when the next step is there.
  };
  p.says = (text) => p.waitForFunction((x) => [...document.querySelectorAll("dialog[open] h1, main:not([hidden]) h1")].some((h) => h.textContent.replaceAll("\u2060", "").includes(x)), text, { timeout: 30000 });
  p.panel = () => p.innerText("#panel");
  p.end = async () => { await engine.kill(); await context.close(); };
  await p.waitForFunction(() => !document.querySelector("#panel h1").textContent.includes("…"));
  return p;
}
/** Without a Wi-Fi, and with a SIM card, the page first asks what should be fixed. */
const asksFirst = (f) => !f.vpn && !f.airplane && (f.checked === "mobile" || f.checked === "none" && f.mobile?.sim === "ready");
async function checked(facts, options = {}) {
  const p = await open(facts, options), from = p.engine.events.length;
  await p.key("big-check");
  if (asksFirst(facts)) {
    await p.says(options.lang === "en" ? "What do you want to fix?" : "ماذا تريد أن تصلح؟");
    await p.key(`goal-${options.goal || "mobile"}`);
  }
  p.state = await p.engine.done(from);
  await sleep(100);
  return p;
}

/* ---- A router that the app restarts: bridge.rs plays it, and waits a second for each minute ---- */
const SECRET = "Zq7!geheim", ROUTER = { router: { family: "tenda_ac", supported: true, id: "0123456789abcdef" } }, OPEN = "الراوتر يعيد التشغيل", RESTART = "أعد تشغيل الراوتر";
/** Without internet until the router was restarted, or also after that. */
const stuck = (plays, solves = true, router = ROUTER) => phone({ validated: false, router_plays: { password: SECRET, told: { line: "down" }, states: ["back", "silent", "silent", "back"], ...(solves ? { then: { validated: true, found: merge(GOOD.found, router) } } : {}), ...plays } }, DOWN, router);
/** A run first looks inside the router, and signs in again for each thing that it does there. */
const IN_RUN = ["login admin", "look", "login admin", "restart"];
/** Starts a run with the router's password. */
async function runs_with_password(facts) {
  const p = await offered(facts);
  p.from = p.engine.events.length;
  await p.key("big-auto");
  await p.says("هل تريد بدء الإصلاح التلقائي؟");
  await p.fill('[data-k="router-password"]', SECRET);
  return p;
}
/** The light isn't red, so the restart is the big button. */
async function readyToRestart(facts, options) {
  const p = await checked(facts, options);
  await p.key("answer-light-fine");
  await p.says(COMPANY);
  assert((await p.textContent('[data-k="second-restart"]')).includes(RESTART), "also before the next answer");
  await sleep(1600); // Two taps in a row count as one.
  await p.key("answer-others-unknown");
  await p.waitForSelector('#panel [data-k="big-ways"]');
  await p.key("big-ways");
  assert((await p.textContent('[data-k="second-restart"]')).includes(RESTART));
  return p;
}
async function restart(p, password, more = async () => {}) {
  await p.says("هل تريد إعادة تشغيل الراوتر الآن؟");
  if (password) { await p.fill('[data-k="router-password"]', password); }
  await more();
  await p.click("dialog .big");
}
/** The password is nowhere but in the vault: not in an event, a call, a file or what the page shows. */
async function unseen(p) {
  const forms = [SECRET, Buffer.from(SECRET).toString("base64"), createHash("md5").update(SECRET).digest("hex")];
  const files = readdirSync(p.engine.folder, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => readFileSync(`${f.parentPath}/${f.name}`, "latin1"));
  const seen = JSON.stringify([p.engine.events, p.engine.calls, p.engine.router]) + files.join() + p.engine.errors + await p.content() + await p.evaluate(() => JSON.stringify([...document.querySelectorAll("input")].map((n) => n.value)));
  assert(files.length > 2 && !forms.some((form) => seen.includes(form)), "the password is somewhere");
}

/* ---- The auto fix run ---- */
const RUNS = "الإصلاح التلقائي يعمل";
/** A fault for which the app offers a run. The light isn't red. */
async function offered(facts) {
  const p = await checked(facts);
  if (facts.found.internet.reachable === false) { // Where only names don't work, nobody asks about the light.
    await p.key("answer-light-fine");
    await p.says(COMPANY);
  }
  await p.waitForSelector('[data-k="big-ways"]:enabled');
  return p;
}
const runs = (p, from) => p.engine.events.slice(from).filter((e) => e.type === "run").map((e) => e.run);
/** Waits for the end of the run, and for the page to be at rest. */
async function ends(p, from, kind) {
  const { run } = await p.engine.until((e) => e.type === "run" && e.run.end, from);
  assert.equal(run.end.kind, kind, JSON.stringify([run.end, run.steps.map((s) => [s.id, s.state, s.said?.en, (s.picked || []).map((x) => [x.id, x.state, x.said?.en])])]));
  await p.engine.done(from);
  await p.waitForFunction(() => !isBusy());
}

/* ---- A model on the phone. Its file and what it says are pretend; loading, checking and using it are real. ---- */
const STRONG = { strength: { library: "/x/liblitert-lm.so", ram_mb: 8000, free_ram_mb: 4000, low_ram: false, api: 36, free_mb: 9000 }, thinks: JSON.stringify({ answer: "B", load_ms: 5, answer_ms: 3 }) };
/** A folder for an app that knows one model, and the server that has its file. It hangs up in the middle of its first `cuts` answers. */
async function withModel(cuts = 0) {
  const file = Buffer.alloc(5_000_000, "zajil "), asked = [], folder = mkdtempSync(`${tmpdir()}/seam-`);
  const server = createServer((request, answer) => {
    const [, from, to] = request.headers.range.match(/^bytes=(\d+)-(\d+)$/).map(Number), part = file.subarray(from, to + 1);
    asked.push([request.url, from]);
    answer.writeHead(206, { "Content-Range": `bytes ${from}-${to}/${file.length}`, "Content-Length": part.length });
    if (asked.length <= cuts) {
      return answer.write(part.subarray(0, 100_000), () => setTimeout(() => answer.destroy(), 50));
    }
    return answer.end(part);
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  server.unref();
  const model = { id: "test-1", name: "Gemma Test", file: "test-1.litertlm", size: file.length, sha256: createHash("sha256").update(file).digest("hex"), urls: [`http://127.0.0.1:${server.address().port}/test-1.litertlm`], runtime: "0.21.0", speaks: "letter-1",
    ram_mb: 2000, api: 29, free_ram_mb: 500, spare_mb: 100, load_s: 20, answer_s: 20, licence: "apache-2.0", shown: "everybody" };
  writeFileSync(`${folder}/test-models.json`, JSON.stringify({ format: 1, models: [model] }));
  return { folder, asked };
}
const AI = "ذكاءه الاصطناعي";

/* ---- What to try next: whole stories, with everything that the customer sees ---- */
const ACCESS = { location: "granted", wifi: { ssid: "MyHome" } }; // The app knows the Wi-Fi's name.
const RED = "Is the LOS light on the fibre box red?", LIGHT = "Yes, red / No / I can't find it / No light at all / I have a dish on the roof", OTHERS = "Do others near you have internet now?", NEARBY = "No, nobody / Yes / I don't know", AGAIN = "Check again", STEPS = "Show me step by step", END = "There's nothing left to try here", LETTER = "Message for the company";
const TROUBLES = [["slow", "The app saw nothing slow just now"], ["some", "The internet works, but not for this app or site"], ["join", "A device can't join your Wi-Fi"]];
/** The heading, what to try next, "?" if that's only a guess, and the button or the answers. */
const seen = (p) => p.evaluate(() => {
  const text = (n) => (n ? n.textContent.replaceAll("\u2060", "").replace(/[\u2068\u2069]/g, "") : null), one = (s) => document.querySelector(`#panel ${s}`);
  const next = one(".next"), own = one('[data-k="next"]'), answers = [...document.querySelectorAll("#panel .answers button")], bigs = document.querySelectorAll('#panel .big:not([data-k="big-ways"])'); // The auto fix has tests of its own.
  const button = answers.length ? answers.map(text).join(" / ") : bigs.length === 1 ? text(bigs[0]) : `${bigs.length} big buttons`;
  const step = next ? text(next.querySelector("h2")) : own ? text(one("#asked")) || button : null;
  return [text(one("h1")), step && next && /Perhaps/.test(text(next.querySelector(".group"))) ? `${step}?` : step, button];
});
async function sees(p, ...expected) {
  await p.waitForFunction((title) => document.querySelector("#panel h1").textContent.replaceAll("\u2060", "") === title, expected[0], { timeout: 30000 }).catch(() => {});
  await sleep(100);
  const found = await seen(p), behind = { [STEPS]: "second-guide", [LETTER]: "second-message" }[expected.at(-1)];
  if (behind && found[2] === "0 big buttons") { // All that's left to do stands behind "Fix it", with the other ways.
    assert.deepEqual([found[0], found[1]], [expected[0], null]);
    await p.key("big-ways");
    assert.equal(await p.locator(`#panel [data-k="${behind}"]`).count(), 1, behind);
    assert.deepEqual(await p.locator("#panel .next h2").allTextContents(), expected[1] ? [expected[1]] : []);
    await p.keyboard.press("Escape");
  } else {
    assert.deepEqual(found, expected);
  }
  const words = await p.panel();
  assert(!OTHER.en.test(words) && !/smart|\bAI\b/i.test(words), words);
  const step = expected[1];
  if (step && step !== END) {
    p.steps = p.steps || [];
    assert(!p.steps.includes(step), `twice: ${step}`);
    p.steps.push(step);
  }
}
/** The person did what it says, and checks again. */
async function checksAgain(p, facts) {
  const from = p.engine.events.length;
  if (facts) { p.engine.write({ facts }); }
  await p.click('#panel [data-k$="-check"]');
  p.state = await p.engine.done(from);
}
/** Goes to the phone's settings and comes back. */
async function visits(p, facts) {
  await p.click('#panel .big:not([data-k="big-ways"])');
  await p.click("dialog .big");
  await p.engine.until((e) => e.waiting && !e.told);
  await sleep(150);
  p.engine.events.filter((e) => e.waiting).forEach((e) => { e.told = true; });
  const from = p.engine.events.length;
  p.engine.away(facts);
  p.state = await p.engine.done(from);
}
const begins = (facts, goal) => checked(facts, { lang: "en", ...(goal ? { goal } : {}) });
const FIXED = phone(ACCESS), NOTHING = { validated: false, ...ACCESS };

/* ---- Our server, for helping others: it takes every case and has no newer cards ---- */
async function ourServer() {
  const got = [], asked = [], server = createServer((request, answer) => {
    let body = "";
    request.on("data", (d) => { body += d; }).on("end", () => {
      (request.method === "POST" ? got : asked).push(request.method === "POST" ? body : request.url);
      answer.writeHead(request.method === "POST" ? 202 : 204).end();
    });
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  server.unref();
  return { got, asked, address: `http://127.0.0.1:${server.address().port}` };
}
/** The clock of the phone, this many hours after the first check. */
const START = Date.parse("2027-01-10T10:00:00Z"), hour = (n) => ({ clock: new Date(START + n * 3600000).toISOString() });
const FIBRE = [{ validated: false }, DOWN, ROUTER];
/** The fault of yesterday, the app opened again today, and the answer "I paid". */
async function theDayAfter(server) {
  const old = await checked(phone({ ...FIBRE[0], ...hour(0), location: "granted", wifi: { ssid: "بيت أم علي" } }, DOWN, ROUTER), { server });
  await old.key("answer-light-fine");
  await old.says(COMPANY);
  assert.equal(await old.locator('.helped, [data-k="helped"], [data-k="share-case"]').count(), 0, "not on the same day");
  await old.end();
  const p = await open(phone({ ...FIBRE[0], ...hour(21) }, DOWN, ROUTER), { folder: old.engine.folder, server });
  await p.waitForSelector("text=كان في الإنترنت عندك مشكلة");
  await p.key("helped-paid");
  await p.key("share-case");
  await p.says("هل تساعد التطبيق على التعلم؟");
  return p;
}
const help = (p) => p.evaluate(() => state.help);
/** Two hours later the internet works, and the app has every reason to talk to our server. */
async function worksAgain(p, server, at) {
  const from = p.engine.events.length, asked = server.asked.length;
  p.engine.write({ facts: phone(hour(at)) });
  p.engine.write({ do: "check" });
  await p.engine.done(from);
  for (const end = Date.now() + 20000; server.asked.length === asked && Date.now() < end; await sleep(50));
  assert(server.asked.length > asked, "it asked for newer cards");
}

/* ---- Every word on every screen of a situation ---- */
const LATIN = /\b(Tenda|TP-Link|LOS|VPN|DNS|DHCP|WPS|WPA2|WPA3|MTU|WAN|PON|Internet|IP|Telnet|SSH|HTTPS|Lease Time|GHz|Mbps|English)\b/g; // As they stand on the devices.
const OTHER = { ar: /كمبيوتر|حاسوب|كيبل|ويندوز|لوحة المفاتيح|البرنامج|undefined|null|NaN/, en: /computer|cable|windows|keyboard|\bFn\b|administrator|\bundo\b|undefined|null|NaN/i };
async function everyWord(p, lang) {
  const wrong = [];
  const look = async (where) => {
    await sleep(50);
    const seen = await p.evaluate(() => {
      const root = document.querySelector("dialog[open]") || document.body, out = [...root.querySelectorAll("[aria-label]")].map((n) => n.getAttribute("aria-label")), box = document.getElementById("scroll");
      document.querySelectorAll("details").forEach((d) => { d.open = true; });
      for (const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT); walk.nextNode();) {
        const n = walk.currentNode.parentElement;
        if (walk.currentNode.data.trim() && n.getClientRects().length && !n.closest("script, style, .technical, bdi, [lang]:not(html)")) { out.push(walk.currentNode.data); }
      }
      return box.scrollWidth > box.clientWidth ? [...out, "null: sticks out"] : out;
    });
    for (const text of seen) {
      const own = text.replace(/\u2068[^\u2069]*\u2069/g, "").replace(LATIN, "");
      if (OTHER[lang].test(own) || (lang === "ar" ? /[A-Za-z]{2}/ : /[\u0621-\u064a]/).test(own)) { wrong.push(`${where}: ${text.trim().slice(0, 160)}`); }
    }
    return seen.length;
  };
  await look("home");
  for (const place of ["phone", "router", "company", "internet"]) {
    await p.click(`#at-${place}`);
    await look(place);
    await p.keyboard.press("Escape");
    await p.waitForFunction(() => !view);
  }
  for (const { finding_id: id, steps, rule_id, button } of p.state.report.problems) {
    await p.evaluate((x) => go("problem", { id: x }), id);
    await look(rule_id);
    for (let i = 0; i < steps.length; i += 1) {
      await p.evaluate(([x, n]) => { pages = []; go("guide", { id: x, i: n }); }, [id, i]);
      await look(`${rule_id}, step ${i + 1}`);
      assert(steps[i].picture, `no drawing: ${steps[i].en}`);
      assert.equal(await p.getAttribute(".stage use", "href"), `#do-${steps[i].picture}`);
      assert(await p.evaluate((x) => document.querySelector(x)?.localName === "symbol", `#do-${steps[i].picture}`), steps[i].picture);
    }
  }
  await p.evaluate(() => { goHome(); draw(); });
  if (await p.evaluate(() => { const v = problems()[0]?.verdict; return Boolean(v && v.message); })) {
    await p.evaluate(() => go("message", { id: problems()[0].finding_id }));
    await look("message");
    await p.evaluate(() => { goHome(); draw(); });
  }
  await p.evaluate(() => showSheet({ name: "goal" }));
  await look("goal");
  await p.evaluate(() => { goHome(); draw(); });
  await p.key("share");
  await look("share");
  await p.key("nav-devices");
  await look("devices");
  await p.locator(".windows button:not(.text)").last().click({ timeout: 1000 }).then(() => look("device")).catch(() => {});
  await p.evaluate(() => { goHome(); tab = "more"; draw(); });
  await look("more");
  await p.key("history");
  assert(await look("history") > 0);
  await p.evaluate(() => { goHome(); tab = "more"; draw(); });
  await p.key("router");
  await look("router check");
  await p.evaluate(() => { goHome(); draw(); });
  assert.deepEqual([...new Set(wrong)], []);
}

const TESTS = {
  async "first start in Arabic: nothing in between but the check"() {
    const p = await open(phone({ stage_ms: 300 }), { welcomed: false, calm: false, slow: 400 });
    assert.equal(await p.getAttribute("html", "dir"), "rtl");
    await p.key("ar");
    await p.says("شبكتك، مرسومة بالضوء");
    await p.evaluate(() => { window.titles = []; new MutationObserver(() => { const h = document.querySelector("#panel h1"); if (h && !welcoming() && h.textContent !== window.titles.at(-1)) { window.titles.push(h.textContent); } }).observe(document.querySelector("#panel"), { childList: true, subtree: true }); });
    await p.key("big-main");
    await p.says(FINE);
    const titles = await p.evaluate(() => window.titles);
    // From the tap until the engine's first word: something happens, and nothing is claimed yet. Then every step of the check,
    // one after the other, and the result.
    assert.deepEqual(titles, ["لحظة من فضلك…", "نبدأ من هاتفك", "نبحث من حولك", "نستمع إلى الواي فاي", "نخرج إلى الإنترنت", "نسأل الراوتر", "نجمع كل شيء", FINE]);
    return p;
  },
  async "take me there: solved, and it's in the history without an undo"() {
    const p = await checked(STORIES["airplane mode"][0]), from = p.engine.events.length;
    await p.key("big-main");
    await p.says("إطفاء وضع الطيران");
    await p.click("dialog .big");
    await p.says("دورك الآن");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    assert.deepEqual(p.engine.calls, [["open", "airplane"]]);
    p.engine.away(phone({}));
    await p.says("تم حل المشكلة");
    await p.engine.done(from);
    await sleep(100);
    await p.key("big-main");
    await p.says(FINE);
    await p.key("nav-more");
    await p.key("history");
    assert.match(await p.innerText("#page"), /فتح وضع الطيران\s+تم، ولم تعد المشكلة موجودة\./);
    assert.equal(await p.locator('[data-k^="second-undo"]').count(), 0);
    return p;
  },
  async "take me there: solved, and then the next problem"() {
    const p = await checked(STORIES["airplane mode"][0]), from = p.engine.events.length;
    await p.key("big-main");
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    p.engine.away(phone(ALONE));
    await p.engine.done(from);
    await p.waitForSelector("text=المشكلة التالية");
    await p.key("big-main");
    await p.says("الهاتف غير متصل بأي شبكة");
    return p;
  },
  async "take me there: solved, but the check after it is stopped"() {
    const p = await checked(STORIES["airplane mode"][0]);
    await p.evaluate(() => { window.titles = []; new MutationObserver(() => window.titles.push(document.querySelector("#panel h1")?.textContent)).observe(document.querySelector("#panel"), { childList: true, subtree: true }); });
    await p.key("big-main");
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    const from = p.engine.events.length;
    p.engine.away(phone({ stage_ms: 1000 }));
    await p.engine.until((e) => e.type === "visited", from);
    await p.engine.until((e) => e.type === "check" && e.stage === "wifi", from);
    p.engine.write({ do: "stop" });
    const state = await p.engine.done(from);
    assert.deepEqual([state.report.outdated, state.report.facts.connection], [true, "none"]);
    await p.says("تم حل المشكلة");
    await p.key("big-main");
    await p.says("هاتفك يقول إن الإنترنت يعمل");
    await p.waitForSelector("text=ربما تغير شيء منذ آخر فحص");
    const titles = await p.evaluate(() => window.titles), solved = titles.findIndex((t) => t?.includes("تم حل المشكلة"));
    assert(solved > 0 && !titles.slice(solved).some((t) => t?.includes("وضع الطيران")), titles.join(" > "));
    await p.key("big-check");
    await p.says(FINE);
    return p;
  },
  async "take me there: from the steps, without asking twice"() {
    const p = await checked(STORIES["airplane mode"][0]);
    await p.key("text-ماذا يعني هذا؟");
    await p.click("#page .second");
    await p.click('[data-k="second-there"]');
    await p.engine.until((e) => e.waiting);
    await p.says("دورك الآن");
    assert.deepEqual([p.engine.calls, await p.locator("dialog[open]").count()], [[["open", "airplane"]], 0]);
    await sleep(100);
    p.engine.away();
    await p.says("لم تُحل بعد");
    const panel = await p.panel();
    assert.equal(panel.split("لم تُحل").length, 2, panel);
    await p.key("big-main");
    await p.says("اضغط المفتاح");
    assert.equal(await p.locator('[data-k="second-there"]').count(), 1);
    // The next time from the front it asks as usual.
    await p.evaluate(() => { goHome(); draw(); });
    await p.key("text-إغلاق");
    await p.key("big-main");
    await p.says("إطفاء وضع الطيران");
    return p;
  },
  async "the Wi-Fi's band is written as people know it"() {
    const facts = phone({ location: "granted", wifi: { ssid: "MyHome", frequency: 2437 }, networks: around }), p = await checked(facts);
    const found = p.state.report.problems.find((x) => x.rule_id === "wifi_channel_recommendation");
    assert(found && [found.title.en, found.title.ar].every((x) => x.includes("2.4 GHz")), JSON.stringify(found));
    return p;
  },
  async "take me there: not solved, refused, or no"() {
    const p = await checked(STORIES["Wi-Fi off"][0]);
    await p.key("big-main");
    await p.says("تشغيل الواي فاي");
    const from = p.engine.events.length;
    await p.click("dialog .second");
    await p.engine.done(from);
    await p.says("الواي فاي مطفأ");
    await p.key("big-main");
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    p.engine.away();
    await p.says("لم تُحل بعد");
    p.engine.write({ facts: { ...p.engine.facts, refuses: "open" } });
    await p.click("#panel .second"); // Try again.
    await p.click("dialog .big");
    await p.says("لم يحل ذلك المشكلة");
    await p.key("big-main");
    await p.waitForSelector("text=الخطوة 1 من 2");
    return p;
  },
  async "stopped in the middle, then again"() {
    const p = await open(phone({ validated: false, stage_ms: 400 }, DOWN));
    for (const report of [null, "object"]) {
      const from = p.engine.events.length;
      await p.click('[data-k$="-check"]');
      await sleep(600);
      await p.click("#panel .second");
      const state = await p.engine.until((e) => e.type === "state" && !e.busy, from);
      assert.equal(state.report === null, report === null);
      await p.waitForSelector('[data-k$="-check"]:enabled');
      if (!report) {
        await p.key("big-check");
        await p.engine.done(from);
        await p.says(LINE);
      }
    }
    await p.says(LINE);
    return p;
  },
  async "the app is killed in the settings"() {
    const old = await checked(STORIES["airplane mode"][0]);
    await old.key("big-main");
    await old.click("dialog .big");
    await old.engine.until((e) => e.waiting);
    await sleep(100);
    await old.end();
    const p = await open(phone({}), { folder: old.engine.folder });
    await p.waitForSelector("text=أهلاً بعودتك");
    await p.says("هاتفك يقول إن الإنترنت يعمل"); // Not the airplane mode of before.
    await p.key("big-check");
    await p.says("عاد الإنترنت يعمل");
    assert(!(await p.panel()).includes("أهلاً بعودتك"));
    return p;
  },
  async "the app is killed in a check, and the settings stay"() {
    const old = await open(phone({ validated: false, stage_ms: 500 }, DOWN));
    await old.key("nav-more");
    await old.click('[data-k$="-tree"]');
    await old.click('[data-k$="-en"]');
    await old.engine.until((e) => e.type === "state" && e.settings.lang === "en" && e.settings.look === "tree");
    await old.key("nav-home");
    await old.key("big-check");
    await sleep(700);
    await old.end();
    const p = await open(STORIES["the line is down"][0], { folder: old.engine.folder });
    assert.deepEqual(await p.evaluate(() => [layout(), document.documentElement.dir]), ["tree", "ltr"]);
    await p.key("big-check");
    await p.says("No internet reaches your router");
    await p.key("share");
    await p.key("big-main");
    await p.key("text-Save as a file");
    await sleep(300);
    const [share, save] = p.engine.calls;
    assert(share[0] === "share" && share[1].includes("No internet reaches your router") && share[1].includes("- The router answers.") && save[0] === "save" && save[1].includes("<html lang=\"en\""));
    return p;
  },
  async "the router check is shared, with nothing of the network in it"() {
    const p = await checked(phone({ location: "granted", wifi: { ssid: LONG } }, { upnp_gateway: { external_ip: "5.62.1.9", notes: [] } }));
    await p.key("nav-more");
    await p.key("router");
    await p.says("الراوتر عندك: Tenda AC10");
    await p.key("big-main");
    await sleep(300);
    const [what, text] = p.engine.calls.at(-1);
    assert.deepEqual([what, text], ["share", await p.textContent("#page .letter")]);
    assert.match(text, /^Router check\nBrand: Tenda\nModel: AC10\n[^]*App: Network App [\d.]+$/);
    assert(!text.includes(LONG) && !text.includes("5.62") && !text.includes("192.168"), text);
    // On mobile data there's no router to tell about.
    p.engine.write({ facts: phone(MOBILE) });
    const from = p.engine.events.length;
    p.engine.write({ do: "check" });
    await p.engine.done(from);
    await p.says("لم يُفحص أي راوتر بعد");
    const calls = p.engine.calls.length;
    p.engine.write({ do: "share_router_check" });
    await p.engine.until((e) => e.type === "error", from);
    assert.equal(p.engine.calls.length, calls);
    return p;
  },
  async "damaged results, then a new start"() {
    const old = await checked(STORIES["the line is down"][0]);
    await old.end();
    writeFileSync(`${old.engine.folder}/network_cache.db`, "garbage".repeat(2000));
    const p = await open(STORIES["the line is down"][0], { folder: old.engine.folder });
    await p.waitForSelector("text=كانت النتائج المحفوظة تالفة");
    assert(!(await p.panel()).includes("/"), "no folder that nobody can open");
    await p.key("big-check");
    await p.says(LINE);
    assert.equal(await p.locator("#panel .note").count(), 0);
    return p;
  },
  async "the page is made anew in a check, a question and a visit"() {
    const p = await open(phone({ ...ALONE, wifi_on: false, stage_ms: 500 }));
    await p.key("big-check");
    await sleep(700);
    await p.reload();
    await p.waitForFunction(() => document.querySelector("#tiles").classList.contains("counting"));
    await p.engine.done();
    await p.says("الواي فاي مطفأ");
    await p.key("big-main");
    await p.says("تشغيل الواي فاي");
    await p.reload();
    await p.says("تشغيل الواي فاي");
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await p.reload();
    await p.says("دورك الآن");
    p.engine.away(phone({}));
    await p.says("تم حل المشكلة");
    return p;
  },
  async "on another network the old result isn't told as today's"() {
    const p = await checked(STORIES["the line is down"][0]);
    p.engine.away(phone(MOBILE));
    await p.says("هاتفك يقول إن الإنترنت يعمل");
    assert.equal(await p.locator("#at-break:visible, [data-k=big-ways]").count(), 0);
    assert.notEqual(await p.getAttribute("#at-company", "data-value"), "bad");
    p.engine.away(p.engine.facts);
    await p.says(LINE);
    return p;
  },
  async "at home, and the router is off: both questions, and the name of the Wi-Fi"() {
    const p = await checked(phone({ ...SEEN, wifi: { ssid: "MyHome" }, networks: around }));
    p.engine.away(phone({ ...MOBILE, ...SIM, ...SEEN, networks: NEAR }));
    await p.says("هاتفك يقول إن الإنترنت يعمل");
    await p.click('[data-k$="-check"]');
    await p.key("goal-home");
    await p.says("شبكة الواي فاي عندك غير ظاهرة");
    assert((await p.panel()).includes("MyHome"));
    await p.key("answer-at_home-yes");
    await p.says("الراوتر أو الواي فاي فيه مطفأ على الأغلب");
    assert.deepEqual(await marks(p), ["good", "bad", "unknown", "unknown"]);
    await p.key("text-تغيير إجابتي");
    await p.says("شبكة الواي فاي عندك غير ظاهرة");
    await p.key("answer-at_home-other");
    await p.waitForSelector("text=هل شبكة بيتك موجودة في قائمة الهاتف؟");
    await p.key("answer-home_seen-no");
    await p.says("شبكة الواي فاي عندك غير ظاهرة"); // "Other" didn't say whether the person is at home.
    assert(!(await p.panel()).includes("MyHome"));
    await p.key("answer-at_home-yes");
    await p.says("الراوتر أو الواي فاي فيه مطفأ على الأغلب");
    return p;
  },
  async "the app may not look around: two questions, and only a guess"() {
    const p = await checked(phone({ ...MOBILE, ...SIM, look: "no_permission" }), { goal: "home" });
    await p.waitForSelector("text=هل شبكة بيتك موجودة في قائمة الهاتف؟");
    await p.key("answer-home_seen-no");
    await p.waitForSelector("text=هل أنت في البيت الآن؟");
    await p.key("answer-at_home-yes");
    await p.says("ربما الراوتر مطفأ");
    assert.equal(await p.textContent(".blame"), "ليس مؤكداً بعد");
    assert.equal(await p.locator("#stops [data-value=bad], .stop[data-value=bad]").count(), 0);
    return p;
  },
  async "not at home: nothing is blamed"() {
    const p = await checked(phone({ ...MOBILE, ...SIM, look: "no_permission" }), { goal: "home" });
    await p.key("answer-home_seen-no");
    await p.key("answer-at_home-no");
    await p.says("لا يمكن فحص إنترنت البيت إلا من البيت");
    assert.equal(await p.locator(".stop[data-value=bad]").count(), 0);
    return p;
  },
  async "the home Wi-Fi is in sight: joined, and then the whole check of it"() {
    const p = await checked(phone({ ...SEEN, wifi: { ssid: "MyHome" }, networks: around }));
    p.engine.away(phone({ ...MOBILE, ...SIM, ...SEEN, networks: around }));
    await p.says("هاتفك يقول إن الإنترنت يعمل");
    await p.click('[data-k$="-check"]');
    await p.key("goal-home");
    await p.says("توجد هنا شبكة استخدمتها من قبل");
    assert.equal(await p.textContent(".blame"), "على الأغلب: هذا الهاتف");
    await p.key("big-main");
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    const from = p.engine.events.length;
    p.engine.away(phone({ validated: false }, DOWN, SILENT, WAITED));
    const state = await p.engine.done(from);
    assert.equal(state.report.problems[0].verdict.card, "router_frozen", "a short look doesn't wait for the router, so it was a whole check");
    assert(p.engine.events.slice(from).some((e) => e.type === "check" && e.stage === "starting"));
    await p.waitForSelector("text=المشكلة التالية");
    await p.key("big-main");
    await p.says("الراوتر متوقف عن الاستجابة على الأغلب");
    return p;
  },
  async "the internet company: from the address, asked once, and in the message"() {
    const home = phone({}, { nat_type: { public_ip: "37.236.5.6" } }), p = await checked(home);
    assert.equal(await p.innerText('#panel [data-k="company"]').then((x) => x.replace(/\s+/g, " ")), "ايرثلنك هل هذه شركتك؟");
    await p.key("company");
    await p.says("هل هذه شركتك؟");
    let from = p.engine.events.length;
    await p.key("big-company-yes");
    await p.engine.until((e) => e.type === "state" && e.isp.from === "person", from);
    await p.waitForFunction(() => !document.querySelector('#panel [data-k="company"]'));
    // The internet goes, and with it the address.
    from = p.engine.events.length;
    p.engine.away(phone({ validated: false }, DOWN));
    await sleep(300);
    await p.key("big-check");
    await p.engine.until((e) => e.type === "check", from);
    await p.engine.done(from);
    await p.key("answer-light-fine");
    await p.says(COMPANY);
    const greeting = () => p.textContent(".letter").then((x) => x.replace(/[\u2068\u2069]/g, "").split("،")[0]);
    await p.key("second-message");
    assert.equal(await greeting(), "مرحباً ايرثلنك");
    // Another one, typed, while the message is open.
    await p.key("company");
    await p.fill('[data-k="company-name"]', "شبكة الحي");
    await p.key("company-save");
    await p.waitForFunction(() => document.querySelector(".letter").textContent.includes("شبكة الحي"));
    assert.equal(await greeting(), "مرحباً شبكة الحي");
    assert.equal(p.engine.events.filter((e) => e.type === "error").length, 0);
    return p;
  },
  async "the light on the fibre box: every answer, the picture, and the message"() {
    const p = await checked(STORIES["the line is down"][0]);
    assert.deepEqual(await marks(p), ["good", "good", "unclear", "unknown"], "nobody is blamed yet");
    await p.key("answer-light-red");
    await p.says("خط الفايبر بلا إشارة");
    assert.deepEqual(await marks(p), ["good", "good", "unclear", "unknown"], "the line, not the company");
    await p.key("second-message");
    await p.says("رسالة إلى الشركة");
    await p.key("big-main");
    await sleep(200);
    const [what, text] = p.engine.calls.at(-1);
    assert(what === "share" && text.includes("ضوء LOS أحمر") && !text.includes("192.168"), text);
    await p.evaluate(() => { goHome(); draw(); });
    await p.key("text-تغيير إجابتي");
    await p.says(LINE);
    await p.key("answer-light-fine");
    await p.says(COMPANY);
    assert.deepEqual(await marks(p), ["good", "good", "bad", "unknown"]);
    await p.key("text-تغيير إجابتي");
    await p.says(LINE);
    await p.key("answer-light-none");
    await p.says("الخط أو شركة الإنترنت");
    assert.equal(await p.textContent(".blame"), "ليس مؤكداً بعد");
    return p;
  },
  async "nothing is connected to the router, and the light isn't red"() {
    const p = await checked(STORIES["the router says that nothing is connected"][0]);
    await p.key("answer-light-fine");
    await p.says("السلك بين الراوتر وجهاز الفايبر غير موصول جيداً على الأغلب");
    assert.deepEqual(await marks(p), ["good", "good", "unclear", "unknown"]);
    return p;
  },
  async "restart the router: with its password, and the next time without typing"() {
    const p = await readyToRestart(stuck()), vault = `${p.engine.folder}/credentials.vault`;
    await p.key("big-main");
    await restart(p, SECRET);
    await p.waitForSelector(`text=${OPEN}`);
    await p.says("تم حل المشكلة");
    await p.waitForSelector("text=أُعيد تشغيل الراوتر وعاد الإنترنت");
    assert.deepEqual([p.engine.router, existsSync(vault)], [["login admin", "restart"], true]);
    assert.deepEqual(p.engine.calls, [["awake", "on"], ["awake", "off"]]);
    await p.key("big-main");
    await p.says(FINE);
    await p.key("nav-more");
    await p.key("history");
    assert.match(await p.innerText("#page"), /إعادة تشغيل الراوتر/);
    await unseen(p);

    await p.evaluate(() => { goHome(); draw(); });
    p.engine.write({ facts: stuck() });
    let from = p.engine.events.length;
    p.engine.write({ do: "check" });
    await p.engine.done(from);
    await p.says(LINE);
    await p.key("second-restart"); // Before any answer about the light.
    await p.says("هل تريد إعادة تشغيل الراوتر الآن؟");
    assert.equal(await p.locator("dialog input").count(), 0);
    from = p.engine.events.length;
    await restart(p);
    await p.engine.until((e) => e.type === "visited" && e.status === "fixed", from);
    assert.deepEqual(p.engine.router, ["login admin", "restart", "login admin", "look", "login admin", "restart"]); // In between the app looked by itself.
    await p.engine.done(from);
    await unseen(p);
    // The short check after it still knows the router, so its password can be deleted right away.
    await p.evaluate(() => { goHome(); tab = "more"; draw(); });
    await p.key("router");
    await p.waitForSelector("text=يستطيع التطبيق إعادة تشغيل هذا الراوتر");
    await p.key("second-forget");
    await p.engine.until((e) => e.type === "state" && e.router_check && !e.router_check.saved, from);
    assert(!existsSync(vault));
    return p;
  },
  async "restart the router: one that doesn't say which one it is, on an old phone"() {
    const nameless = { router: { ...ROUTER.router, id: null } }, facts = merge(stuck({}, true, nameless), { api: 30, wifi: { open: null } });
    const p = await readyToRestart(facts), vault = `${p.engine.folder}/credentials.vault`;
    await p.key("big-main");
    await restart(p, SECRET, async () => {
      assert.equal(await p.locator('[data-k="router-remember"]').count(), 0);
      await p.waitForSelector("dialog >> text=افعل ذلك فقط على شبكة واي فاي لها كلمة مرور");
    });
    await p.says("تم حل المشكلة");
    assert.deepEqual([p.engine.router, existsSync(vault)], [["login admin", "restart"], false]);
    await unseen(p);
    return p;
  },
  async "restart the router: a wrong password, then the right one, not remembered"() {
    const p = await readyToRestart(stuck({}, true, { router: { brand: "TP-Link", model: "TL-WR840N", family: "tplink_gdpr", kind: "pkcs1", supported: true, id: ROUTER.router.id } }));
    await p.key("big-main");
    await restart(p, "falsch");
    await p.waitForSelector("text=لم يقبل الراوتر كلمة المرور");
    assert.deepEqual([p.engine.router, existsSync(`${p.engine.folder}/credentials.vault`)], [["login admin"], false]);
    await p.locator("#panel button", { hasText: "مرة أخرى" }).first().click();
    await restart(p, SECRET, async () => {
      await p.click("dialog summary");
      await p.fill('[data-k="router-name"]', "boss");
      await p.uncheck('[data-k="router-remember"]');
    });
    await p.says("تم حل المشكلة");
    assert.deepEqual([p.engine.router, existsSync(`${p.engine.folder}/credentials.vault`)], [["login admin", "login boss", "restart"], false]);
    await unseen(p);
    return p;
  },
  async "next: the line is cut"() {
    const cut = phone(NOTHING, DOWN), p = await begins(cut);
    await sees(p, "No internet reaches your router", RED, LIGHT);
    await p.key("answer-light-red");
    await sees(p, "The fibre line has no signal", null, STEPS);
    await checksAgain(p);
    await sees(p, "The fibre line has no signal", END, LETTER);
    assert((await p.panel()).includes("Call your internet company now"));
    await p.key("big-message");
    await p.says("Message for the company");
    assert.match(await p.textContent("#page .letter"), /LOS light is red[^]*Please check my line/);
    await p.evaluate(() => { goHome(); draw(); });
    await checksAgain(p, FIXED);
    await p.says("It works again");
    return p;
  },
  async "next: the router is frozen"() {
    const p = await begins(phone(NOTHING, DOWN, SILENT, WAITED));
    await sees(p, "The router is probably frozen", null, STEPS);
    await checksAgain(p); // The person unplugged it.
    await sees(p, "The router is probably frozen", END, LETTER);
    await p.key("big-message");
    await p.key("big-main");
    await sleep(200);
    const [what, text] = p.engine.calls.at(-1);
    assert(what === "share" && /my home internet isn't working[^]*The router answers nothing at all/.test(text), text);
    await p.evaluate(() => { goHome(); draw(); });
    await checksAgain(p, FIXED);
    await p.says("It works again");
    return p;
  },
  async "trouble: everything works, but the person knows better"() {
    const p = await begins(phone(ACCESS));
    await p.says("Everything works");
    for (const [answer, title] of TROUBLES) {
      await p.key("second-trouble");
      await p.waitForSelector("dialog .answers");
      assert.equal(await p.locator("dialog .answers button").count(), 6);
      await p.key(`answer-trouble-${answer}`);
      await p.says(title);
      await everyWord(p, "en");
      await sleep(1600);
      await checksAgain(p);
      await p.waitForSelector('#panel [data-k="second-trouble"]'); // What the person said was about the last check.
    }
    assert.equal(p.engine.events.filter((e) => e.type === "error").length, 0);
    return p;
  },
  async "next: the subscription isn't paid"() {
    const pay = phone({ ...NOTHING, captive: true }, DOWN, { captive_portal: { portal_detected: true, status_code: 302, error: null } }, UPNP("Up", "Connected", "100.64.3.2")), p = await begins(pay);
    await sees(p, "This network wants you to sign in first", "Open Wi-Fi settings", "Open Wi-Fi settings");
    await visits(p);
    await sees(p, "This network wants you to sign in first", "The problem is probably at your internet company?", AGAIN);
    assert((await p.innerText(".next")).includes("Your router is connected to the company"), "it said so");
    assert((await p.innerText('[data-k="news"]')).length > 10, "it says that the visit didn't help");
    await checksAgain(p);
    await sees(p, "This network wants you to sign in first", END, "Send this result to someone");
    assert((await p.panel()).includes("If this Wi-Fi is yours, call your internet company."));
    await checksAgain(p, FIXED);
    await p.says("It works again");
    return p;
  },
  async "next: in Arabic, another answer, and the app is closed in between"() {
    const next = (x) => x.evaluate(() => { const n = document.querySelector("#panel .next"); return n && [n.dataset.next, getComputedStyle(n).direction, n.innerText.replaceAll("\u2060", "")]; });
    const facts = phone(NOTHING, DOWN), old = await checked(facts);
    await old.key("answer-light-red");
    await old.says("خط الفايبر بلا إشارة");
    assert.equal(await next(old), null);
    const from = old.engine.events.length;
    old.engine.write({ do: "check" });
    old.state = await old.engine.done(from);
    await old.waitForSelector('[data-next="end"]');
    await everyWord(old, "ar");
    assert.match((await next(old))[2], /لم يبقَ شيء نجربه هنا[^]*اتصل الآن بشركة الإنترنت/);
    await old.end();
    // Opened again: it still stands there. The person looks at the light once more.
    const p = await open(facts, { folder: old.engine.folder });
    await p.waitForSelector('[data-next="end"]');
    await p.key("text-تغيير إجابتي");
    await p.waitForSelector('#panel [data-k="next"]');
    assert.deepEqual([await next(p), await p.locator("#panel .answers").count()], [null, 1], "what was said before is gone");
    await p.key("answer-light-none");
    await p.says("الخط أو شركة الإنترنت");
    await sleep(1600); // Two taps in a row count as one.
    await p.key("answer-others-unknown");
    await p.waitForSelector("#panel .next");
    for (const words of [/ربما:[^]*السلك/, /ربما:[^]*شركة الإنترنت/, /لم يبقَ شيء نجربه هنا/]) {
      p.state = await p.evaluate(() => state);
      if (!await p.locator("#panel .next").count()) { await p.key("big-ways"); }
      const [, way, text] = await next(p);
      assert.equal(way, "rtl");
      assert.match(text, words);
      if (await p.locator('[data-k="close"]').count()) { await p.keyboard.press("Escape"); }
      await everyWord(p, "ar");
      const from = p.engine.events.length;
      p.engine.write({ do: "check" });
      await p.engine.done(from);
      await sleep(100);
    }
    return p;
  },
  async "next: the internet company is down"() {
    const p = await begins(merge(stuck({}, false), ACCESS));
    await sees(p, "No internet reaches your router", RED, LIGHT);
    await p.key("answer-light-fine");
    await sees(p, "The problem is probably at your internet company", null, NEARBY);
    const from = p.engine.events.length;
    await p.key("second-restart");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.key("router-remember"); // With a saved password the app would look inside by itself at the next check, and have more to try.
    await p.click("dialog .big");
    await p.engine.until((e) => e.type === "visited" && e.status === "no-help", from);
    await p.engine.done(from);
    await p.key("answer-others-unknown");
    await sees(p, "The problem is probably at your internet company", "The wire between the router and the fibre box is probably loose?", AGAIN);
    const wire = await p.innerText(".next");
    assert(!wire.includes("Unplug"), "that was just done");
    assert(wire.includes("only a guess") && !wire.includes("The router says"), "it never said that");
    await checksAgain(p);
    await sees(p, "The problem is probably at your internet company", END, LETTER);
    await checksAgain(p);
    await sees(p, "The problem is probably at your internet company", END, LETTER);
    assert.deepEqual(p.engine.router, ["login admin", "restart"]);
    return p;
  },
  async "next: the phone isn't on the home Wi-Fi"() {
    const p = await begins(phone({ ...SEEN, wifi: { ssid: "MyHome" }, networks: around }));
    const out = phone({ ...MOBILE, ...SIM, ...SEEN, networks: around });
    p.engine.away(out);
    await p.says("Your phone says the internet works");
    await p.click('[data-k$="-check"]');
    await p.key("goal-home");
    await sees(p, "A Wi-Fi you used before is in sight", null, "It says wrong password / It tries and gives up / It joins and drops");
    await visits(p, out);
    await sees(p, "A Wi-Fi you used before is in sight", null, "It says wrong password / It tries and gives up / It joins and drops");
    await p.click('#panel .big:not([data-k="big-ways"])'); // Try again.
    await p.click("dialog .big");
    await sleep(300);
    p.engine.away(phone({ ...SEEN, wifi: { ssid: "MyHome" }, networks: around }));
    await p.says("Solved!");
    p.state = await p.engine.done(p.engine.events.length - 1);
    await p.key("big-main");
    await p.says("Everything works");
    return p;
  },
  async "next: a VPN, and the line behind it"() {
    const p = await begins(phone({ ...NOTHING, vpn: true }, DOWN));
    await sees(p, "A VPN is on, and nothing gets through", "Open VPN settings", "Open VPN settings");
    await visits(p);
    await sees(p, "Not solved yet", null, STEPS);
    await p.key("text-Close");
    await sees(p, "A VPN is on, and nothing gets through", null, "Open VPN settings");
    await visits(p, phone(NOTHING, DOWN));
    await p.waitForSelector("text=Next problem");
    await p.key("big-main");
    await sees(p, "No internet reaches your router", RED, LIGHT);
    await p.key("answer-light-none"); // The check after a visit was only a quick one.
    await sees(p, "The line or the internet company", OTHERS, NEARBY);
    await sleep(1600);
    await p.key("answer-others-unknown");
    await sees(p, "The line or the internet company", "Check everything once more", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", "The wire between the router and the fibre box is probably loose?", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", "The problem is probably at your internet company?", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", END, LETTER);
    return p;
  },
  async "next: the hotspot of another phone"() {
    const p = await begins(phone({ ...NOTHING, metered: true }, DOWN));
    await sees(p, "This Wi-Fi seems to come from another phone", null, STEPS);
    await checksAgain(p);
    await sees(p, "This Wi-Fi seems to come from another phone", END, "Send this result to someone");
    assert((await p.panel()).includes("Ask whoever owns the other phone"));
    await checksAgain(p, phone({ ...ACCESS, metered: true }));
    await p.says("It works again");
    return p;
  },
  async "next: the sign-in page of a cafe"() {
    const cafe = phone({ validated: false, captive: true, location: "granted", wifi: { ssid: "Cafe", open: true } }, DOWN, { captive_portal: { portal_detected: true, status_code: 302, error: null } }), p = await begins(cafe);
    await sees(p, "This network wants you to sign in first", "Open Wi-Fi settings", "Open Wi-Fi settings");
    await visits(p);
    await sees(p, "Not solved yet", null, STEPS);
    await p.key("text-Close");
    await checksAgain(p);
    await sees(p, "This network wants you to sign in first", END, "Send this result to someone");
    assert((await p.panel()).includes("ask the people it belongs to"));
    assert.equal(await p.locator('[data-k="second-visit"]:enabled').count(), 1, "signing in is still possible");
    await p.key("second-visit");
    await p.click("dialog .big");
    await sleep(300);
    p.engine.away(phone({ location: "granted", wifi: { ssid: "Cafe", open: true } }));
    await p.says("Solved!");
    return p;
  },
  async "next: the mobile data is used up"() {
    const p = await begins(phone({ ...MOBILE, ...SIM, validated: false }, DOWN), "mobile");
    await sees(p, "Mobile data gets nothing through", null, NEARBY);
    await p.key("answer-others-unknown");
    await sees(p, "Mobile data gets nothing through", null, STEPS);
    await checksAgain(p);
    await sees(p, "Mobile data gets nothing through", END, LETTER);
    assert((await p.panel()).includes("Call your mobile company now"));
    await p.key("big-message");
    assert.match(await p.textContent("#page .letter"), /the mobile data on my phone isn't working/);
    await p.evaluate(() => { goHome(); draw(); });
    await checksAgain(p, phone({ ...MOBILE, ...SIM }));
    await p.says("It works again");
    return p;
  },
  async "next: after a restart that took long"() {
    const p = await begins(merge(stuck({ states: ["silent"] }), ACCESS));
    await sees(p, "No internet reaches your router", RED, LIGHT);
    await p.key("second-restart");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.key("router-remember"); // With a saved password the app would look inside by itself at the next check, and have more to try.
    await p.click("dialog .big");
    await p.waitForSelector("text=The router is restarting");
    p.engine.write({ facts: { ...phone(ALONE), router_plays: { states: ["silent"] } } });
    await p.engine.until((e) => e.type === "visited" && e.status === "unconfirmed");
    await p.engine.done(p.engine.events.length - 1).catch(() => {});
    await sleep(500);
    p.steps = []; // The router was off since then, so the light is looked at again.
    await checksAgain(p, merge(stuck({}, false), { ...ACCESS, network: "10" }));
    await sees(p, "No internet reaches your router", RED, LIGHT);
    await p.key("answer-light-none");
    await sees(p, "The line or the internet company", null, NEARBY);
    await sleep(1600);
    await p.key("answer-others-unknown");
    await sees(p, "The line or the internet company", "The router has only just started?", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", "The wire between the router and the fibre box is probably loose?", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", "The problem is probably at your internet company?", AGAIN);
    await checksAgain(p);
    await sees(p, "The line or the internet company", END, LETTER);
    return p;
  },
  async "helping: the case is shown first, and sent letter for letter after a yes"() {
    const server = await ourServer(), p = await theDayAfter(server);
    const { newest, newest_raw: raw, ask } = await help(p), seen = await p.innerText("dialog");
    assert(ask && newest.length === 10);
    for (const { label, value } of newest) {
      for (const line of [label.ar, ...value.ar.split("\n")]) { assert(seen.includes(line), line); }
    }
    assert(!OTHER.ar.test(seen), seen);
    await p.key("fold-raw-newest");
    assert.equal(await p.textContent("dialog .technical"), raw);
    assert.equal(server.got.length, 0, "nothing before the yes");
    await p.key("second-help-yes");
    await p.waitForFunction(() => state.help.share === true);
    await worksAgain(p, server, 24);
    assert.deepEqual(server.got, [raw], "what was shown is what was sent");
    assert(!/أم علي|192\.168|0123456789abcdef/.test(server.got.join()) && raw.includes('"solved_by":"paid"') && raw.includes("company_light"));
    await p.key("nav-more");
    await p.key("help");
    await p.waitForSelector("text=عدد ما أُرسل حتى الآن: 1");
    assert(!OTHER.ar.test(await p.innerText("#page")));
    return p;
  },
  async "helping: no means that nothing is ever sent"() {
    const server = await ourServer(), p = await theDayAfter(server);
    await p.key("second-help-no");
    await p.waitForFunction(() => state.help.share === false);
    const { newest, waiting, ask } = await help(p);
    assert.deepEqual([newest, waiting, ask], [null, [], false], "and the case is gone");
    await worksAgain(p, server, 24);
    assert.deepEqual([server.got, server.asked], [[], ["/v1/cards?have=7"]]);
    return p;
  },
  async "helping: each answer, and one case taken out again"() {
    const server = await ourServer(), words = ["restart", "phone_restart", "cable", "power", "company", "paid", "settings", "router_changed", "itself", "other", "not_yet"];
    const p = await theDayAfter(server);
    await p.key("second-help-yes");
    await p.waitForFunction(() => state.help.share === true);
    let at = 30;
    for (const word of words) {
      const from = p.engine.events.length;
      p.engine.write({ facts: phone({ ...FIBRE[0], ...hour(at) }, DOWN, ROUTER) });
      p.engine.write({ do: "check" });
      await p.engine.done(from);
      p.engine.write({ facts: phone({ ...FIBRE[0], ...hour(at + 21) }, DOWN, ROUTER) });
      const later = p.engine.events.length;
      p.engine.write({ do: "show" });
      await p.engine.until((e) => e.type === "state" && e.help.question, later);
      await sleep(1600); // The page takes no second tap for a moment.
      await p.key(`helped-${word}`);
      await p.waitForFunction(() => state.help.question === null);
      const { solved_by, result } = JSON.parse((await help(p)).waiting[0].raw);
      assert.deepEqual([solved_by, result], word === "not_yet" ? [null, "unsolved"] : [word, "solved"]);
      at += 30;
    }
    await p.key("nav-more");
    await p.key("help");
    await p.waitForSelector("[data-case]");
    const all = (await help(p)).waiting;
    assert.equal(all.length, words.length + 1);
    await p.key(`second-drop-${all[0].id}`);
    await p.waitForFunction((n) => document.querySelectorAll("[data-case]").length === n - 1, all.length);
    assert(!(await help(p)).waiting.some((c) => c.id === all[0].id));
    assert.equal(server.got.length, 0, "the last check found no internet");
    return p;
  },
  async "an app without a server says nothing about one"() {
    const p = await checked(phone({ ...FIBRE[0], ...hour(0) }, DOWN, ROUTER));
    p.engine.write({ do: "share", yes: true });
    await p.engine.until((e) => e.type === "error");
    assert.equal(p.state.help, null);
    await p.key("nav-more");
    assert(!/التطبيق على التعلم|خادمنا/.test(await p.innerText("#page")));
    return p;
  },
  async "restart the router: no help, then the light, and not a third time today"() {
    const p = await checked(stuck({}, false));
    for (const time of [1, 2]) {
      await p.key("second-restart");
      const from = p.engine.events.length;
      await restart(p, time === 1 && SECRET);
      await p.engine.until((e) => e.type === "visited" && e.status === "no-help", from);
      await p.engine.done(from);
      await p.says(LINE);
      await p.waitForSelector("text=لكن الإنترنت لم يعد");
      assert.equal(await p.locator('[data-k="second-restart"]').count(), 0, "that was just done");
      const again = p.engine.events.length;
      if (time === 1) {
        await p.key("answer-light-fine");
        await p.says(COMPANY);
        assert(!(await p.panel()).includes("افصل"), "nor by hand");
        p.engine.write({ do: "check" });
        await p.engine.done(again);
        await p.waitForSelector('[data-k="second-restart"]:enabled');
      } else {
        p.engine.write({ do: "check" });
        await p.engine.done(again);
        await p.waitForSelector("text=طلب التطبيق من الراوتر إعادة التشغيل مرتين اليوم");
        assert.equal(await p.locator('[data-k="second-restart"]').count(), 0);
      }
    }
    assert.equal(p.engine.router.filter((x) => x === "restart").length, 2);
    return p;
  },
  async "restart the router: the app is closed while it's off, and opened again"() {
    const old = await readyToRestart(stuck({ states: ["silent"] }));
    await old.key("big-main");
    await restart(old, SECRET);
    await old.waitForSelector(`text=${OPEN}`);
    await old.end();
    assert.deepEqual(old.engine.router, ["login admin", "restart"]);
    const p = await open(stuck({ states: [...Array(25).fill("silent"), "back"] }), { folder: old.engine.folder });
    await p.waitForSelector(`text=${OPEN}`);
    assert.equal(await p.locator('[data-k="big-check"]:enabled').count(), 0);
    await p.says("تم حل المشكلة");
    assert.deepEqual([p.engine.router, p.engine.events.filter((e) => e.type === "visited").length], [[], 1], "never a second restart");
    await unseen(p);
    return p;
  },
  async "a wrong address: the app says what it will do, and then taps in the settings itself"() {
    const wrong = (hand) => merge(STORIES["address from another network"][0], { hand }), p = await checked(wrong({ on: false, end: "" }));
    let from = p.engine.events.length;
    const sheet = async () => { await p.says("اجعل الراوتر يعطي العنوان تلقائياً"); return p.textContent("dialog"); };
    await p.key("big-main"); // Not allowed yet: what it's for, and how to switch it on.
    const first = await sheet();
    for (const words of ["خدمة إمكانية الوصول", "إعداد محظور", "أوافق، لنشغّلها"]) { assert(first.includes(words), words); }
    await p.click("dialog .big");
    await p.engine.until((e) => e.waiting);
    await sleep(100);
    assert.deepEqual(p.engine.calls, [["open", "address"]]);
    p.engine.away(wrong({ on: true, end: "left" })); // Switched on, and then back too early.
    await p.engine.done(from);
    assert.equal(p.engine.events.filter((e) => e.type === "visited").at(-1).status, "not-yet");
    await sleep(100);
    from = p.engine.events.length;
    await p.says("لم تُحل بعد");
    await p.key("second-حاول مرة أخرى");
    const second = await sheet();
    assert(second.includes("لا تلمس الشاشة") && !second.includes("إعداد محظور"), "the second time it only says what it does");
    await p.click("dialog .big");
    while (!p.engine.events.slice(from).some((e) => e.waiting)) { await sleep(50); }
    await sleep(100);
    p.engine.away(merge(phone({}), { hand: { on: true, end: "done" } }));
    await p.says("تم حل المشكلة");
    return p;
  },
  async "restart the router: the phone joins another Wi-Fi, and then its own again"() {
    const other = { network: "9", link: { gateway: "10.0.0.1", address: "10.0.0.7" } }, p = await readyToRestart(stuck({ states: ["silent"], then: other }));
    await p.key("big-main");
    await restart(p, SECRET);
    await p.waitForSelector("text=يبدو أن الهاتف خرج من شبكتك");
    await p.key("big-wifi");
    await sleep(100);
    assert.deepEqual(p.engine.calls.slice(1), [["open", "wifi_panel"]]);
    p.engine.away(merge(stuck({ states: ["back"] }), { network: "10" }));
    await p.says("تم حل المشكلة");
    assert.deepEqual(p.engine.router, ["login admin", "restart"]);
    return p;
  },
  async "restart the router: the phone stays on another Wi-Fi, so nothing is called solved"() {
    const p = await readyToRestart(stuck({ states: ["silent"], then: { network: "9", validated: true, link: { gateway: "10.0.0.1" }, found: GOOD.found } }));
    await p.key("big-main");
    await restart(p, SECRET);
    const end = await p.engine.until((e) => e.type === "visited");
    assert.deepEqual([end.status, end.text.ar.includes("الهاتف ليس على شبكة ذلك الراوتر")], ["unconfirmed", true]);
    await p.waitForSelector("text=الهاتف ليس على شبكة ذلك الراوتر");
    return p;
  },
  async "restart the router: another Wi-Fi before the password is sent"() {
    const p = await readyToRestart(stuck());
    await p.key("big-main");
    await p.says("هل تريد إعادة تشغيل الراوتر الآن؟");
    p.engine.write({ facts: merge(stuck(), { network: "9" }) });
    await restart(p, SECRET);
    await p.waitForSelector("text=غيّر الهاتف شبكته");
    assert.deepEqual([p.engine.router, existsSync(`${p.engine.folder}/credentials.vault`)], [[], false]);
    // The old result would only stop again, so a new check comes first.
    assert.equal(await p.locator('#panel [data-k="second-retry"]').count(), 0);
    await p.key("big-check");
    await p.says(LINE);
    await p.waitForSelector('[data-k="second-restart"]:enabled');
    await p.key("second-restart");
    await restart(p, SECRET);
    await p.says("تم حل المشكلة");
    assert.deepEqual(p.engine.router, ["login admin", "restart"]);
    return p;
  },
  async "restart the router: the internet company's router ignores it"() {
    const p = await readyToRestart(stuck({ states: ["back"] }, false));
    await p.key("big-main");
    await restart(p, SECRET);
    const end = await p.engine.until((e) => e.type === "visited");
    assert.deepEqual([end.status, end.text.en.includes("didn't restart")], ["failed", true]);
    await p.says("لم يحل ذلك المشكلة");
    await p.key("big-guide");
    await p.says("افصل الراوتر عن الكهرباء");
    await p.evaluate(() => { goHome(); outcome = null; draw(); });
    assert.equal(await p.locator('#panel [data-k="second-restart"]').count(), 0, "not the same button again");
    return p;
  },
  async "restart the router: it's slow, and comes back after the app gave up"() {
    const p = await readyToRestart(stuck({ states: ["silent"] }));
    await p.key("big-main");
    await restart(p, SECRET);
    await p.waitForSelector(`text=${OPEN}`);
    // While it starts the Wi-Fi is gone too.
    p.engine.write({ facts: { ...phone(ALONE), router_plays: { states: ["silent"] } } });
    const end = await p.engine.until((e) => e.type === "visited");
    assert.equal(end.status, "unconfirmed");
    const from = p.engine.events.length;
    p.engine.write({ facts: merge(stuck(), { network: "10" }) });
    await sleep(500);
    p.engine.write({ do: "check" });
    await p.engine.done(from);
    await p.says(LINE);
    const panel = await p.panel();
    assert.equal(await p.locator('[data-k="second-restart"]').count(), 0, "it was just restarted");
    assert(!panel.includes("افصل"), panel);
    return p;
  },
  async "auto fix: the router is restarted, with its password, and that solved it"() {
    const p = await offered(stuck()), from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.click("dialog .big");
    await p.says(RUNS);
    await p.waitForSelector('[data-step="do:restart_router"][data-state="now"]');
    await p.says("تم حل المشكلة");
    await p.engine.done(from);
    await p.waitForSelector("text=أُعيد تشغيل الراوتر وعاد الإنترنت");
    assert.deepEqual([p.engine.router, runs(p, from).at(-1).end.kind, runs(p, from).at(-1).end.by_step], [IN_RUN, "solved", "do:restart_router"]);
    assert.deepEqual([p.engine.calls[0], p.engine.calls.at(-1)], [["awake", "on"], ["awake", "off"]]);
    await unseen(p);
    await p.key("big-main");
    await p.says(FINE);
    return p;
  },
  async "auto fix: nothing helps, and then the person looks at the wires before calling"() {
    const p = await offered(stuck({ told: null }, false)), from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.click("dialog .big");
    await p.says(RUNS);
    await ends(p, from, "only_you");
    const last = runs(p, from).at(-1);
    assert.deepEqual(last.steps.map((s) => [s.id, s.state]), [["look:router", "no"], ["ai", "no"]]);
    assert.equal(last.steps[0].said.en, "The app doesn't know this router well enough for that.");
    assert(last.steps[1].picked.some((s) => s.id === "wait:line" && s.state === "no"), JSON.stringify(last.steps[1].picked));
    assert.equal(p.engine.router.filter((x) => x === "restart").length, 1);
    await p.waitForSelector("text=الخطوة التالية عليك");
    await p.key("fold-run");
    await p.waitForSelector("#panel [data-step]");
    assert(!(await p.panel()).includes("تم حل"));
    assert(await p.locator('#panel [data-k$="-message"]').count(), "the message for the company is there");
    await unseen(p);
    return p;
  },
  async "auto fix: the router says inside that its cable is out, so it's left alone"() {
    const p = await runs_with_password(stuck({ told: { line: "down", why: "cable_out" } }));
    await p.waitForSelector("text=أي DNS يستخدم");
    await p.click("dialog .big");
    await ends(p, p.from, "only_you");
    assert.deepEqual([p.engine.router, runs(p, p.from).at(-1).steps.map((s) => [s.id, s.state])], [["login admin", "look"], [["look:router", "yes"], ["ai", "skipped"]]]);
    await p.key("fold-run");
    await p.waitForSelector('#panel [data-step="look:router"][data-state="yes"]');
    await unseen(p);
    return p;
  },
  async "auto fix: the company refuses the router, so the app asks about the subscription"() {
    const p = await runs_with_password(stuck({ told: { line: "down", kind: "pppoe", why: "login_refused" } }));
    await p.click("dialog .big");
    await ends(p, p.from, "only_you");
    assert.deepEqual(p.engine.router, ["login admin", "look"]);
    assert.deepEqual(await marks(p), ["good", "good", "bad", "unknown"]);
    // "Is your subscription still running?" comes first, then the message.
    await p.key("answer-paid-yes");
    await p.waitForSelector('#panel [data-k$="-message"]');
    await unseen(p);
    return p;
  },
  async "auto fix: the router connects again, and that's enough"() {
    const its = { router: { ...ROUTER.router, brand: "TP-Link", family: "tplink_rpm" } };
    const p = await runs_with_password(stuck({ line_then: { validated: true, found: merge(GOOD.found, its) } }, false, its));
    await p.click("dialog .big");
    await ends(p, p.from, "solved");
    await p.says("تم حل المشكلة");
    assert.deepEqual(p.engine.router, ["login admin", "look", "login admin", "line"]);
    await unseen(p);
    return p;
  },
  async "auto fix: another DNS in the router, and the earlier one again from the history"() {
    const facts = phone({ validated: false, router_plays: { password: SECRET, told: { line: "up", dns: ["10.9.9.9"] }, states: ["back", "silent", "silent", "back"], then: { validated: true, found: merge(GOOD.found, ROUTER) } } }, no_names(false), ROUTER);
    const p = await runs_with_password(facts);
    await p.click("dialog .big");
    await ends(p, p.from, "solved");
    await p.says("تم حل المشكلة");
    assert.deepEqual(p.engine.router, ["login admin", "look", "login admin", "dns"]);
    await p.key("big-main");
    await p.key("nav-more");
    await p.key("history");
    const from = p.engine.events.length;
    await p.click('[data-k^="second-undo"]');
    await p.says("هل تريد إعادة DNS السابق في الراوتر؟");
    await p.click("dialog .big");
    await p.engine.done(from);
    await p.waitForSelector("text=عاد DNS السابق إلى الراوتر");
    assert.deepEqual(p.engine.router.slice(4), ["login admin", "dns_back"]);
    await unseen(p);
    return p;
  },
  async "auto fix: without the restart, and the line comes back while the app watches"() {
    const p = await offered(stuck()), from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.key("second-without");
    await p.waitForSelector('[data-step="wait:line"][data-state="now"]');
    p.engine.write({ facts: phone({ validated: false }, ROUTER) }); // The internet is back, and Android notices it a moment later.
    await sleep(700);
    p.engine.write({ facts: phone({}, ROUTER) });
    await ends(p, from, "solved");
    await p.says("تم حل المشكلة");
    await p.waitForSelector("text=عاد الإنترنت من نفسه");
    assert.deepEqual([p.engine.router, runs(p, from).at(-1).steps[0].state], [[], "skipped"]);
    await unseen(p); // Also a password that was typed and then not used.
    return p;
  },
  async "auto fix: a router that the app can't restart has one question and no password"() {
    const p = await offered(phone({ validated: false }, DOWN)), from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    assert.equal(await p.locator('dialog input, [data-k="second-without"]').count(), 0);
    await p.click("dialog .second");
    await p.engine.done(from);
    await p.waitForSelector('[data-k="big-ways"]:enabled');
    assert.equal(runs(p, from).length, 0, "no means that nothing starts");
    const again = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.click("dialog .big");
    await ends(p, again, "only_you");
    assert.equal(p.engine.router.length, 0);
    return p;
  },
  async "auto fix: stopped while it watches, and while the router restarts"() {
    let p = await offered(stuck()), from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.key("second-without");
    await p.waitForSelector('[data-step="wait:line"][data-state="now"]');
    await p.key("second-run-stop");
    await ends(p, from, "stopped");
    await p.waitForSelector("text=أوقفت الإصلاح التلقائي");
    assert.deepEqual([p.wrong, p.engine.router], [[], []]);
    await p.end();
    p = await offered(stuck({ states: ["silent"] }));
    from = p.engine.events.length;
    await p.key("big-auto");
    await p.says("هل تريد بدء الإصلاح التلقائي؟");
    await p.fill('[data-k="router-password"]', SECRET);
    await p.click("dialog .big");
    for (const end = Date.now() + 20000; !p.engine.router.includes("restart") && Date.now() < end; await sleep(20));
    await p.key("second-run-stop");
    await ends(p, from, "stopped");
    await p.waitForSelector("text=قد يكون الراوتر ما زال يعيد التشغيل");
    assert.deepEqual(p.engine.router, IN_RUN);
    await unseen(p);
    return p;
  },
  async "auto fix: the app is killed in it, and goes on when it's opened again"() {
    const old = await offered(stuck({ states: ["silent"] }));
    await old.key("big-auto");
    await old.says("هل تريد بدء الإصلاح التلقائي؟");
    await old.fill('[data-k="router-password"]', SECRET);
    await old.click("dialog .big");
    for (const end = Date.now() + 20000; !old.engine.router.includes("restart") && Date.now() < end; await sleep(20));
    await sleep(300);
    await old.end();
    const p = await open(stuck({ states: [...Array(25).fill("silent"), "back"] }), { folder: old.engine.folder });
    await p.says(RUNS);
    await ends(p, 0, "solved");
    await p.says("تم حل المشكلة");
    assert.deepEqual([old.engine.router, p.engine.router], [IN_RUN, []], "never a second restart");
    await unseen(p);
    return p;
  },
  async "a model: comes by itself after a check, loaded with breaks, and then it picks the steps of an auto fix"() {
    const { folder, asked } = await withModel(2), p = await checked(phone(STRONG), { folder });
    await p.says(FINE);
    await p.key("nav-more");
    await p.key("ai");
    await p.waitForSelector("text=تم التحميل بنجاح");
    assert.deepEqual([asked.map(([, from]) => from).slice(0, 3), p.engine.thinks.length], [[0, 100_000, 200_000], 2]);
    await p.key("ai-terms");
    await p.waitForSelector("text=TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION");
    await p.end();

    // Another day, the same phone: a fault. The rule would check everything first.
    const q = await checked(merge(stuck({}, false), STRONG), { folder });
    await q.key("answer-light-fine");
    await q.waitForSelector('[data-k="big-ways"]:enabled');
    const from = q.engine.events.length;
    await q.key("big-auto");
    await q.says("هل تريد بدء الإصلاح التلقائي؟");
    await q.fill('[data-k="router-password"]', SECRET);
    await q.click("dialog .big");
    const { run } = await q.engine.until((e) => e.type === "run" && e.run.end, from);
    await q.engine.done(from);
    assert.deepEqual([run.by, run.steps[1].text.en, run.steps[1].picked.map((s) => s.id).slice(0, 2)], ["test-1", "AI fix", ["wait:line", "do:restart_router"]]);
    assert(q.engine.thinks.length > 0 && q.engine.thinks.every((text) => text.startsWith("TASK ") && !/192\.168|[\u0600-\u06ff]/.test(text)), JSON.stringify(q.engine.thinks));
    await q.key("fold-run");
    await q.waitForSelector("text=إصلاح بالذكاء الاصطناعي");
    return q;
  },
  async "a model that crashes: the auto fix goes on by the rule, and nobody notices"() {
    const { folder } = await withModel(), p = await checked(phone(STRONG), { folder });
    await p.key("nav-more");
    await p.key("ai");
    await p.waitForSelector("text=تم التحميل بنجاح");
    await p.end();
    const q = await checked(merge(stuck({}, false), { ...STRONG, thinks: null }), { folder });
    await q.key("answer-light-fine");
    await q.waitForSelector('[data-k="big-ways"]:enabled');
    const from = q.engine.events.length;
    await q.key("big-auto");
    await q.says("هل تريد بدء الإصلاح التلقائي؟");
    await q.fill('[data-k="router-password"]', SECRET);
    await q.click("dialog .big");
    const { run } = await q.engine.until((e) => e.type === "run" && e.run.end, from);
    await q.engine.done(from);
    assert.deepEqual([run.by, run.steps[1].text.en, run.steps[1].picked.map((s) => s.id).slice(0, 2)], ["rules-2", "Smart fix", ["do:restart_router", "check:full"]]);
    assert(!q.engine.events.slice(from).some((e) => e.type === "error"));
    return q;
  },
  async "a phone that can't have a model says nothing about one"() {
    for (const facts of [{}, { strength: { ...STRONG.strength, library: null } }, { strength: { ...STRONG.strength, ram_mb: 1500 } }]) {
      const { folder } = await withModel(), p = await checked(phone(facts), { folder });
      await p.key("nav-more");
      assert.equal(await p.locator('[data-k="ai"]').count(), 0);
      assert(!(await p.innerText("#page")).includes(AI));
      await p.end();
    }
    const p = await checked(phone(STRONG)); // The app's own list has none for customers yet.
    assert.equal(await p.evaluate(() => state.ai), null);
    return p;
  },
  async "auto fix: isn't offered where the app can't do anything"() {
    for (const name of ["airplane mode", "sign-in page", "the phone keeps the app offline", "address from another network", "too far from a silent router", "Private DNS is broken", "the hotspot of another phone", "healthy"]) {
      const p = await checked(STORIES[name][0]);
      assert.equal(await p.locator('[data-k="big-ways"]').count(), 0, name);
      assert.deepEqual(p.wrong, []);
      await p.end();
    }
    return checked(STORIES.healthy[0]);
  },
  async "a router that isn't answering yet isn't marked as broken"() {
    const p = await checked(phone({ validated: false }, DOWN, SILENT));
    await p.says("الراوتر لا يستجيب بعد");
    assert.deepEqual(await marks(p), ["good", "unclear", "unknown", "unknown"]);
    assert(await p.locator("#router .lights.off").count() === 0);
    return p;
  },
};
/** What the four signs in the picture say. */
async function marks(p) { return p.evaluate(() => ["phone", "router", "company", "internet"].map((id) => document.getElementById(`at-${id}`).dataset.value)); }
for (const [name, [facts, title, place, what]] of Object.entries(STORIES)) {
  TESTS[`${name}: one message, the right picture, every word`] = async () => {
    const p = await checked(facts), seen = await p.innerText("#panel h1"), sub = await p.locator("#panel h1 + h2").allInnerTexts();
    assert(seen.replaceAll("\u2060", "").includes(title), seen);
    assert.deepEqual([sub.length, sub.every((s) => s.includes(what))], [what ? 1 : 0, true], sub.join());
    const mark = await p.evaluate(() => (broken() && faultOf(way()) || ""));
    assert.equal(mark, place);
    const bigs = await p.locator('#panel .big:not([data-k="big-ways"])').count(), answers = await p.locator("#panel .answers button").count();
    assert(answers ? answers > 1 && bigs <= 1 : bigs === 1 || !bigs && await p.locator('[data-k="big-ways"]').count() === 1, "one thing to do, or one question");
    if (title === FINE) {
      assert.equal(await p.locator("#panel .note, #stops .bad").count(), 0, "calm");
    }
    await everyWord(p, "ar");
    p.engine.write({ do: "settings", lang: "en" });
    await p.waitForFunction(() => document.documentElement.lang === "en");
    await everyWord(p, "en");
    return p;
  };
}
for (const lang of ["ar", "en"]) {
  TESTS[`crowded, with letters of 200%, ${lang}`] = async () => {
    const p = await checked(STORIES.crowded[0], { lang, size: [320, 640], font: 32 });
    await everyWord(p, lang);
    return p;
  };
}

let failed = 0;
const only = process.env.ONLY || process.argv[3] || "";
const waiting = Object.entries(TESTS).filter(([name]) => only.split("|").some((part) => name.includes(part)));
await Promise.all(Array.from({ length: 8 }, async () => {
  for (let next = waiting.shift(); next; next = waiting.shift()) {
    const [name, run] = next;
    try {
      const p = await run();
      assert.deepEqual(p.wrong, []);
      await p.end();
      rmSync(p.engine.folder, { recursive: true, force: true });
      console.log(`ok    ${name}`);
    } catch (e) {
      failed += 1;
      console.log(`FAIL  ${name}\n      ${String(e.message).slice(0, 900)}`);
    }
  }
}));
await browser.close();
await Promise.all([...running].map(async (e) => { await e.kill(); rmSync(e.folder, { recursive: true, force: true }); }));
console.log(failed ? `${failed} failed` : "all passed");
process.exit(failed ? 1 : 0);
