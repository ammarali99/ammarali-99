"use strict";
/* A pretend engine for trying and testing the page. Never shipped.
   It must be loaded before the page's own script. window.DEMO chooses what it plays:
   { scenario, lang, welcomed, speed (1 = like real life, 20 = fast), checked (start with a finished check), after ("fixed", "not-yet", ...) } */
(() => {
  const T = (en, ar) => ({ en, ar });
  const iso = (s) => `\u2068${s}\u2069`;
  const options = { scenario: "good", lang: "en", welcomed: true, speed: 1, checked: false, after: null, ...window.DEMO };
  const wait = (ms) => new Promise((done) => setTimeout(done, ms / options.speed));
  const restart = T("Unplug the router for 30 seconds, plug it back in, and wait 2 minutes.", "افصل الراوتر عن الكهرباء لمدة 30 ثانية، ثم أعد تشغيله وانتظر دقيقتين.");
  const back = T("Come back to this app.", "عُد إلى هذا التطبيق.");
  const visit = (en, ar) => ({ kind: "visit", label: T(en, ar) });
  const wifiSettings = visit("Open Wi-Fi settings", "افتح إعدادات الواي فاي");

  const PROBLEMS = {
    airplane: { rule_id: "wifi_radio_software_off", severity: "critical", button: visit("Open airplane mode", "افتح وضع الطيران"),
      title: T("Airplane mode is on", "وضع الطيران مفعّل"), meaning: T("Your phone has switched off every connection, so nothing can reach the internet.", "أوقف هاتفك كل الاتصالات، لذلك لا يصل أي شيء إلى الإنترنت."),
      steps: [T("Tap the switch next to Airplane mode, so that it's off.", "اضغط المفتاح بجانب وضع الطيران حتى ينطفئ."), back] },
    nowifi: { rule_id: "wifi_radio_software_off", severity: "critical", button: wifiSettings, title: T("Wi-Fi is switched off", "الواي فاي مطفأ"),
      meaning: T("Wi-Fi is turned off on this phone, so it can't join your home network.", "الواي فاي مطفأ في هذا الهاتف، لذلك لا يمكنه الاتصال بشبكة بيتك."),
      steps: [T("Tap the switch next to Wi-Fi.", "اضغط المفتاح بجانب الواي فاي."), T("Tap the name of your network.", "اضغط اسم شبكتك."), back] },
    provider: { rule_id: "internet_unreachable", severity: "critical", button: null, title: T("There is no internet", "لا يوجد إنترنت"),
      meaning: T("Your router works, but it has no internet. The cause is most likely the line or your internet provider.", "الراوتر يعمل، لكن لا يصله إنترنت. السبب غالباً في الخط أو عند شركة الإنترنت."),
      steps: [T("Look at the router or fibre box: a red light, or a dark PON or Internet light, means the line is down.", "انظر إلى الراوتر أو جهاز الفايبر: الضوء الأحمر، أو انطفاء ضوء PON أو Internet، يعني أن الخط مقطوع."), restart,
        T("If it's still down, call your internet provider and say that the router works but has no internet.", "إذا بقي مقطوعاً، اتصل بشركة الإنترنت وأخبرهم أن الراوتر يعمل لكن بدون إنترنت.")] },
    dns: { rule_id: "dns_not_resolving", severity: "critical", button: visit("Open private DNS settings", "افتح إعدادات DNS الخاص"), title: T("Websites can't be found by name", "لا يمكن العثور على المواقع بأسمائها"),
      meaning: T("The internet itself works, but the service that turns names into addresses (DNS) doesn't answer. It looks as if the internet is down.", "الإنترنت نفسه يعمل، لكن خدمة تحويل الأسماء إلى عناوين (DNS) لا تستجيب، فيبدو وكأن الإنترنت مقطوع."),
      steps: [T("Tap Private DNS and choose Automatic.", "اضغط DNS الخاص واختر تلقائي."), back, restart] },
    portal: { rule_id: "captive_portal", severity: "warning", button: visit("Open the sign-in page", "افتح صفحة تسجيل الدخول"), title: T("This network wants you to sign in first", "هذه الشبكة تطلب تسجيل الدخول أولاً"),
      meaning: T("The network shows a sign-in page before it lets you online. That's common in hotels, cafes, and with some internet providers.", "تعرض الشبكة صفحة تسجيل دخول قبل السماح بالإنترنت. هذا شائع في الفنادق والمقاهي وعند بعض شركات الإنترنت."),
      steps: [T("Fill in the page that opens, or tap Accept.", "املأ الصفحة التي تفتح، أو اضغط موافق."), back] },
    weak: { rule_id: "wifi_weak_signal", severity: "warning", button: null, title: T("The Wi-Fi signal is weak", "إشارة الواي فاي ضعيفة"),
      meaning: T("The signal is barely stronger than the noise around it, so the connection is slow or drops.", "الإشارة أقوى بقليل فقط من التشويش حولها، لذلك يكون الاتصال بطيئاً أو ينقطع."),
      steps: [T("Move closer to the router, or place the router higher and in the open.", "اقترب من الراوتر، أو ضعه في مكان أعلى ومكشوف.")] },
    slow: { rule_id: "gateway_high_latency", severity: "warning", button: null, title: T("The router answers slowly", "الراوتر يستجيب ببطء"),
      meaning: T("Messages to your own router take longer than normal. The router may be busy, or the Wi-Fi signal weak.", "الرسائل إلى الراوتر تستغرق وقتاً أطول من الطبيعي. قد يكون الراوتر مشغولاً أو إشارة الواي فاي ضعيفة."),
      steps: [T("Move closer to the router, or use a cable.", "اقترب من الراوتر أو استخدم كيبلاً."), restart] },
    wps: { rule_id: "wps_enabled", severity: "warning", button: null, router_page: true, title: T("Your Wi-Fi has WPS turned on", "ميزة WPS مفعّلة في شبكتك"),
      meaning: T("WPS is an easy way to join your Wi-Fi, but also an easy way for a stranger to break in.", "WPS طريقة سهلة للاتصال بشبكتك، لكنها تسهّل أيضاً على الغرباء اختراقها."),
      steps: [T("In the router's Wi-Fi settings, turn WPS off.", "من إعدادات الواي فاي في الراوتر، أطفئ WPS.")] },
    channel: { rule_id: "wifi_channel_recommendation", severity: "info", button: null, router_page: true, title: T(`Best Wi-Fi channel for ${iso("2.4GHz")}: ${iso("6")}`, `أفضل قناة واي فاي لتردد ${iso("2.4GHz")}: ${iso("6")}`),
      meaning: T("This channel is the least crowded near you. Only worth changing if your Wi-Fi is slow.", "هذه القناة هي الأقل ازدحاماً حولك. لا داعي للتغيير إلا إذا كان الواي فاي بطيئاً."),
      steps: [T(`In the router's Wi-Fi settings, set the channel to ${iso("6")}.`, `من إعدادات الواي فاي في الراوتر، اختر القناة ${iso("6")}.`)] },
    repair: { rule_id: "wifi_power_saving_enabled", severity: "critical", button: { kind: "repair", label: T("Fix", "إصلاح") }, title: T("Wi-Fi power saving causes drops", "توفير طاقة الواي فاي يسبب انقطاعاً"),
      meaning: T("This phone puts its Wi-Fi to sleep to save power, and the connection suffers from it.", "يُدخل هذا الهاتف الواي فاي في وضع السكون لتوفير الطاقة، وهذا يؤثر على الاتصال."), steps: [T("Turn Wi-Fi power saving off in the phone's settings.", "أطفئ توفير طاقة الواي فاي من إعدادات الهاتف.")] },
  };
  const good = { phone: "good", link: "good", router: "good", internet: "good", websites: "good" };
  const home = { connection: "wifi", wifi: "Bayt Umm Ali", signal: 3, internet: true, airplane: false, vpn: false };
  const few = [
    { ip: "192.168.1.1", name: "Tenda AC10", vendor: "Tenda", ports: [80], kind: "router", router: true }, { ip: "192.168.1.5", name: null, vendor: null, ports: [], kind: "phone", this: true },
    { ip: "192.168.1.9", name: "Samsung TV", vendor: "Samsung", ports: [], kind: "tv" }, { ip: "192.168.1.12", name: null, vendor: null, ports: [], kind: null },
    { ip: "192.168.1.14", name: "HP LaserJet M15w", vendor: "HP", ports: [80], kind: "printer" }, { ip: "192.168.1.20", name: null, vendor: null, ports: [], kind: "camera" }, { ip: "192.168.1.31", name: "Ali-PC", vendor: null, ports: [], kind: "computer" },
  ];
  const nasty = ["<img src=x onerror=\"window.hacked=1\">", "</b><script>window.hacked=1</script>", "\u202Eexe.gnp.\u202Egpj", "A".repeat(400), "ز̴̧̛̛̛̛̤̤̤̤̤̤̤̤̤̤̤̤̤̤̤̤̤", "\u0000\u0007\n\n\nTV\u200b\u200b", "'; DROP TABLE devices;--", "javascript:alert(1)", "Free Wi-Fi: call +964 700 000 0000", "شاشة الصالة TV 55\"", "   ", "\u{1F4FA}\u{1F4FA}\u{1F4FA}", "{{7*7}}", "%s%s%n"];
  const many = [...few, ...nasty.map((name, i) => ({ ip: `192.168.1.${50 + i}`, name, vendor: name.slice(0, 60), ports: [], kind: [null, "tv", "phone", "speaker", "storage"][i % 5] })),
    ...Array.from({ length: 40 }, (_, i) => ({ ip: `192.168.1.${100 + i}`, name: i % 3 ? null : `Galaxy-A${i}`, vendor: null, ports: [], kind: i % 3 ? null : "phone" }))];

  /** What each story finds. `solved`: which problems a repair gets rid of. */
  const SCENARIOS = {
    good: { phone: home, path: good, problems: ["channel"] },
    slow: { phone: { ...home, signal: 1 }, path: { ...good, link: "weak" }, problems: ["weak", "slow", "channel"], mbps: 1.4 },
    provider: { phone: { ...home, internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["provider", "wps"] },
    dns: { phone: { ...home, internet: false }, path: { ...good, websites: "bad" }, internet: true, problems: ["dns", "channel"] },
    portal: { phone: { ...home, wifi: "Cafe Al-Mutanabbi", internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["portal"] },
    airplane: { phone: { ...home, connection: "none", wifi: null, signal: null, internet: false, airplane: true }, path: { phone: "bad", link: "unknown", router: "unknown", internet: "unknown", websites: "unknown" }, problems: ["airplane"], devices: [] },
    nowifi: { phone: { ...home, connection: "none", wifi: null, signal: null, internet: false }, path: { phone: "good", link: "bad", router: "unknown", internet: "unknown", websites: "unknown" }, problems: ["nowifi"], devices: [] },
    mobile: { phone: { ...home, connection: "mobile", wifi: null, signal: null }, path: { ...good, link: "good", router: "unknown" }, problems: [], devices: [] },
    many: { phone: { ...home, wifi: "<b>Free</b>\u202EiF-iW" }, path: good, problems: ["wps"], devices: many },
    cutoff: { phone: home, path: { ...good, link: "weak" }, problems: ["repair"], after: "crash" },
    error: { phone: home, path: good, problems: [], after: "error" },
  };
  const STATUS = {
    fixed: T("Done, and the problem is gone.", "تم، والمشكلة اختفت."), "not-yet": T("It isn't solved yet. You can try again or follow the steps.", "لم تُحل المشكلة بعد. يمكنك المحاولة مرة أخرى أو اتباع الخطوات."),
    "no-help": T("It didn't help, so everything was put back as it was.", "لم يفد ذلك، فتمت إعادة كل شيء كما كان."), "needs-yes": T("Nothing was changed, because you didn't agree.", "لم يتغير شيء لأنك لم توافق."),
    manual: T("The app can't do this one by itself. Nothing was changed. Follow the steps below.", "لا يستطيع البرنامج حل هذه المشكلة بنفسه. لم يتغير شيء. اتبع الخطوات أدناه."), undone: T("Undone. The earlier setting is back.", "تم التراجع، وعاد الإعداد السابق."),
    stopped: T("Stopped, because this repair was tried before and didn't last. Something else is causing the problem.", "تم الإيقاف، لأن هذا الإصلاح جُرّب من قبل ولم يدم. هناك سبب آخر للمشكلة."),
  };

  const story = SCENARIOS[options.scenario] || SCENARIOS.good;
  let busy = false, now = null, report = null, solvedAll = false, reply = null, phone = { ...story.phone, permissions: { nearby: "not_needed", wifi_name: "ask", ...(options.permissions || {}) } };
  const settings = { lang: options.lang, check_every_hours: 0, welcomed: options.welcomed }, sent = [], results = {};
  let changes = [{ kind: "fix", id: 1, when: "2026-12-28T17:20:00+00:00", what: T("Turn off Wi-Fi power saving", "إيقاف توفير طاقة الواي فاي"), result: STATUS.fixed, status: "fixed", can_undo: true, technical: "wifi_power_management: on -> off" }];

  const emit = (event) => window.receive(JSON.parse(JSON.stringify(event)));
  const makeReport = () => {
    const path = solvedAll ? good : story.path, list = story.problems.map((k) => ({ finding_id: `f-${k}`, fix_classification: "guided-fix", last_result: null, technical: `${PROBLEMS[k].rule_id}: evidence for ${k}`, ...PROBLEMS[k],
      can_fix: Boolean(PROBLEMS[k].button), solved: results[k] === "fixed", result: results[k] ? { status: results[k], text: STATUS[results[k]], technical: `A3: ${results[k]}` } : null }));
    const left = list.filter((p) => !p.solved && p.severity !== "info"), internet = path.internet === "good" || path.internet === "weak";
    const status = left.some((p) => p.severity === "critical") ? "problem" : left.length ? "attention" : "good";
    return { report_version: "0.2.0", scan_id: 1, scanned_at: "2026-12-30T11:20:00+00:00", status,
      headline: { good: T("Your network looks good", "شبكتك تعمل بشكل جيد"), attention: T("Your network needs some attention", "شبكتك تحتاج إلى بعض الانتباه"), problem: T("Your network has a problem", "توجد مشكلة في شبكتك") }[status],
      summary: internet ? T("The internet works. No open problems.", "الإنترنت يعمل. لا توجد مشاكل مفتوحة.") : T("There was no internet during this check.", "لم يكن هناك إنترنت أثناء هذا الفحص."), problems: list, changes: [],
      facts: { local_ip: "192.168.1.5", router: path.router === "good" ? "192.168.1.1" : null, internet, dns_working: path.websites === "good", devices: 7, wifi: phone.wifi, download_mbps: story.mbps || 14.2, connection: phone.connection, signal: phone.signal,
        wifi_band: "5 GHz", link_mbps: 390, path } };
  };
  const state = () => ({
    type: "state", busy, admin: true, windows: false, notice: options.notice || null, platform: "android", version: "0.1.0", features: { restore: false, logins: false, auto_check: false, save: true, share: true }, settings: { ...settings }, now,
    report, report_text: report ? Object.fromEntries(["en", "ar"].map((l) => [l, `${report.headline[l]}\n${report.summary[l]}\n\n${report.problems.map((p) => `${p.title[l]}\n${p.meaning[l]}\n${p.steps.map((s, i) => `${i + 1}. ${s[l]}`).join("\n")}`).join("\n\n")}\n\n${iso("192.168.1.1")}`])) : { en: "", ar: "" },
    map: report && { local_ip: "192.168.1.5", router: report.facts.router, internet: report.facts.internet, wifi: phone.wifi, second_router: false, devices: (story.devices || few).map((d) => ({ mac: null, router: false, this: false, ...d })) },
    checks: report ? [{ id: 1, at: report.scanned_at }] : [], history: report ? changes : [], logins: [],
  });
  const show = (event) => { now = event; emit(event); };
  const end = () => { busy = false; now = null; emit(state()); };

  async function check() {
    busy = true;
    for (const [stage, ms] of [["computer", 1500], ["devices", 5000], ["wifi", 3500], ["internet", 7000], ["router", 3000], ["rules", 1500]]) {
      show({ type: "check", stage });
      await wait(ms);
      if (story.after === "error" && stage === "internet") {
        emit({ type: "error", text: T("The check stopped before it was finished. Try again, or restart the app.", "توقف الفحص قبل أن يكتمل. حاول مرة أخرى أو أعد تشغيل البرنامج."), technical: "A1 stopped unexpectedly" });
        return end();
      }
    }
    report = makeReport();
    end();
  }
  const ask = (question) => new Promise((done) => { reply = done; show(question); });
  async function fix({ finding_id }) {
    const key = finding_id.slice(2), p = PROBLEMS[key];
    busy = true;
    show({ type: "repair", finding_id, text: T("Checking the problem...", "جارٍ التحقق من المشكلة...") });
    await wait(1200);
    const isVisit = p.button && p.button.kind === "visit";
    const yes = await ask(isVisit ? { type: "question", kind: "visit", undo: false, text: p.title.en.startsWith("Wi-Fi") ? T("Turn Wi-Fi on", "تشغيل الواي فاي") : p.button.label, steps: p.steps.slice(0, p.steps.findIndex((s) => s === back) + 1), yes: p.button.label }
      : { type: "question", kind: "change", undo: false, text: T("Turn off Wi-Fi power saving", "إيقاف توفير طاقة الواي فاي") });
    emit({ type: "question", text: null });
    let status = "needs-yes";
    if (yes) {
      show(isVisit ? { type: "repair", finding_id, waiting: true, text: T("Do the step in Settings, then come back here.", "قم بالخطوة في الإعدادات، ثم عُد إلى هنا.") } : { type: "repair", finding_id, text: T("Turn off Wi-Fi power saving...", "إيقاف توفير طاقة الواي فاي...") });
      await wait(3500);
      if (story.after === "crash") {
        emit({ type: "error", text: T("Something stopped unexpectedly. If it was a repair, open History to undo it.", "توقف شيء ما بشكل غير متوقع. إذا كان ذلك إصلاحاً، فافتح السجل للتراجع عنه."), technical: "the job crashed, see crash.log" });
        changes = [{ ...changes[0], id: 2, when: "2026-12-30T11:22:00+00:00", status: "started", result: T("Interrupted before it finished. You can undo it.", "انقطع قبل أن يكتمل. يمكنك التراجع عنه.") }, ...changes];
        return end();
      }
      show({ type: "repair", finding_id, text: T("Checking if it's solved...", "جارٍ التحقق من حل المشكلة...") });
      await wait(2200);
      status = options.after || "fixed";
      if (status === "fixed") {
        solvedAll = true;
        phone = { ...home, permissions: phone.permissions };
        emit({ type: "phone", ...phone });
      }
      if (isVisit) {
        emit({ type: "visited", finding_id, status, text: STATUS[status] });
        if (status === "fixed") { // The engine checks once more by itself.
          story.problems = story.problems.filter((x) => x !== key);
          await wait(300);
          return check();
        }
      }
    }
    results[key] = status;
    report = makeReport();
    end();
  }
  async function undo({ fix_id }) {
    busy = true;
    const yes = await ask({ type: "question", kind: "undo", undo: true, text: T("Put the earlier setting back. Wi-Fi power saving: on", "إعادة الإعداد السابق. توفير طاقة الواي فاي: مشغّل") });
    emit({ type: "question", text: null });
    await wait(700);
    if (yes) {
      changes = changes.map((c) => (c.id === fix_id ? { ...c, status: "undone", result: STATUS.undone, can_undo: false } : c));
    }
    end();
  }
  const COMMANDS = {
    show() { emit(state()); emit({ type: "phone", ...phone }); },
    check, fix, undo,
    answer({ yes }) { if (reply) { reply(yes); reply = null; } },
    settings(c) { for (const k of ["lang", "check_every_hours", "welcomed", "look"]) { if (k in c) { settings[k] = c[k]; } } emit(state()); },
    close_notice() { options.notice = null; emit(state()); },
    save_report() { emit({ type: "saved", path: "network-report-2026-12-30.html" }); },
    async ask_permission({ what }) { await wait(900); phone.permissions[what] = "granted"; emit({ type: "phone", ...phone }); },
    share_report() {}, open() {},
  };
  if (options.checked) {
    report = makeReport();
  }
  window.demoSent = sent;
  window.demoStory = Object.keys(SCENARIOS);
  window.ipc = { drawn(top, bottom, back) { window.demoShell = { top, bottom, back }; }, postMessage(text) {
    const command = JSON.parse(text);
    sent.push(command);
    setTimeout(() => {
      if (busy && ["check", "fix", "undo"].includes(command.do)) {
        emit({ type: "error", text: T("The app is still busy. Wait a moment.", "التطبيق ما زال مشغولاً. انتظر لحظة."), technical: "another job is running" });
        return emit(state());
      }
      const run = COMMANDS[command.do];
      return run ? run(command) : emit({ type: "error", text: T("Unknown command", "أمر غير معروف"), technical: text });
    }, 0);
  } };
})();
