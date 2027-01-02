"use strict";
/* A pretend engine for trying and testing the page. Never shipped.
   It must be loaded before the page's own script. window.DEMO chooses what it plays:
   { scenario, lang, welcomed, speed (1 = like real life, 20 = fast), checked (start with a finished check), after ("fixed", "not-yet", ...),
     router: { supported, saved, asks_name, can_remember, wifi_unknown, ... } (what the app knows about the router), blocked ("twice", "tries"), join (the phone leaves the Wi-Fi during a restart),
     help: { share: true | false | null, question: "is_it_back" | "what_helped" | null, newest: true, waiting: 1, sent: 2, library: 5, is_new: true, under: true } (helping others; without it the app has no server),
     ai: { state, why, have_mb, licence, metered: true, ends: "too_slow" } (a model that this phone can have; without it there's none) }
   With `by_hand`, "check" or "restart", every step of that lasts until the test calls window.demoNext(), however slow the computer is.
     isp: { address: "earthlink", said: { id } | { name } } (the internet company: what its address says, and the person)
     next: "own" | "card" | "do" | "ask" | "check" | "end" | "nobody" (what AI1 suggests under the verdict, in the words of A5; "own" is the verdict's own question or button)
   A restart of the router ends as `after` says, with one of the words in ENDS. The password that works is "geheim", any other is wrong. */
(() => {
  const T = (en, ar) => ({ en, ar });
  const iso = (s) => `\u2068${s}\u2069`;
  const options = { scenario: "good", lang: "en", welcomed: true, speed: 1, checked: false, after: null, ...window.DEMO };
  const wait = (ms) => new Promise((done) => setTimeout(done, ms / options.speed));
  const pass = (what, ms) => (options.by_hand === what ? new Promise((done) => { window.demoNext = done; }) : wait(ms));
  /** A step: its words, and the name of its drawing in data/drawings.svg. */
  const S = (picture, en, ar) => ({ en, ar, picture });
  const restart = [S("plug_out", "Unplug the router and wait 30 seconds.", "افصل الراوتر عن الكهرباء وانتظر 30 ثانية."), S("plug_in", "Plug it back in.", "أعد توصيله."), S("wait", "Wait 2 minutes until it has started.", "انتظر دقيقتين حتى يبدأ العمل.")];
  const visit = (en, ar) => ({ kind: "visit", label: T(en, ar) });
  const wifiSettings = visit("Open Wi-Fi settings", "افتح إعدادات الواي فاي");

  const PROBLEMS = {
    airplane: { rule_id: "wifi_radio_software_off", severity: "critical", button: visit("Open airplane mode", "افتح وضع الطيران"),
      title: T("Airplane mode is on", "وضع الطيران مفعّل"), meaning: T("Your phone has switched off every connection, so nothing can reach the internet.", "أوقف هاتفك كل الاتصالات، لذلك لا يصل أي شيء إلى الإنترنت."),
      steps: [S("airplane", "Tap the switch next to Airplane mode, so that it's off.", "اضغط المفتاح بجانب وضع الطيران حتى ينطفئ.")] },
    nowifi: { rule_id: "wifi_radio_software_off", severity: "critical", button: wifiSettings, title: T("Wi-Fi is switched off", "الواي فاي مطفأ"),
      meaning: T("Wi-Fi is turned off on this phone, so it can't join your network.", "الواي فاي مطفأ في هذا الهاتف، لذلك لا يمكنه الاتصال بشبكتك."),
      steps: [S("switch", "Tap the switch next to Wi-Fi.", "اضغط المفتاح بجانب الواي فاي."), S("wifi_list", "Tap the name of your network.", "اضغط اسم شبكتك.")] },
    provider: { rule_id: "internet_unreachable", severity: "critical", button: null, title: T("There is no internet", "لا يوجد إنترنت"),
      meaning: T("Your router works, but it has no internet. The cause is most likely the line or your internet provider.", "الراوتر يعمل، لكن لا يصله إنترنت. السبب غالباً في الخط أو عند شركة الإنترنت."),
      steps: [S("los_light", "Look at the router or fibre box: a red light, or a dark PON or Internet light, means the line is down.", "انظر إلى الراوتر أو جهاز الفايبر: الضوء الأحمر، أو انطفاء ضوء PON أو Internet، يعني أن الخط مقطوع."), ...restart,
        S("call", "If it's still down, call your internet provider and say that the router works but has no internet.", "إذا بقي مقطوعاً، اتصل بشركة الإنترنت وأخبرهم أن الراوتر يعمل لكن بدون إنترنت.")] },
    dns: { rule_id: "dns_not_resolving", severity: "critical", button: visit("Open private DNS settings", "افتح إعدادات DNS الخاص"), title: T("Websites can't be found by name", "لا يمكن العثور على المواقع بأسمائها"),
      meaning: T("The internet itself works, but the service that turns names into addresses (DNS) doesn't answer. It looks as if the internet is down.", "الإنترنت نفسه يعمل، لكن خدمة تحويل الأسماء إلى عناوين (DNS) لا تستجيب، فيبدو وكأن الإنترنت مقطوع."),
      steps: [S("switch", "Tap Private DNS and choose Automatic.", "اضغط DNS الخاص واختر تلقائي."), ...restart] },
    portal: { rule_id: "captive_portal", severity: "warning", button: visit("Open the sign-in page", "افتح صفحة تسجيل الدخول"), title: T("This network wants you to sign in first", "هذه الشبكة تطلب تسجيل الدخول أولاً"),
      meaning: T("The network shows a sign-in page before it lets you online. That's common in hotels, cafes, and with some internet providers.", "تعرض الشبكة صفحة تسجيل دخول قبل السماح بالإنترنت. هذا شائع في الفنادق والمقاهي وعند بعض شركات الإنترنت."),
      steps: [S("browser", "Fill in the page that opens, or tap Accept.", "املأ الصفحة التي تفتح، أو اضغط موافق.")] },
    weak: { rule_id: "wifi_weak_signal", severity: "warning", button: null, title: T("The Wi-Fi signal is weak", "إشارة الواي فاي ضعيفة"),
      meaning: T("The signal is barely stronger than the noise around it, so the connection is slow or drops.", "الإشارة أقوى بقليل فقط من التشويش حولها، لذلك يكون الاتصال بطيئاً أو ينقطع."),
      steps: [S("closer", "Move closer to the router, or place the router higher and in the open.", "اقترب من الراوتر، أو ضعه في مكان أعلى ومكشوف.")] },
    slow: { rule_id: "gateway_high_latency", severity: "warning", button: null, title: T("The router answers slowly", "الراوتر يستجيب ببطء"),
      meaning: T("Messages to your own router take longer than normal. The router may be busy, or the Wi-Fi signal weak.", "الرسائل إلى الراوتر تستغرق وقتاً أطول من الطبيعي. قد يكون الراوتر مشغولاً أو إشارة الواي فاي ضعيفة."),
      steps: [S("closer", "Move closer to the router.", "اقترب من الراوتر."), ...restart] },
    wps: { rule_id: "wps_enabled", severity: "warning", button: null, router_page: true, title: T("Your Wi-Fi has WPS turned on", "ميزة WPS مفعّلة في شبكتك"),
      meaning: T("WPS is an easy way to join your Wi-Fi, but also an easy way for a stranger to break in.", "WPS طريقة سهلة للاتصال بشبكتك، لكنها تسهّل أيضاً على الغرباء اختراقها."),
      steps: [S(null, "In the router's Wi-Fi settings, turn WPS off.", "من إعدادات الواي فاي في الراوتر، أطفئ WPS.")] },
    channel: { rule_id: "wifi_channel_recommendation", severity: "info", button: null, router_page: true, title: T(`Best Wi-Fi channel for ${iso("2.4GHz")}: ${iso("6")}`, `أفضل قناة واي فاي لتردد ${iso("2.4GHz")}: ${iso("6")}`),
      meaning: T("This channel is the least crowded near you. Only worth changing if your Wi-Fi is slow.", "هذه القناة هي الأقل ازدحاماً حولك. لا داعي للتغيير إلا إذا كان الواي فاي بطيئاً."),
      steps: [S(null, `In the router's Wi-Fi settings, set the channel to ${iso("6")}.`, `من إعدادات الواي فاي في الراوتر، اختر القناة ${iso("6")}.`)] },
    wps_button: { rule_id: "wps_enabled", severity: "info", button: { kind: "router", label: T("Switch WPS off", "أطفئ WPS") }, router_page: true, title: T("Your Wi-Fi has WPS turned on", "ميزة WPS مفعّلة في شبكتك"),
      meaning: T("WPS is an easy way to join your Wi-Fi, but also an easy way for a stranger to break in.", "WPS طريقة سهلة للاتصال بشبكتك، لكنها تسهّل أيضاً على الغرباء اختراقها."),
      steps: [S(null, "In the router's Wi-Fi settings, turn WPS off.", "من إعدادات الواي فاي في الراوتر، أطفئ WPS.")] },
    repair: { rule_id: "wifi_power_saving_enabled", severity: "critical", button: { kind: "repair", label: T("Fix", "إصلاح") }, title: T("Wi-Fi power saving causes drops", "توفير طاقة الواي فاي يسبب انقطاعاً"),
      meaning: T("This phone puts its Wi-Fi to sleep to save power, and the connection suffers from it.", "يُدخل هذا الهاتف الواي فاي في وضع السكون لتوفير الطاقة، وهذا يؤثر على الاتصال."), steps: [S(null, "Turn Wi-Fi power saving off in the phone's settings.", "أطفئ توفير طاقة الواي فاي من إعدادات الهاتف.")] },
  };
  /* Who is at fault: cards, signs and questions like those in data/cards.json and A5, only as many as the page needs for trying. */
  const lights = S("lights", "Check that the router has power and its lights are on.", "تأكد أن الراوتر موصول بالكهرباء وأن أضواءه تعمل.");
  const call = S("call", "Send the ready message to your internet company, or call them.", "أرسل الرسالة الجاهزة إلى شركة الإنترنت أو اتصل بها.");
  const SIGNS = {
    on_wifi: T("The phone is connected to the Wi-Fi.", "الهاتف متصل بالواي فاي."), off_wifi: T("The phone isn't on a Wi-Fi now.", "الهاتف ليس على شبكة واي فاي الآن."),
    router_answers: T("The router answers.", "الراوتر يستجيب."), router_silent: T("The router answers nothing at all.", "الراوتر لا يرد على أي شيء."), waited: T("The app waited and asked again, without an answer.", "انتظر التطبيق وسأل مرة أخرى بدون رد."),
    wifi_strong: T("The Wi-Fi signal is strong enough.", "إشارة الواي فاي كافية."), internet_down: T("Nothing from the internet arrives.", "لا يصل أي شيء من الإنترنت."), told_red: T("The LOS light is red.", "ضوء LOS أحمر."), told_no_red: T("The LOS light isn't red.", "ضوء LOS ليس أحمر."),
    told_restarted: T("The router was restarted, and it didn't help.", "أُعيد تشغيل الراوتر ولم يفد ذلك."),
    told_no_light: T("The LOS light couldn't be found.", "لم يُعثر على ضوء LOS."), home_missing: T("The Wi-Fi you usually use isn't in sight.", "الشبكة التي تستخدمها عادةً غير ظاهرة."), told_home_unseen: T("Your Wi-Fi isn't in the phone's list.", "شبكتك ليست في قائمة الهاتف."),
    others_visible: T("Other Wi-Fi networks are in sight.", "توجد شبكات واي فاي أخرى ظاهرة."), told_at_home: T("You're at home.", "أنت في البيت."), told_away: T("You aren't at home.", "أنت لست في البيت."), signal_fine: T("The mobile signal is good enough.", "إشارة الموبايل كافية."),
  };
  const WHO = { router: T("the router", "الراوتر"), line: T("the line or the fibre box", "الخط أو جهاز الفايبر"), company: T("the internet company", "شركة الإنترنت") };
  const QUESTIONS = {
    goal: [T("What do you want to fix?", "ماذا تريد أن تصلح؟"), null, { home: T("Home internet", "إنترنت البيت"), mobile: T("Mobile data", "بيانات الموبايل") }],
    home_seen: [T("Is your home Wi-Fi in the phone's list?", "هل شبكة بيتك موجودة في قائمة الهاتف؟"), T("Open the Wi-Fi settings and look.", "افتح إعدادات الواي فاي وانظر."), { yes: T("Yes, it's there", "نعم، موجودة"), no: T("No, it isn't", "لا، غير موجودة") }],
    at_home: [T("Are you at home now?", "هل أنت في البيت الآن؟"), T(`The app doesn't see ${iso("Bayt Umm Ali")}, which you used before.`, `لا يرى التطبيق شبكة ${iso("Bayt Umm Ali")} التي استخدمتها من قبل.`), { yes: T("Yes", "نعم"), no: T("No", "لا"), other: T("That isn't my home Wi-Fi", "هذه ليست شبكة بيتي") }],
    light: [T("Is the LOS light on the fibre box red?", "هل ضوء LOS على جهاز الفايبر أحمر؟"), T("It's red when it shines or blinks red.", "يُعد أحمر إذا كان ثابتاً أو يومض."), { red: T("Yes, red", "نعم، أحمر"), fine: T("No", "لا"), none: T("I can't find it", "لا أجده") }],
  };
  const CARDS = {
    ask_light: { restart: true, title: T("No internet reaches your router", "الإنترنت لا يصل إلى الراوتر"), meaning: T("Your Wi-Fi works and the router answers. One look at the fibre box tells more.", "الواي فاي يعمل والراوتر يستجيب. نظرة واحدة إلى جهاز الفايبر توضح أكثر."),
      steps: [...restart, call], signs: ["on_wifi", "router_answers", "internet_down"], question: "light", place: "internet", message: true },
    fibre_cut: { title: T("The fibre line has no signal", "خط الفايبر بلا إشارة"), meaning: T("A red LOS light means that no light arrives through the fibre. Your Wi-Fi isn't the cause.", "ضوء LOS الأحمر يعني أن إشارة الفايبر لا تصل. الواي فاي ليس السبب."), who: "line", sure: "certain",
      steps: [S("fibre_wire", "See that the thin fibre wire is plugged in and not bent. Don't look into its end.", "تأكد أن سلك الفايبر الرفيع موصول وغير مثني. لا تنظر إلى طرفه."), call], signs: ["told_red", "on_wifi", "router_answers", "internet_down"], place: "internet", message: true },
    company_light: { restart: true, title: T("The problem is probably at your internet company", "المشكلة على الأغلب عند شركة الإنترنت"), who: "company", sure: "probably", steps: [...restart, call], signs: ["told_no_red", "on_wifi", "router_answers", "internet_down"], place: "internet", message: true,
      meaning: T("Your Wi-Fi, the router and the fibre light look fine, but no internet arrives. An unpaid subscription can also be the reason.", "الواي فاي والراوتر وضوء الفايبر سليمة، لكن الإنترنت لا يصل. قد يكون السبب أيضاً اشتراكاً غير مدفوع.") },
    line_or_company: { restart: true, title: T("The line or the internet company", "الخط أو شركة الإنترنت"), steps: [...restart, call], signs: ["told_no_light", "router_answers", "internet_down"], place: "internet", message: true,
      meaning: T("Your Wi-Fi and router work, but no internet arrives. From here the app can't tell which of the two it is.", "الواي فاي والراوتر يعملان، لكن الإنترنت لا يصل. لا يستطيع التطبيق معرفة أيهما السبب.") },
    router_frozen: { title: T("The router is probably frozen", "الراوتر متوقف عن الاستجابة على الأغلب"), meaning: T("Its Wi-Fi is there, but it answers nothing, even after a wait.", "الواي فاي موجود، لكن الراوتر لا يرد على شيء حتى بعد الانتظار."), who: "router", sure: "probably",
      steps: [...restart], signs: ["wifi_strong", "router_silent", "waited"], place: "router" },
    choose_goal: { title: T("What do you want to fix?", "ماذا تريد أن تصلح؟"), meaning: T("The phone isn't on your home Wi-Fi now, so tell Zajil where to look.", "الهاتف ليس على واي فاي البيت الآن، فأخبر زاجل أين يبحث."), severity: "warning", steps: [], signs: ["off_wifi"], question: "goal" },
    ask_home_seen: { title: T("You're using mobile data", "أنت تستخدم بيانات الموبايل"), meaning: T("The phone isn't on a Wi-Fi.", "الهاتف ليس على شبكة واي فاي."), severity: "warning", steps: [S("wifi_list", "Tap the name of your network.", "اضغط اسم شبكتك.")], signs: ["off_wifi"], question: "home_seen", button: wifiSettings },
    ask_at_home: { title: T("Your Wi-Fi isn't in sight", "شبكة الواي فاي عندك غير ظاهرة"), meaning: T("That's normal when you're away from home.", "هذا طبيعي إذا كنت خارج البيت."), severity: "warning", steps: [], signs: ["home_missing", "others_visible"], question: "at_home" },
    router_off: { title: T("The router or its Wi-Fi is probably off", "الراوتر أو الواي فاي فيه مطفأ على الأغلب"), meaning: T("The phone sees other networks here, but not yours.", "يرى الهاتف شبكات أخرى هنا، لكنه لا يرى شبكتك."), who: "router", sure: "probably",
      steps: [lights, ...restart], signs: ["told_at_home", "home_missing", "others_visible"], place: "router" },
    away: { title: T("Your home internet can only be checked at home", "لا يمكن فحص إنترنت البيت إلا من البيت"), meaning: T("The phone has to be near your router for this. Nothing is known about a fault.", "يجب أن يكون الهاتف قريباً من الراوتر. لا نعرف الآن إن كان هناك عطل."), severity: "warning",
      steps: [S("closer", "Open the app again when you're at home, and check.", "افتح التطبيق عندما تكون في البيت، ثم افحص.")], signs: ["told_away"] },
  };
  /** Which card fits, as A2 decides it. `a`: the answers so far. */
  const FROM_HOME = (a) => ({ yes: "router_off", no: "away" }[a.at_home] || (a.at_home === "other" ? "ask_home_seen" : "ask_at_home"));
  const DIAGNOSE = {
    light: (a) => ({ red: "fibre_cut", fine: "company_light", none: "line_or_company" }[a.light] || "ask_light"),
    restart: (a) => DIAGNOSE.light(a),
    frozen: () => "router_frozen",
    out: (a) => (a.goal === "home" ? (a.home_seen === "no" && !a.at_home ? "ask_at_home" : FROM_HOME(a)) : a.goal === "mobile" ? null : "choose_goal"),
    list: (a) => (a.home_seen === "no" ? FROM_HOME(a) : "ask_home_seen"),
  };
  const good = { phone: "good", link: "good", router: "good", internet: "good", websites: "good" };
  const home = { connection: "wifi", wifi: "Bayt Umm Ali", signal: 3, internet: true, airplane: false, vpn: false, sim: true };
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
    boxed: { phone: home, path: good, problems: [], front: { ip: "192.168.100.1", name: "Huawei HG8245W5" } },
    small: { phone: home, path: good, problems: ["wps_button"], router: { brand: "Tenda", model: "AC10", supported: true } },
    slow: { phone: { ...home, signal: 1 }, path: { ...good, link: "weak" }, problems: ["weak", "slow", "channel"], mbps: 1.4 },
    provider: { phone: { ...home, internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["provider", "wps"] },
    dns: { phone: { ...home, internet: false }, path: { ...good, websites: "bad" }, internet: true, problems: ["dns", "channel"] },
    portal: { phone: { ...home, wifi: "Cafe Al-Mutanabbi", internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["portal"] },
    airplane: { phone: { ...home, connection: "none", wifi: null, signal: null, internet: false, airplane: true }, path: { phone: "bad", link: "unknown", router: "unknown", internet: "unknown", websites: "unknown" }, problems: ["airplane"], devices: [] },
    nowifi: { phone: { ...home, connection: "none", wifi: null, signal: null, internet: false }, path: { phone: "good", link: "bad", router: "unknown", internet: "unknown", websites: "unknown" }, problems: ["nowifi"], devices: [] },
    mobile: { phone: { ...home, connection: "mobile", wifi: null, signal: null }, path: { ...good, link: "good", router: "unknown" }, problems: [], devices: [] },
    light: { phone: { ...home, internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["wps"] },
    restart: { phone: { ...home, internet: false }, path: { ...good, internet: "bad", websites: "unknown" }, problems: ["wps"], router: { brand: "TP-Link", model: "Archer C6", supported: true } },
    frozen: { phone: { ...home, internet: false }, path: { ...good, router: "bad", internet: "unknown", websites: "unknown" }, problems: [] },
    out: { phone: { ...home, connection: "mobile", wifi: null, signal: null }, path: { ...good, router: "unknown" }, problems: [], devices: [] },
    list: { phone: { ...home, connection: "none", wifi: null, signal: null, internet: false }, path: { phone: "good", link: "bad", router: "unknown", internet: "unknown", websites: "unknown" }, problems: [], devices: [] },
    many: { phone: { ...home, wifi: "<b>Free</b>\u202EiF-iW" }, path: good, problems: ["wps"], devices: many },
    cutoff: { phone: home, path: { ...good, link: "weak" }, problems: ["repair"], after: "crash" },
    error: { phone: home, path: good, problems: [], after: "error" },
  };
  const STATUS = {
    fixed: T("Done, and the problem is gone.", "تم، ولم تعد المشكلة موجودة."), "not-yet": T("It isn't solved yet. You can try again or follow the steps.", "لم تُحل المشكلة بعد. يمكنك المحاولة مرة أخرى أو اتباع الخطوات."),
    "no-help": T("It didn't help, so everything was put back as it was.", "لم يفد ذلك، فتمت إعادة كل شيء كما كان."), "needs-yes": T("Nothing was changed, because you didn't agree.", "لم يتغير شيء لأنك لم توافق."),
    manual: T("The app can't do this one by itself. Nothing was changed. Follow the steps below.", "لا يستطيع البرنامج حل هذه المشكلة بنفسه. لم يتغير شيء. اتبع الخطوات أدناه."), undone: T("Undone. The earlier setting is back.", "تم التراجع، وعاد الإعداد السابق."),
    stopped: T("Stopped, because this repair was tried before and didn't last. Something else is causing the problem.", "تم الإيقاف، لأن هذا الإصلاح جُرّب من قبل ولم يدم. هناك سبب آخر للمشكلة."),
  };

  /** A restart of the router, in the words of A5. */
  const RESTART = T("Restart the router", "أعد تشغيل الراوتر"), LEFT = T("It looks like the phone left your Wi-Fi. Open the Wi-Fi settings and choose your network.", "يبدو أن الهاتف خرج من شبكتك. افتح إعدادات الواي فاي واختر شبكتك.");
  const DOING = { signing_in: T("Talking to the router...", "جارٍ الاتصال بالراوتر..."), restarting: T("The router is restarting. This takes about 3 minutes. Keep the app open.", "الراوتر يعيد التشغيل. يستغرق ذلك حوالي 3 دقائق. اترك التطبيق مفتوحاً."),
    back: T("The router is back. Waiting for the internet...", "عاد الراوتر للعمل. بانتظار الإنترنت...") };
  const HAND = T("The app doesn't know this router well enough. Restart it by hand.", "لا يعرف التطبيق هذا الراوتر جيداً. أعد تشغيله بنفسك.");
  /** How it can end: the status, the words, and whether the engine checks again. */
  const ENDS = {
    solved: ["fixed", T("The router was restarted, and the internet works again.", "أُعيد تشغيل الراوتر وعاد الإنترنت."), true], no_internet: ["no-help", T("The router was restarted, but there's still no internet.", "أُعيد تشغيل الراوتر، لكن الإنترنت لم يعد."), true],
    not_back: ["unconfirmed", T("The router hasn't come back yet. Wait 2 minutes. If its lights stay off, unplug it for 30 seconds.", "لم يعد الراوتر للعمل بعد. انتظر دقيقتين. إذا بقيت أضواؤه مطفأة، افصله عن الكهرباء 30 ثانية."), true],
    other_network: ["unconfirmed", T("It looks like the phone isn't on your Wi-Fi, so the app can't see whether it helped. Join it and check again.", "يبدو أن الهاتف ليس على شبكتك، لذلك لا يعرف التطبيق إن أفاد ذلك. اتصل بها ثم افحص مرة أخرى.")],
    vpn_on: ["unconfirmed", T("A VPN is on, so the app can't see whether it helped. Turn the VPN off and check again.", "يوجد VPN يعمل، لذلك لا يعرف التطبيق إن أفاد ذلك. أطفئ الـ VPN ثم افحص مرة أخرى.")],
    cut_off: ["unconfirmed", T("It was interrupted. Check again to see how things are.", "انقطعت العملية. افحص مرة أخرى لترى النتيجة.")], still_on: ["failed", T("The router didn't restart. Unplug it for 30 seconds instead.", "لم يُعد الراوتر التشغيل. افصله عن الكهرباء 30 ثانية بدلاً من ذلك.")],
    wrong_password: ["failed", T("The router didn't accept the password. Nothing was changed.", "لم يقبل الراوتر كلمة المرور. لم يتغير شيء.")], locked: ["failed", T("The router accepts no sign-in right now, after too many tries. Try again in 2 hours.", "لا يقبل الراوتر الدخول الآن بسبب كثرة المحاولات. حاول بعد ساعتين.")],
    busy: ["failed", T("Somebody else is signed in to the router. Close its page and try again.", "شخص آخر داخل صفحة الراوتر الآن. أغلق الصفحة وحاول مرة أخرى.")], no_answer: ["failed", T("The router didn't answer. Nothing was changed.", "لم يرد الراوتر. لم يتغير شيء.")],
    no_password: ["failed", T("This router has no password. Set one in its settings page first.", "لا توجد كلمة مرور لهذا الراوتر. ضع كلمة مرور في صفحة إعداداته أولاً.")], not_understood: ["failed", HAND], refused: ["failed", HAND],
    stopped: ["failed", T("The phone changed its network, or the problem changed, so the app stopped. The router wasn't restarted. Check again.", "غيّر الهاتف شبكته أو تغيّرت المشكلة، فتوقف التطبيق. لم تتم إعادة تشغيل الراوتر. افحص مرة أخرى.")],
  };
  const BLOCKED = { twice: T("The app has already told this router to restart twice today. More won't help.", "طلب التطبيق من الراوتر إعادة التشغيل مرتين اليوم. المزيد لن يفيد."), tries: T("The app couldn't sign in to the router 3 times. To be safe, it waits until tomorrow.", "لم يتمكن التطبيق من الدخول إلى الراوتر 3 مرات. للأمان ينتظر حتى الغد.") };

  /** Helping others, in the words of A5. */
  const HELPED = { restart: T("I restarted the router", "أعدت تشغيل الراوتر"), phone_restart: T("I restarted the phone", "أعدت تشغيل الهاتف"), cable: T("A wire was loose", "كان أحد الأسلاك مرتخياً"), power: T("The electricity came back", "عادت الكهرباء"),
    company: T("The company fixed it", "أصلحته الشركة"), paid: T("I paid or renewed", "دفعت أو جددت الاشتراك"), settings: T("I changed a setting", "غيّرت أحد الإعدادات"), router_changed: T("A new router or a new setting in it", "راوتر جديد أو تغيير في إعداداته"),
    itself: T("It came back by itself", "عاد وحده"), other: T("Something else, or I don't know", "شيء آخر أو لا أعرف"), not_yet: T("Still not working", "ما زال لا يعمل") };
  const ASKED = { is_it_back: T("Something was wrong with your internet. Is it back? What helped?", "كان في الإنترنت عندك مشكلة. هل عاد؟ وما الذي أفاد؟"), what_helped: T("It works again. What helped?", "عاد الإنترنت. ما الذي أفاد؟") };
  const help = options.help ? { share: null, question: null, newest: false, waiting: 0, sent: 0, library: 3, is_new: false, ...options.help } : null;
  const aCase = (word) => ({ format: 1, id: "5f0c6a1e9b7d4c02a3e8f1d6b94c7720", app: "0.4.0", day: "2027-01-10", library: 3, router: { brand: "TP-Link", family: "tplink_gdpr", model: "TL-WR840N" }, signs: ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_no_red"],
    card: "company_light", who: "company", sure: "probably", tried: [{ what: "restart_router", end: "no-help" }], ai: null, result: word === "not_yet" ? "unsolved" : word ? "solved" : "unknown", solved_by: word === "not_yet" ? null : word });
  const caseRows = (c) => {
    const both = (text) => T(iso(text), iso(text)), r = (label, value, note = null) => ({ label, value, note }), how = HELPED[c.solved_by];
    return [r(T("Day", "اليوم"), both(c.day)), r(T("Router", "الراوتر"), both("TP-Link TL-WR840N (tplink_gdpr)")), r(T("What the app saw", "ما رآه التطبيق"), T([SIGNS.internet_down.en, SIGNS.on_wifi.en, "Problem: There is no internet", SIGNS.router_answers.en, SIGNS.told_no_red.en].join("\n"),
      [SIGNS.internet_down.ar, SIGNS.on_wifi.ar, "مشكلة: لا يوجد إنترنت", SIGNS.router_answers.ar, SIGNS.told_no_red.ar].join("\n"))), r(T("Its verdict", "حكمه"), T(`Probably: the internet company (card ${iso(c.card)})`, `على الأغلب: شركة الإنترنت (البطاقة ${iso(c.card)})`)),
    r(T("What was tried", "ما جُرّب"), T("Restarted the router: it didn't help", "أُعيد تشغيل الراوتر: لم يفد ذلك")), r(T("What the app suggested", "ما اقترحه التطبيق"), T("Nothing", "لا شيء")), r(T("How it ended", "كيف انتهى"), how ? T(`Solved. ${how.en}`, `انتهت المشكلة. ${how.ar}`) : T("Not solved", "لم تُحل المشكلة")),
    r(T("App version", "إصدار التطبيق"), both(c.app)), r(T("Card version", "إصدار البطاقات"), both(String(c.library))), r(T("Random number", "رقم عشوائي"), both(`${c.id} (1)`), T("Only so that nothing is counted twice. It's new for each case.", "فقط كي لا يُحسب شيء مرتين. وهو جديد لكل حالة."))];
  };
  let finished = help && help.newest ? aCase("paid") : null, waitingCases = help ? Array.from({ length: help.waiting }, (_, i) => ({ id: 11 + i, case: aCase(["paid", "company"][i % 2]) })) : [];
  const helpState = () => help && { share: help.share, ask: help.share === null && Boolean(finished), question: help.question && { case: 7, kind: help.question, under: help.under === true, text: ASKED[help.question], answers: Object.entries(HELPED).filter(([id]) => id !== "not_yet" || help.question === "is_it_back").map(([id, text]) => ({ id, text })) },
    newest: finished && caseRows(finished), newest_raw: finished && JSON.stringify(finished), waiting: waitingCases.map((c) => ({ id: c.id, rows: caseRows(c.case), raw: JSON.stringify(c.case) })), sent: Array.from({ length: help.sent }, () => caseRows(aCase("company"))), sent_count: help.sent,
    library: { version: help.library, new: help.is_new } };

  const story = SCENARIOS[options.scenario] || SCENARIOS.good;
  let busy = false, now = null, report = null, solvedAll = false, reply = null, phone = { ...story.phone, permissions: { nearby: "not_needed", wifi_name: "ask", ...(options.permissions || {}) } };
  let answers = { ...options.answers }, restarted = false, ended = null;
  const its = { brand: "Tenda", model: "AC10", certain: true, supported: false, saved: false, asks_name: false, can_remember: true, wifi_unknown: false, ...story.router, ...options.router };
  const itsName = [its.brand, its.model].filter(Boolean).join(" ");
  const settings = { lang: options.lang, check_every_hours: 0, welcomed: options.welcomed }, sent = [], results = {};
  let changes = [{ kind: "fix", id: 1, when: "2026-12-28T17:20:00+00:00", what: T("Turn off Wi-Fi power saving", "إيقاف توفير طاقة الواي فاي"), result: STATUS.fixed, status: "fixed", can_undo: true, technical: "wifi_power_management: on -> off" }];

  const emit = (event) => window.receive(JSON.parse(JSON.stringify(event)));
  /** The verdict takes the first place, as A5 does it. */
  const diagnose = () => {
    const id = !solvedAll && DIAGNOSE[options.scenario] && DIAGNOSE[options.scenario](answers), card = id && CARDS[id];
    if (!card) {
      return null;
    }
    const q = card.question && QUESTIONS[card.question], who = card.who && WHO[card.who], lines = [...restarted ? ["told_restarted"] : [], ...card.signs].map((k) => SIGNS[k]);
    const offers = Boolean(card.restart) && its.supported && !restarted, button = offers && !options.blocked ? { kind: "restart", label: RESTART } : card.button || null, steps = restarted ? card.steps.filter((s) => !restart.includes(s)) : card.steps;
    const word = { certain: ["Certain: ", "المؤكد: "], probably: ["Probably: ", "على الأغلب: "] }[card.sure];
    return { finding_id: card.button ? "f-list" : "verdict", rule_id: "verdict", fix_classification: "not-fixable", severity: card.severity || "critical", title: card.title, meaning: card.meaning, steps, button, can_fix: Boolean(button), solved: false, last_result: null,
      result: results.list && card.button ? { status: results.list, text: STATUS[results.list], technical: "A3" } : ended && { status: ENDS[ended][0], text: ENDS[ended][1], technical: ended },
      ...offers && { restart: { router: itsName, saved: its.saved, asks_name: its.asks_name, blocked: options.blocked ? { id: options.blocked, text: BLOCKED[options.blocked] } : null } }, technical: `card ${id}, library 1: ${card.signs.join(", ")}`,
      verdict: { card: id, who: card.who || null, sure: card.sure || "unsure", blame: who ? T(word[0] + who.en, word[1] + who.ar) : T("Not certain yet", "ليس مؤكداً بعد"), signs: lines, button: Boolean(card.button), answered: Object.keys(answers).pop() || null,
        question: q ? { id: card.question, text: q[0], about: q[1], answers: Object.entries(q[2]).map(([key, text]) => ({ id: key, text })) } : null,
        message: card.message ? T(`Hello${companyIs() ? ` ${companyIs().en}` : ""}, my home internet isn't working. I checked it with an app at 30 December, 14:20:\n${lines.map((l) => `- ${l.en}`).join("\n")}\nPlease check my line and tell me when it will work again.`,
          `مرحباً${companyIs() ? ` ${companyIs().ar}` : ""}، الإنترنت في بيتي لا يعمل. فحصته بتطبيق في 30 ديسمبر 14:20:\n${lines.map((l) => `- ${l.ar}`).join("\n")}\nأرجو فحص الخط وإخباري متى سيعود.`) : null } };
  };
  const NEXT = T("What to try next", "الخطوة التالية"), next = (kind, more) => ({ kind, head: NEXT, text: null, steps: [], question: null, button: null, message: null, own: false, action: null, pick: kind, ...more });
  const suggested = () => ({
    own: next("ask", { own: true }), ask: next("ask", { title: QUESTIONS.light[0], question: { id: "light", text: QUESTIONS.light[0], about: QUESTIONS.light[1], answers: Object.entries(QUESTIONS.light[2]).map(([id, text]) => ({ id, text })) } }),
    card: next("card", { head: T("What to try next. Perhaps:", "الخطوة التالية. ربما:"), title: T("The wire between the router and the fibre box is probably loose", "السلك بين الراوتر وجهاز الفايبر غير موصول جيداً على الأغلب"),
      text: T("This is only a guess, so it may not be the cause.", "هذا مجرد احتمال، وقد لا يكون هو السبب."),
      steps: [S("cable_ends", "Push both ends of that wire in firmly, and see that the fibre box has power.", "ثبّت طرفي هذا السلك جيداً، وتأكد أن جهاز الفايبر موصول بالكهرباء."), call] }),
    do: next("do", { title: RESTART, button: RESTART, action: "restart_router", text: T("Everyone on this Wi-Fi will be offline for about 3 minutes. No setting is changed.", "سينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. لن يتغير أي إعداد.") }),
    check: next("check", { title: T("Check everything once more", "افحص كل شيء مرة أخرى"), text: T("The last check was only a short one. A whole one sees more.", "كان الفحص الأخير قصيراً. الفحص الكامل يرى أكثر.") }),
    end: next("end", { head: null, title: T("There's nothing left to try here", "لم يبقَ شيء نجربه هنا"), text: T("Call your internet company now, or send them the ready message.", "اتصل الآن بشركة الإنترنت، أو أرسل إليها الرسالة الجاهزة.") }),
    nobody: next("end", { head: null, title: T("There's nothing left to try here", "لم يبقَ شيء نجربه هنا"), text: T("If this Wi-Fi is yours, call your internet company. If not, ask the people it belongs to.", "إذا كانت هذه الشبكة لك، فاتصل بشركة الإنترنت. وإلا فاسأل أصحابها.") }),
  }[options.next]);
  const placed = (path, place) => Object.fromEntries(Object.keys(path).map((k, i, all) => [k, !place ? path[k] : i < all.indexOf(place) ? (path[k] === "bad" ? "good" : path[k]) : i === all.indexOf(place) ? "bad" : "unknown"]));
  const makeReport = () => {
    const verdict = diagnose(), path = solvedAll ? good : placed(story.path, verdict && CARDS[verdict.verdict.card].place), found = story.problems.map((k) => ({ finding_id: `f-${k}`, fix_classification: "guided-fix", last_result: null, technical: `${PROBLEMS[k].rule_id}: evidence for ${k}`, ...PROBLEMS[k],
      can_fix: Boolean(PROBLEMS[k].button), solved: results[k] === "fixed", result: results[k] ? { status: results[k], text: STATUS[results[k]], technical: `A3: ${results[k]}` } : null }));
    if (verdict && options.next) {
      verdict.advice = suggested();
    }
    const list = verdict ? [verdict, ...found] : found;
    const left = list.filter((p) => !p.solved && p.severity !== "info"), internet = path.internet === "good" || path.internet === "weak";
    const status = left.some((p) => p.severity === "critical") ? "problem" : left.length ? "attention" : "good";
    return { report_version: "0.2.0", scan_id: 1, scanned_at: "2026-12-30T11:20:00+00:00", status,
      headline: { good: T("Your network looks good", "شبكتك تعمل بشكل جيد"), attention: T("Your network needs some attention", "شبكتك تحتاج إلى بعض الانتباه"), problem: T("Your network has a problem", "توجد مشكلة في شبكتك") }[status],
      summary: internet ? T("The internet works. No open problems.", "الإنترنت يعمل. لا توجد مشاكل حالياً.") : T("There was no internet during this check.", "لم يكن هناك إنترنت أثناء هذا الفحص."), problems: list, changes: [],
      facts: { local_ip: "192.168.1.5", router: path.router === "good" ? "192.168.1.1" : null, internet, dns_working: path.websites === "good", devices: 7, wifi: phone.wifi, download_mbps: story.mbps || 14.2, connection: phone.connection, signal: phone.signal, goal: phone.connection === "wifi" ? null : answers.goal || null,
        wifi_band: "5 GHz", link_mbps: 390, path } };
  };
  const checkText = (brand, model) => `Router check\nBrand: ${brand || "unknown"}\nModel: ${model || "unknown"}\nFirmware: not shown without a password\nFamily: unknown\nKind: unknown\nCertain: no\nApp can restart it: ${its.supported ? "yes" : "no"}\nSigns:\n- the front page leads to /login.html\nApp: Network App 0.1.2`;
  /** options.router: null = none was seen. */
  const routerCheck = () => {
    const { brand, model, certain, supported, saved } = its;
    return options.router === null || story.devices && !story.devices.length ? null : { brand, model, certain, supported, saved, text: checkText(brand, model) };
  };
  const state = () => ({
    type: "state", busy, admin: true, windows: false, notice: options.notice || null, platform: "android", version: "0.1.0", features: { restore: false, logins: false, auto_check: false, save: true, share: true }, settings: { ...settings }, now,
    report, report_text: report ? Object.fromEntries(["en", "ar"].map((l) => [l, `${report.headline[l]}\n${report.summary[l]}\n\n${report.problems.map((p) => `${p.title[l]}\n${p.meaning[l]}\n${p.steps.map((s, i) => `${i + 1}. ${s[l]}`).join("\n")}`).join("\n\n")}\n\n${iso("192.168.1.1")}`])) : { en: "", ar: "" },
    map: report && { local_ip: "192.168.1.5", router: report.facts.router, internet: report.facts.internet, wifi: phone.wifi, second_router: Boolean(story.front), front: story.front || null, devices: (story.devices || few).map((d) => ({ mac: null, router: false, this: false, ...d })) },
    router_check: report && routerCheck(), checks: report ? [{ id: 1, at: report.scanned_at }] : [], history: report ? changes : [], logins: logins.map(({ password, ...l }) => l), home: homes, sync: options.sync || null, speed: options.paid || null, routers: options.routers || null, help: helpState(), ai: ai && { ...ai }, isp: ispState(),
  });
  /** The internet company, in the words of manager.rs. options.isp: { address: the table's id, said: what the person said before }, or null: not a network at home. */
  const COMPANIES = [["earthlink", "EarthLink", "ايرثلنك"], ["zain", "Zain", "زين"], ["newroz", "Newroz Telecom", "Newroz Telecom"], ["jazeera", "Al-Jazeera Al-Arabiya", "الجزيرة العربية"], ["korek", "Korek Telecom", "كورك تيليكوم"]].map(([id, en, ar]) => ({ id, en, ar }));
  const isp = options.isp === null ? null : { address: null, said: null, ...options.isp };
  const companyIs = () => { const one = isp && COMPANIES.find((c) => c.id === (isp.said ? isp.said.id : isp.address)); return isp && isp.said && isp.said.name ? T(isp.said.name, isp.said.name) : one ? T(one.en, one.ar) : null; };
  const ispState = () => report && isp && { name: companyIs(), from: isp.said ? "person" : companyIs() ? "address" : null, choices: COMPANIES };
  const show = (event) => { now = event; emit(event); };
  const end = () => { busy = false; now = null; emit(state()); };

  async function check({ goal } = {}) {
    busy = true;
    answers = phone.connection !== "wifi" && goal ? { goal } : {};
    for (const [stage, ms] of [["computer", 1500], ...(options.scenario === "frozen" ? [["starting", 9000]] : []), ["devices", 5000], ["wifi", 3500], ["internet", 7000], ["router", 3000], ["rules", 1500]]) {
      show({ type: "check", stage });
      await pass("check", ms);
      if (story.after === "error" && stage === "internet") {
        emit({ type: "error", text: T("The check stopped before it was finished. Try again, or restart the app.", "توقف الفحص قبل أن يكتمل. حاول مرة أخرى أو أعد تشغيل البرنامج."), technical: "A1 stopped unexpectedly" });
        return end();
      }
    }
    report = makeReport();
    end();
    if (ai && ai.state === "soon") {
      getAi(false);
    }
  }
  const ask = (question) => new Promise((done) => { reply = done; show(question); });
  /** Asks, "restarts" and looks whether it helped. */
  async function restartRouter(finding_id) {
    const given = await ask({ type: "question", kind: "restart", undo: false, text: T("Restart the router now?", "هل تريد إعادة تشغيل الراوتر الآن؟"),
      about: T("Everyone on this Wi-Fi will be offline for about 3 minutes. No setting is changed.", "سينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. لن يتغير أي إعداد."), yes: RESTART, router: itsName, saved: its.saved, asks_name: its.asks_name, name: "admin", can_remember: its.can_remember, wifi_unknown: its.wifi_unknown });
    emit({ type: "question", text: null });
    now = null;
    if (!given.yes) {
      return end();
    }
    const step = async (name, ms, more = {}) => { show({ type: "repair", finding_id, text: more.join ? LEFT : DOING[name], step: name, since: 0, join: false, ...more }); await pass("restart", ms); };
    await step("signing_in", 2500);
    ended = !its.saved && given.password !== "geheim" ? "wrong_password" : ENDS[options.after] ? options.after : "solved";
    its.saved = ended === "wrong_password" ? false : its.saved || given.remember;
    const [status, text, checks] = ENDS[ended];
    if (status !== "failed" || ended === "still_on") {
      const usual = { ...phone };
      await step("restarting", 5000);
      emit({ type: "phone", ...phone, connection: "mobile", wifi: null, signal: null });
      if (options.join) {
        await step("restarting", 9000, { join: true, since: 45 });
      }
      await wait(9000);
      emit({ type: "phone", ...usual });
      if (ended !== "still_on") {
        await step("back", 6000, { since: 110 });
      }
    }
    restarted = restarted || status === "no-help";
    solvedAll = status === "fixed";
    phone = solvedAll ? { ...home, permissions: phone.permissions } : phone;
    emit({ type: "phone", ...phone });
    report = makeReport();
    emit(state());
    emit({ type: "visited", finding_id, status, text });
    if (checks) {
      ended = null;
      await wait(300);
      return check();
    }
    end();
  }
  /** One setting in the router. */
  async function change(finding_id, key) {
    const given = await ask({ type: "question", kind: "restart", undo: false, text: T("Switch WPS off in the router?", "هل تريد إطفاء WPS في الراوتر؟"), about: T("Then a stranger can't use it to get into your Wi-Fi.", "عندها لا يستطيع غريب أن يدخل شبكتك عن طريقه."),
      yes: PROBLEMS[key].button.label, router: itsName, saved: its.saved, asks_name: its.asks_name, name: "admin", can_remember: its.can_remember, wifi_unknown: its.wifi_unknown });
    emit({ type: "question", text: null });
    now = null;
    if (!given.yes) {
      return end();
    }
    show({ type: "repair", finding_id, text: DOING.signing_in, step: "signing_in", since: 0, join: false });
    await pass("restart", 2500);
    const ok = its.saved || given.password === "geheim", text = ok ? T("WPS is off in the router. Strangers can't use it any more.", "أُطفئ WPS في الراوتر. لم يعد الغرباء يستطيعون استخدامه.") : ENDS.wrong_password[1];
    results[key] = ok ? "fixed" : "failed";
    report = makeReport();
    const p = report.problems.find((x) => x.finding_id === finding_id);
    p.result = { status: results[key], text, technical: ok ? "switched" : "wrong_password" };
    emit(state());
    emit({ type: "visited", finding_id, status: results[key], text });
    if (ok) {
      story.problems = story.problems.filter((x) => x !== key);
      await wait(300);
      return check();
    }
    end();
  }
  async function fix({ finding_id }) {
    const key = finding_id.slice(2), p = PROBLEMS[key] || report.problems.find((x) => x.finding_id === finding_id);
    busy = true;
    if (p.button && p.button.kind === "restart") {
      return restartRouter(finding_id);
    }
    if (p.button && p.button.kind === "router") {
      return change(finding_id, key);
    }
    show({ type: "repair", finding_id, text: T("Checking the problem...", "جارٍ التحقق من المشكلة...") });
    await wait(1200);
    const isVisit = p.button && p.button.kind === "visit";
    const hand = options.hand && { type: "question", kind: "hand", undo: false, allowed: false, text: T("Let the router give the address", "اجعل الراوتر يعطي العنوان تلقائياً"), yes: T("I agree, switch it on", "أوافق، لنشغّلها"),
      about: T("Android lets an app do this only through its accessibility service. With it the app can read and tap the screen of your phone's Settings.", "لا يسمح أندرويد للتطبيق بذلك إلا عبر «خدمة إمكانية الوصول». بها يستطيع التطبيق قراءة شاشة إعدادات هاتفك والضغط عليها."),
      steps: [T("Find \"Network App\" in the list. On Samsung it's under \"Installed apps\".", "ابحث عن «تطبيق الشبكة» في القائمة. في سامسونج تجده تحت «التطبيقات المثبتة»."), T("Switch it on and allow it. The app does the rest.", "شغّله واسمح به. والتطبيق يكمل الباقي.")] };
    const { yes } = await ask(hand ? hand : isVisit ? { type: "question", kind: "visit", undo: false, text: p.title.en.startsWith("Wi-Fi") ? T("Turn Wi-Fi on", "تشغيل الواي فاي") : p.button.label, steps: p.steps.filter((s) => !restart.includes(s)), yes: p.button.label }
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
    const { yes } = await ask({ type: "question", kind: "undo", undo: true, text: T("Put the earlier setting back. Wi-Fi power saving: on", "إعادة الإعداد السابق. توفير طاقة الواي فاي: مشغّل") });
    emit({ type: "question", text: null });
    await wait(700);
    if (yes) {
      changes = changes.map((c) => (c.id === fix_id ? { ...c, status: "undone", result: STATUS.undone, can_undo: false } : c));
    }
    end();
  }
  /** The model. options.ai: what differs from one that comes after the first check, or nothing for a phone without one. */
  const ai = options.ai ? { state: "soon", why: null, id: "gemma-4-e2b-1", name: "Gemma 4 E2B", size_mb: 2589, have_mb: 0, needs_mb: 4089, licence: "apache", goes_on: true, ...options.ai } : null;
  const tellAi = (changes) => { Object.assign(ai, changes); emit({ type: "ai", ai: { ...ai } }); };
  async function getAi(any) {
    if (ai.metered && !any) {
      return tellAi({ state: "getting", why: "wifi" });
    }
    for (let have = ai.have_mb; have < ai.size_mb; have += 500) {
      tellAi({ state: "getting", why: null, have_mb: have });
      await wait(900);
      if (ai.state !== "getting") {
        return null;
      }
    }
    for (const now of ["checking", "trying", ai.ends || "ready"]) {
      tellAi({ state: now, why: now === "too_slow" ? "slow" : null, have_mb: ai.size_mb, took_s: now === "ready" ? 3.2 : null });
      await wait(900);
    }
    return null;
  }
  /** The saved logins, and what is known of the home. options.logins and options.home: as in the state, a login with its password. */
  let logins = options.logins || [], homes = options.home || null;
  const wrong = (en, ar) => { emit({ type: "error", text: T(en, ar), technical: "login" }); emit(state()); };
  const COMMANDS = {
    save_login({ id, device, name, username, password }) {
      const old = logins.find((l) => l.id === id);
      if (!/^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\.[\d.]+$/.test(device)) { return wrong("That isn't the address of a device at home.", "هذا ليس عنوان جهاز في المنزل."); }
      if (!password && !old) { return wrong("It needs a password too.", "تحتاج إلى كلمة مرور أيضاً."); }
      logins = [...logins.filter((l) => l !== old && l.device !== device), { id: `${device}-id`, device, name, username, password: password || old.password, router: device === "192.168.1.1", here: device === "192.168.1.1", follows: device === "192.168.1.1" }];
      return emit(state());
    },
    remove_login({ id }) { logins = logins.filter((l) => l.id !== id); emit(state()); },
    show_login({ id }) { emit({ type: "password", id, password: logins.find((l) => l.id === id).password }); emit(state()); },
    home({ same, leave }) {
      homes = { ask: null, routers: same ? [...homes.routers, { place: "home", wifi: homes.ask.home, ip: "192.168.0.1", name: "Tenda AC10", here: false }] : homes.routers.filter((r) => r.place !== leave) };
      emit(state());
    },
    show() { emit(state()); emit({ type: "phone", ...phone }); },
    check, fix, undo,
    tell({ scan_id, question, answer: given }) {
      if (scan_id !== report.scan_id || (given !== null && !QUESTIONS[question][2][given])) {
        return emit({ type: "error", text: T("Unknown command", "أمر غير معروف"), technical: "tell" });
      }
      delete answers[question];
      if (given !== null) {
        answers[question] = given;
      }
      busy = true;
      emit(state());
      report = makeReport();
      return end();
    },
    answer(given) { if (reply && (!given.yes || !now || now.kind !== "restart" || now.saved || given.password)) { reply(given); reply = null; } },
    ...help && {
      share({ yes }) { help.share = yes; waitingCases = yes && finished ? [{ id: 7, case: finished }] : []; finished = yes ? finished : null; emit(state()); },
      case_answer({ case: id, answer: given }) {
        if (!help.question || id !== 7 || (given !== null && !HELPED[given])) {
          return emit({ type: "error", text: T("Unknown command", "أمر غير معروف"), technical: "case_answer" });
        }
        help.question = null;
        finished = aCase(given);
        waitingCases = help.share ? [{ id: 7, case: finished }, ...waitingCases] : waitingCases;
        return emit(state());
      },
      case_drop({ case: id }) { waitingCases = waitingCases.filter((c) => c.id !== id); emit(state()); },
    },
    isp({ id = null, name = null }) {
      if (!isp || name !== null && (id !== null || !name.trim() || name.length > 40) || id !== null && id !== "another" && !COMPANIES.some((c) => c.id === id)) {
        return emit({ type: "error", text: T("Unknown command", "أمر غير معروف"), technical: "isp" });
      }
      isp.said = name !== null ? { name } : id !== null ? { id } : null;
      report = report && makeReport();
      return emit(state());
    },
    ...ai && {
      ai({ what, metered }) {
        const does = {
          get: () => { getAi(metered === true); }, pause: () => tellAi({ state: "paused", why: null }),
          terms: () => emit({ type: "terms", id: ai.id, texts: [{ title: "Apache License 2.0", text: `TERMS AND CONDITIONS\n\n${"1. Definitions. \"License\" shall mean the terms and conditions for use. ".repeat(40)}\n\nhttp://www.apache.org/licenses/LICENSE-2.0` }] }),
        }[what];
        return does ? (does(), emit(state())) : emit({ type: "error", text: T("Unknown command", "أمر غير معروف"), technical: "ai" });
      },
    },
    forget_router() { its.saved = false; emit(state()); },
    plan() {}, // The same.
    routers() {}, // The test itself says what comes of it.
    settings(c) { for (const k of ["lang", "check_every_hours", "welcomed", "look"]) { if (k in c) { settings[k] = c[k]; } } emit(state()); },
    close_notice() { options.notice = null; emit(state()); },
    save_report() { emit({ type: "saved", path: "network-report-2026-12-30.html" }); },
    async ask_permission({ what }) { await wait(900); phone.permissions[what] = "granted"; emit({ type: "phone", ...phone }); },
    auto() {}, auto_stop() {}, // The tests say themselves what a run does.
    share_report() {}, share_router_check() {}, share_message() {}, open() {},
  };
  if (options.checked) {
    report = makeReport();
  }
  window.demoSent = sent;
  window.demoStory = Object.keys(SCENARIOS);
  window.ipc = { drawn(top, bottom, back, secret) { window.demoShell = { top, bottom, back, secret }; }, postMessage(text) {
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
