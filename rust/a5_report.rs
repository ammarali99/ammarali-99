//! Module A5: the Report Generator.
//!
//! Turns what the other engines saved into a short report a customer can read,
//! in English and in Arabic: is the network all right, what's wrong, what that
//! means, what to do, and what this app changed.
//!
//! It reads the scan (A1), the problems (A2), the fixes and undos (A3) and the
//! rollbacks (A4) from A6, and saves the report there. It never talks to the
//! other engines, and uses no internet: every text is a template in this file.
//!
//! VERSION: 0.9.0
//!
//! CHANGELOG
//! 0.11.0 -- What the app says before it taps in the settings, and words for a speed below the
//! subscription.
//! 0.10.0 -- Words for those repairs and for the backup.
//! 0.9.0 -- Words for the new questions, answers and signs, and for another Wi-Fi channel.
//!          Seven more drawings.
//! 0.8.0 -- The words for looking inside the router, for letting it connect again and for
//!          another DNS in it: questions, ends, history, and what the router says about its
//!          line. The question of the auto fix run says what is read there and what may change.
//! 0.7.0 -- The words of the auto fix run on a phone: its question, its steps, and how each of
//!          them and the whole run ended.
//!          Every step of a phone's report has the name of its drawing (`draw`): the card's own,
//!          else one found from the words. The router without power is three steps. "Come back
//!          to this app" and "Check again" are none any more: the page says and has that. The
//!          ready message greets the internet company by its name, if that's known.
//! 0.6.0 -- Words for a finished fault that a person can share (`describe_case`): each field
//!          in a sentence, so that it can be read before anything is sent. And the question
//!          what helped. On a phone: the words for what AI1 suggests to try next, and for
//!          the end, with whom to call (`describe_advice`).
//! 0.5.1 -- The history says "Restarted the router" only if it was. Words for a VPN that is
//!          on after a restart, and for 3 sign-ins that failed for whatever reason.
//! 0.5.0 -- The words for restarting the router from a phone. After a restart that
//!          didn't help, no step says to do that again.
//! 0.4.0 -- On a phone: A2's verdict comes first and takes the place of the problems
//!          it explains. It says who is at fault, how sure that is and why, asks one
//!          question if a look can tell more, and has a ready message for the
//!          internet or mobile company. Nothing changes for a computer.
//! 0.3.1 -- On a phone: a VPN or a setting that keeps this app offline, and other
//!          steps for a clock that's wrong although it's set automatically. Simpler
//!          words for lost messages, large messages, weak Wi-Fi, unsafe logins and
//!          a full network, and better Arabic. These are also on the computer.
//! 0.3.0 -- Texts for a phone, the buttons that lead to its settings, and the way
//!          from the phone to a website for the drawing.
//! 0.2.0 -- What was done is described from the changes themselves. A repair
//!          belongs to its check by number, not by time. A repair that was put
//!          back to an earlier check isn't "solved", and a problem that went away
//!          is, in the headline too. The history keeps everything Undo can reach.
//! 0.1.0 -- First version.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a6_cache.rs"]
mod a6_cache;

use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, FindingFilter, Fix, Snapshot};
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const VERSION: &str = "0.11.0";

/// The same text in both languages.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Text {
    pub en: String,
    pub ar: String,
}

fn t(en: impl Into<String>, ar: impl Into<String>) -> Text {
    Text { en: en.into(), ar: ar.into() }
}

#[derive(Clone, Copy, PartialEq, Debug, ValueEnum)]
pub enum Lang {
    En,
    Ar,
}

/// A name or number inside a sentence, marked so that it keeps its own
/// direction: without this "192.168.1.1" can come out backwards in Arabic.
fn own(v: &Value) -> String {
    let text = match v {
        Value::Null => "?".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    // Names come from other devices, so they may hold marks of their own.
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200E}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
        .collect();
    format!("\u{2068}{clean}\u{2069}")
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

// ---- The texts ----

/// How one kind of problem is explained.
pub struct Explained {
    pub title: Text,
    /// What it means for the customer.
    pub meaning: Text,
    /// What a person can do, in order.
    pub steps: Vec<Step>,
}

/// One thing to do. On a phone each has a drawing, one of `a2_rules::PICTURES`.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Step {
    #[serde(flatten)]
    pub text: Text,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<&'static str>,
}

impl From<Text> for Step {
    fn from(text: Text) -> Step {
        Step { text, picture: None }
    }
}

/// A step with its drawing.
fn draw(picture: &'static str, en: impl Into<String>, ar: impl Into<String>) -> Step {
    Step { text: t(en, ar), picture: Some(picture) }
}

/// Without power for a moment, in three steps with a drawing each.
fn unplug_router() -> [Step; 3] {
    [
        draw("plug_out", "Unplug the router and wait 30 seconds.", "افصل الراوتر عن الكهرباء وانتظر 30 ثانية."),
        draw("plug_in", "Plug it back in.", "أعد توصيله بالكهرباء."),
        draw("wait", "Wait 2 minutes until it has started.", "انتظر دقيقتين حتى يكتمل تشغيله."),
    ]
}

/// For who said what they pay for.
fn slower_than_paid(speed: &str, plan: &str) -> (Text, Text, Vec<Text>) {
    (
        t("The internet is slower than your subscription", "الإنترنت أبطأ من اشتراكك"),
        t(
            format!("The app measured {speed} Mbps. You pay for {plan} Mbps."),
            format!("قاس التطبيق {speed} ميغابت في الثانية، وأنت تدفع ثمن {plan} ميغابت."),
        ),
        vec![
            t(
                "Pause large downloads and updates on all devices, then check again.",
                "أوقف التحميلات والتحديثات الكبيرة في كل الأجهزة ثم افحص مرة أخرى.",
            ),
            restart_router(),
            t(
                "If it stays slow, tell your internet provider the measured speed.",
                "إذا بقي بطيئاً، أخبر شركة الإنترنت بالسرعة المقاسة.",
            ),
        ],
    )
}

fn restart_router() -> Text {
    t(
        "Unplug the router for 30 seconds, plug it back in, and wait 2 minutes.",
        "افصل الراوتر عن الكهرباء لمدة 30 ثانية، ثم أعد تشغيله وانتظر دقيقتين.",
    )
}

/// One step, and then the router without power for a moment.
fn with_unplugging(first: Step) -> Vec<Step> {
    std::iter::once(first).chain(unplug_router()).collect()
}

/// Explains one of A2's findings in plain words.
pub fn explain(finding: &Value) -> Explained {
    let on_phone = finding["evidence"]["device"] == "phone";
    match on_phone.then(|| explain_on_phone(finding)) {
        Some(Some(explained)) => explained,
        Some(None) => with_drawings(explain_for_all(finding)),
        None => explain_for_all(finding),
    }
}

/// The steps for everybody, with a drawing each. What's left without one is done in the
/// router's page.
fn with_drawings(mut explained: Explained) -> Explained {
    let restart = restart_router();
    explained.steps = (explained.steps.into_iter())
        .flat_map(|step| match step {
            step if step.text == restart => unplug_router().to_vec(),
            step => vec![Step { picture: Some(picture(&step.text.en).unwrap_or("browser")), ..step }],
        })
        .collect();
    explained
}

fn explain_for_all(finding: &Value) -> Explained {
    let target = own(&finding["target"]);
    let evidence = &finding["evidence"];
    let (title, meaning, steps) = match field(finding, "rule_id") {
        "wifi_radio_software_off" => (
            t("Wi-Fi is switched off", "الواي فاي مطفأ"),
            t(
                "Wi-Fi is turned off on this computer, so it can't join any wireless network.",
                "الواي فاي مطفأ في هذا الكمبيوتر، لذلك لا يمكنه الاتصال بأي شبكة لاسلكية.",
            ),
            vec![
                t("Turn off Airplane mode.", "أطفئ وضع الطيران."),
                t(
                    "Press the Wi-Fi key on the keyboard, often Fn with a key that shows an antenna.",
                    "اضغط زر الواي فاي في لوحة المفاتيح، وغالباً يكون Fn مع زر عليه رسم هوائي.",
                ),
            ],
        ),
        "wifi_radio_hardware_off" => (
            t("Wi-Fi is off by a switch on the computer", "الواي فاي مطفأ من مفتاح في الكمبيوتر"),
            t(
                "A physical switch or button on this computer turned Wi-Fi off. No program can turn it back on.",
                "يوجد مفتاح أو زر في الكمبيوتر نفسه أطفأ الواي فاي، ولا يمكن لأي برنامج تشغيله.",
            ),
            vec![t(
                "Look for a small Wi-Fi switch on the side or front of the computer and turn it on.",
                "ابحث عن مفتاح واي فاي صغير على جانب الكمبيوتر أو في مقدمته وشغّله.",
            )],
        ),
        "interface_disabled" => (
            t(format!("Network adapter {target} is turned off"), format!("كرت الشبكة {target} مطفأ")),
            t(
                "This computer can't use this connection until the adapter is turned on again.",
                "لا يمكن للكمبيوتر استخدام هذا الاتصال حتى يتم تشغيل الكرت من جديد.",
            ),
            vec![t(
                "Open the system's network settings and turn the adapter on.",
                "افتح إعدادات الشبكة في النظام وشغّل الكرت.",
            )],
        ),
        "interface_not_connected" => (
            t(format!("Nothing is connected to {target}"), format!("لا يوجد اتصال على {target}")),
            t(
                "This adapter is on, but there's no cable in it or no Wi-Fi network chosen. That's normal if you don't \
                 use it.",
                "هذا الكرت يعمل، لكن لا يوجد كيبل موصول به أو لم يتم اختيار شبكة واي فاي. هذا طبيعي إذا كنت لا تستخدمه.",
            ),
            vec![
                t(
                    "For a cable: push both ends in until they click, then try another cable or another port on the \
                     router.",
                    "إذا كان كيبلاً: ثبّت الطرفين جيداً حتى تسمع صوت التثبيت، ثم جرّب كيبلاً آخر أو منفذاً آخر في الراوتر.",
                ),
                t(
                    "For Wi-Fi: choose your network from the list and connect.",
                    "إذا كان واي فاي: اختر شبكتك من القائمة واتصل بها.",
                ),
            ],
        ),
        "gateway_not_found" => (
            t("No router was found", "لم يتم العثور على الراوتر"),
            t(
                "This computer isn't getting an address from a router, so it can't reach the internet.",
                "هذا الكمبيوتر لا يحصل على عنوان من الراوتر، لذلك لا يمكنه الوصول إلى الإنترنت.",
            ),
            vec![
                t(
                    "Check that the router has power and its lights are on.",
                    "تأكد أن الراوتر موصول بالكهرباء وأن أضواءه تعمل.",
                ),
                t(
                    "Check the cable, or that you're connected to your own Wi-Fi.",
                    "تأكد من الكيبل، أو من أنك متصل بشبكة الواي فاي الخاصة بك.",
                ),
                restart_router(),
            ],
        ),
        "gateway_unreachable" if finding["severity"] == "info" => (
            t("The router ignores test messages", "الراوتر يتجاهل رسائل الاختبار"),
            t(
                "Many routers do this on purpose. Your internet works, so there's nothing to do.",
                "تفعل ذلك أجهزة راوتر كثيرة عمداً. الإنترنت يعمل عندك، فلا داعي لفعل أي شيء.",
            ),
            vec![],
        ),
        "gateway_unreachable" => (
            t("The router doesn't answer", "الراوتر لا يستجيب"),
            t(
                "The router didn't answer any test message. It may be off, frozen, or no longer connected to this \
                 computer.",
                "لم يستجب الراوتر لأي رسالة اختبار. قد يكون مطفأً أو متوقفاً عن العمل، أو لم يعد متصلاً بهذا الكمبيوتر.",
            ),
            vec![
                t(
                    "Check that the router has power and its lights are on.",
                    "تأكد أن الراوتر موصول بالكهرباء وأن أضواءه تعمل.",
                ),
                restart_router(),
            ],
        ),
        "gateway_packet_loss" => {
            let loss = own(&evidence["gateway_latency"]["loss_percent"]);
            (
                t("The connection to the router is unstable", "الاتصال بالراوتر غير مستقر"),
                t(
                    format!(
                        "Part of what is sent to the router never arrives ({loss}% in this test). Pages may load slowly \
                         and calls may cut out."
                    ),
                    format!(
                        "جزء مما يُرسل إلى الراوتر لا يصل ({loss}% في هذا الفحص). قد تفتح الصفحات ببطء وقد تنقطع المكالمات."
                    ),
                ),
                vec![
                    t(
                        "On Wi-Fi: move closer to the router, away from microwaves and thick walls.",
                        "على الواي فاي: اقترب من الراوتر وابتعد عن المايكروويف والجدران السميكة.",
                    ),
                    t(
                        "On a cable: try another cable or another port on the router.",
                        "على الكيبل: جرّب كيبلاً آخر أو منفذاً آخر في الراوتر.",
                    ),
                ],
            )
        }
        "gateway_high_latency" => (
            t("The router answers slowly", "الراوتر يستجيب ببطء"),
            t(
                "Messages to your own router take longer than normal. The router may be busy, or the Wi-Fi signal weak.",
                "الرسائل إلى الراوتر تستغرق وقتاً أطول من الطبيعي. قد يكون الراوتر مشغولاً أو إشارة الواي فاي ضعيفة.",
            ),
            vec![t("Move closer to the router, or use a cable.", "اقترب من الراوتر أو استخدم كيبلاً."), restart_router()],
        ),
        "gateway_high_jitter" => (
            t("The connection isn't steady", "الاتصال غير ثابت"),
            t(
                "The time messages take to the router keeps changing. Voice and video calls may sound choppy.",
                "الوقت الذي تستغرقه الرسائل إلى الراوتر يتغير باستمرار. قد يتقطع الصوت والصورة في المكالمات.",
            ),
            vec![t("Move closer to the router, or use a cable.", "اقترب من الراوتر أو استخدم كيبلاً.")],
        ),
        "internet_unreachable" => {
            let router_answers = evidence["gateway_latency"]["received"].as_f64().is_some_and(|n| n > 0.0);
            let meaning = if router_answers {
                t(
                    "Your router works, but it has no internet. The cause is most likely the line or your internet \
                     provider.",
                    "الراوتر يعمل، لكن لا يصله إنترنت. السبب غالباً في الخط أو عند شركة الإنترنت.",
                )
            } else {
                t(
                    "Neither the internet nor the router could be reached. The cause is most likely inside your own \
                     network.",
                    "لا يمكن الوصول إلى الإنترنت ولا إلى الراوتر. السبب غالباً داخل شبكتك.",
                )
            };
            (
                t("There is no internet", "لا يوجد إنترنت"),
                meaning,
                vec![
                    t(
                        "Look at the router or fibre box: a red light, or a dark PON or Internet light, means the line \
                         is down.",
                        "انظر إلى الراوتر أو جهاز الفايبر: الضوء الأحمر، أو انطفاء ضوء PON أو Internet، يعني أن الخط مقطوع.",
                    ),
                    restart_router(),
                    t(
                        "If it's still down, call your internet provider and say that the router works but has no \
                         internet.",
                        "إذا بقي مقطوعاً، اتصل بشركة الإنترنت وأخبرهم أن الراوتر يعمل لكن بدون إنترنت.",
                    ),
                ],
            )
        }
        "ip_pool_near_exhaustion" => (
            t("The network is almost full", "الشبكة شبه ممتلئة"),
            t(
                "Nearly every address on this network is in use. New phones and computers may not be able to connect.",
                "معظم العناوين في هذه الشبكة مستخدمة. قد لا تتمكن هواتف أو أجهزة جديدة من الاتصال.",
            ),
            vec![
                t("Disconnect devices that aren't used.", "افصل الأجهزة غير المستخدمة."),
                t(
                    "In the router's page, let it serve more devices: make its address range (DHCP range) larger.",
                    "من صفحة إعدادات الراوتر، اسمح بعدد أكبر من الأجهزة: وسّع نطاق العناوين (DHCP).",
                ),
            ],
        ),
        "upnp_sanity_note" => (
            t("A note about the router", "ملاحظة عن الراوتر"),
            t(
                "The router reported something unusual about itself. This often means a second router or a fibre box \
                 sits in front of it, which is common and usually harmless.",
                "أرسل الراوتر معلومة غير معتادة عن نفسه. هذا يعني غالباً وجود راوتر ثانٍ أو جهاز فايبر قبله، وهو أمر شائع \
                 وغير ضار عادةً.",
            ),
            vec![],
        ),
        "telnet_open" => (
            t(
                format!("Device {target} can be entered in an unsafe way"),
                format!("الجهاز {target} فيه باب دخول غير آمن"),
            ),
            t(
                "Whoever manages this device can log in to it in an old way that doesn't hide the password. Somebody on \
                 your network could read it.",
                "يمكن الدخول إلى إعدادات هذا الجهاز بطريقة قديمة لا تخفي كلمة المرور. قد يقرؤها شخص آخر في شبكتك.",
            ),
            vec![t(
                "In that device's own settings page, turn off \"Telnet\". That's the name of the old way.",
                "من صفحة إعدادات ذلك الجهاز، أطفئ «Telnet»، وهو اسم هذه الطريقة القديمة.",
            )],
        ),
        "wifi_channel_recommendation" => {
            let channel = own(&evidence["channel_recommendation"]["recommended_channel"]);
            (
                t(
                    format!("Best Wi-Fi channel for {target}: {channel}"),
                    format!("أفضل قناة واي فاي لتردد {target}: {channel}"),
                ),
                t(
                    "This channel is the least crowded near you. Only worth changing if your Wi-Fi is slow.",
                    "هذه القناة هي الأقل ازدحاماً حولك. لا داعي للتغيير إلا إذا كان الواي فاي بطيئاً.",
                ),
                vec![t(
                    format!("In the router's Wi-Fi settings, set the channel to {channel}."),
                    format!("من إعدادات الواي فاي في الراوتر، اختر القناة {channel}."),
                )],
            )
        }
        "dns_not_configured" | "interface_dns_missing" => (
            t("The address book for websites (DNS) is missing", "خدمة أسماء المواقع (DNS) غير مضبوطة"),
            t(
                "This computer doesn't know whom to ask where a website is, so websites won't open by name.",
                "هذا الكمبيوتر لا يعرف أين يسأل عن عناوين المواقع، لذلك لن تفتح المواقع بأسمائها.",
            ),
            vec![
                restart_router(),
                t(
                    "If it's still broken, tell your internet provider that DNS isn't working.",
                    "إذا استمرت المشكلة، أخبر شركة الإنترنت أن DNS لا يعمل.",
                ),
            ],
        ),
        "dns_not_resolving" => (
            t("Websites can't be found by name", "لا يمكن العثور على المواقع بأسمائها"),
            t(
                "The internet itself works, but the service that turns names into addresses (DNS) doesn't answer. It \
                 looks as if the internet is down.",
                "الإنترنت نفسه يعمل، لكن خدمة تحويل الأسماء إلى عناوين (DNS) لا تستجيب، فيبدو وكأن الإنترنت مقطوع.",
            ),
            vec![
                restart_router(),
                t(
                    "If it's still broken, tell your internet provider that DNS isn't working.",
                    "إذا استمرت المشكلة، أخبر شركة الإنترنت أن DNS لا يعمل.",
                ),
            ],
        ),
        "firewall_blocking_connectivity" => (
            t("A firewall rule is blocking the connection", "قاعدة في جدار الحماية تمنع الاتصال"),
            t(
                format!("The rule {target} on this computer blocks traffic that the connection needs."),
                format!("القاعدة {target} في هذا الكمبيوتر تمنع بيانات يحتاجها الاتصال."),
            ),
            vec![t(
                "Open the firewall's settings, look for the rule named above, and switch it off if you don't know it.",
                "افتح إعدادات جدار الحماية وابحث عن القاعدة المذكورة أعلاه، وأطفئها إذا كنت لا تعرفها.",
            )],
        ),
        "rogue_dhcp_servers" => (
            t("Two devices act as the main router", "جهازان يعملان كراوتر رئيسي"),
            t(
                "More than one device hands out addresses on this network. Connections can drop at random.",
                "أكثر من جهاز يوزع العناوين في هذه الشبكة. قد ينقطع الاتصال بشكل عشوائي.",
            ),
            vec![
                t(
                    "Look for a second router or access point that was added to the network.",
                    "ابحث عن راوتر ثانٍ أو أكسس بوينت تمت إضافته إلى الشبكة.",
                ),
                t(
                    "Unplug it, or turn off DHCP in its settings page. Only the main router should have it on.",
                    "افصله، أو أطفئ DHCP من صفحة إعداداته. يجب أن يعمل DHCP في الراوتر الرئيسي فقط.",
                ),
            ],
        ),
        "duplicate_ip" => (
            t(format!("Two devices share the address {target}"), format!("جهازان يستخدمان نفس العنوان {target}")),
            t(
                "When two devices use one address, one or both lose their connection now and then.",
                "عندما يستخدم جهازان عنواناً واحداً، ينقطع الاتصال عن أحدهما أو كليهما من حين لآخر.",
            ),
            vec![t(
                "Restart both devices. If one has a fixed address, set it to automatic (DHCP).",
                "أعد تشغيل الجهازين. إذا كان لأحدهما عنوان ثابت، اجعله تلقائياً (DHCP).",
            )],
        ),
        "multiple_default_routes" => (
            t("Two connections are used at once", "يوجد اتصالان يعملان معاً"),
            t(
                "This computer has two ways to the internet, for example cable and Wi-Fi, and may switch between them.",
                "لدى هذا الكمبيوتر طريقان إلى الإنترنت، مثل الكيبل والواي فاي، وقد ينتقل بينهما.",
            ),
            vec![t(
                "If the connection is unreliable, turn off the one you don't need.",
                "إذا كان الاتصال غير مستقر، أطفئ الاتصال الذي لا تحتاجه.",
            )],
        ),
        "hosts_file_hijack" => (
            t("Something redirects websites on this computer", "هناك ما يحوّل المواقع في هذا الكمبيوتر"),
            t(
                format!("A system file sends {target} to a wrong address. Harmful programs sometimes do this."),
                format!("ملف في النظام يرسل {target} إلى عنوان خاطئ. بعض البرامج الضارة تفعل ذلك."),
            ),
            vec![t(
                "Scan the computer for viruses, because something changed its hosts file.",
                "افحص الكمبيوتر من الفيروسات، لأن شيئاً ما غيّر ملف hosts.",
            )],
        ),
        "proxy_configured" => (
            t("A proxy is turned on", "البروكسي مفعّل"),
            t(
                "Websites are opened through another computer (a proxy). If that computer is gone, websites stop \
                 opening.",
                "تُفتح المواقع عن طريق كمبيوتر آخر (بروكسي). إذا توقف ذلك الكمبيوتر، تتوقف المواقع عن الفتح.",
            ),
            vec![t(
                "Turn the proxy off in the system's network settings, unless your work needs it.",
                "أطفئ البروكسي من إعدادات الشبكة في النظام، إلا إذا كان عملك يحتاجه.",
            )],
        ),
        "vpn_active" => (
            t("A VPN is on", "يوجد VPN يعمل"),
            t(
                "Your traffic goes through a VPN. If websites don't open, the VPN may be the reason.",
                "يمر اتصالك عبر VPN. إذا لم تفتح المواقع فقد يكون هو السبب.",
            ),
            vec![t("Turn the VPN off and try again.", "أطفئ الـ VPN ثم حاول مرة أخرى.")],
        ),
        "pmtu_blackhole" => (
            t("Some pages and files get stuck", "بعض الصفحات والملفات تتوقف"),
            t(
                "Small pages open, but big ones or sent photos may get stuck halfway. Sending everything in smaller \
                 pieces usually solves it.",
                "تفتح الصفحات الصغيرة، لكن الكبيرة أو الصور المرسلة قد تتوقف في منتصف الطريق. إرسال البيانات في أجزاء أصغر يحل \
                 المشكلة عادةً.",
            ),
            vec![t(
                "In the router's internet (WAN) settings, change the number next to MTU to 1452, or to 1400.",
                "من إعدادات الإنترنت (WAN) في الراوتر، غيّر الرقم بجانب MTU إلى 1452 أو 1400.",
            )],
        ),
        "captive_portal" => (
            t("This network wants you to sign in first", "هذه الشبكة تطلب تسجيل الدخول أولاً"),
            t(
                "The network shows a sign-in page before it lets you online. That's common in hotels, cafes, and with \
                 some internet providers.",
                "تعرض الشبكة صفحة تسجيل دخول قبل السماح بالإنترنت. هذا شائع في الفنادق والمقاهي وعند بعض شركات الإنترنت.",
            ),
            vec![t(
                "Open a web browser, go to http://neverssl.com and sign in on the page that appears.",
                "افتح المتصفح وادخل إلى http://neverssl.com ثم سجّل الدخول في الصفحة التي تظهر.",
            )],
        ),
        "wifi_weak_signal" => (
            t("The Wi-Fi signal is weak", "إشارة الواي فاي ضعيفة"),
            t(
                "This computer hardly hears the router, so the connection is slow or drops.",
                "بالكاد يلتقط هذا الكمبيوتر إشارة الراوتر، لذلك يكون الاتصال بطيئاً أو ينقطع.",
            ),
            vec![t(
                "Move closer to the router, or place the router higher and in the open.",
                "اقترب من الراوتر، أو ضعه في مكان أعلى ومكشوف.",
            )],
        ),
        "wifi_power_saving_enabled" => (
            t("Wi-Fi power saving causes drops", "توفير طاقة الواي فاي يسبب انقطاعاً"),
            t(
                "This computer puts its Wi-Fi to sleep to save power, and the connection suffers from it.",
                "يُدخل هذا الكمبيوتر الواي فاي في وضع السكون لتوفير الطاقة، وهذا يؤثر على الاتصال.",
            ),
            vec![t(
                "Turn Wi-Fi power saving off in the system's power settings.",
                "أطفئ توفير طاقة الواي فاي من إعدادات الطاقة في النظام.",
            )],
        ),
        "wps_enabled" => (
            t("Your Wi-Fi has WPS turned on", "ميزة WPS مفعّلة في شبكتك"),
            t(
                "WPS is an easy way to join your Wi-Fi, but also an easy way for a stranger to break in.",
                "WPS طريقة سهلة للاتصال بشبكتك، لكنها تسهّل أيضاً على الغرباء اختراقها.",
            ),
            vec![t("In the router's Wi-Fi settings, turn WPS off.", "من إعدادات الواي فاي في الراوتر، أطفئ WPS.")],
        ),
        "clock_not_synced" => (
            t("This computer's clock may be wrong", "ساعة هذا الكمبيوتر قد تكون خاطئة"),
            t(
                "The clock isn't checked against the internet. With a wrong time, safe websites and banking pages \
                 refuse to open.",
                "لا تتم مقارنة الساعة مع الإنترنت. إذا كان الوقت خاطئاً، ترفض المواقع الآمنة وصفحات البنوك أن تفتح.",
            ),
            vec![t(
                "Open the date and time settings and turn on setting the time automatically.",
                "افتح إعدادات التاريخ والوقت وفعّل ضبط الوقت تلقائياً.",
            )],
        ),
        "throughput_critically_low"
            if evidence["throughput"]["plan_mbps"].is_number()
                && evidence["throughput"]["mbps"].as_f64().is_some_and(|mbps| mbps >= 1.0) =>
        {
            slower_than_paid(&own(&evidence["throughput"]["mbps"]), &own(&evidence["throughput"]["plan_mbps"]))
        }
        "throughput_critically_low" => {
            let speed = own(&evidence["throughput"]["mbps"]);
            (
                t("The internet is extremely slow", "الإنترنت بطيء جداً"),
                t(
                    format!("The measured download speed was only {speed} Mbps. That's too slow for almost anything."),
                    format!("كانت سرعة التحميل المقاسة {speed} ميغابت فقط، وهي بطيئة جداً لأي استخدام تقريباً."),
                ),
                vec![
                    t(
                        "Pause large downloads and updates on all devices, then check again.",
                        "أوقف التحميلات والتحديثات الكبيرة في كل الأجهزة ثم افحص مرة أخرى.",
                    ),
                    restart_router(),
                    t(
                        "If it stays slow, tell your internet provider the measured speed.",
                        "إذا بقي بطيئاً، أخبر شركة الإنترنت بالسرعة المقاسة.",
                    ),
                ],
            )
        }
        // A newer rule than this file knows. Better A2's own words than nothing.
        _ => (
            t(field(finding, "summary"), field(finding, "summary")),
            t("There is no simpler explanation for this one yet.", "لا يوجد شرح أبسط لهذه المشكلة حتى الآن."),
            vec![],
        ),
    };
    Explained { title, meaning, steps: steps.into_iter().map(Step::from).collect() }
}

/// The quietest channel, as A2 found it.
fn best_channel(finding: &Value) -> Text {
    let best = own(&finding["evidence"]["best_channel"]);
    t(format!("Best channel for you: {best}."), format!("أفضل قناة لك: {best}."))
}

/// The same on a phone, where it differs: other places for the settings, no
/// cables, and nothing the app could change by itself.
fn explain_on_phone(finding: &Value) -> Option<Explained> {
    let evidence = &finding["evidence"];
    let closer = || {
        draw(
            "closer",
            "Move closer to the router, away from microwaves and thick walls.",
            "اقترب من الراوتر وابتعد عن المايكروويف والجدران السميكة.",
        )
    };
    let lights = || {
        draw(
            "lights",
            "Check that the router has power and its lights are on.",
            "تأكد أن الراوتر موصول بالكهرباء وأن أضواءه تعمل.",
        )
    };
    let details = || {
        draw(
            "wifi_list",
            "Tap your network, then the gear or pencil. On some phones it's under Advanced.",
            "اضغط على شبكتك، ثم على رمز الترس أو القلم. في بعض الهواتف تجده في «خيارات متقدمة».",
        )
    };
    let on_mobile = evidence["connection"] == "mobile";
    let restart_mobile = || {
        draw(
            "airplane",
            "Turn airplane mode on, wait 10 seconds, and turn it off again.",
            "شغّل وضع الطيران وانتظر 10 ثوانٍ ثم أطفئه.",
        )
    };
    let (title, meaning, steps) = match field(finding, "rule_id") {
        "phone_airplane_mode" => (
            t("Airplane mode is on", "وضع الطيران مفعّل"),
            t(
                "Your phone has switched off every connection, so nothing can reach the internet.",
                "أوقف هاتفك كل الاتصالات، لذلك لا يصل أي شيء إلى الإنترنت.",
            ),
            vec![draw(
                "airplane",
                "Tap the switch next to Airplane mode, so that it's off.",
                "اضغط المفتاح بجانب وضع الطيران حتى ينطفئ.",
            )],
        ),
        "wifi_radio_software_off" => (
            t("Wi-Fi is switched off", "الواي فاي مطفأ"),
            if finding["severity"] == "info" {
                t(
                    "You're using another connection now. That's fine, but your Wi-Fi and router weren't checked.",
                    "أنت تستخدم اتصالاً آخر الآن. لا بأس بذلك، لكن لم يتم فحص الواي فاي والراوتر.",
                )
            } else {
                t(
                    "Wi-Fi is turned off on this phone, so it can't join your network.",
                    "الواي فاي مطفأ في هذا الهاتف، لذلك لا يمكنه الاتصال بشبكتك.",
                )
            },
            vec![
                draw("switch", "Tap the switch next to Wi-Fi.", "اضغط المفتاح بجانب الواي فاي."),
                draw(
                    "wifi_list",
                    "If the phone doesn't join by itself, tap the name of your network.",
                    "إذا لم يتصل الهاتف وحده، اضغط على اسم شبكتك.",
                ),
            ],
        ),
        "phone_not_connected" => (
            t("The phone isn't connected to any network", "الهاتف غير متصل بأي شبكة"),
            t(
                "Wi-Fi is on, but the phone hasn't joined a network. Perhaps the router is off or too far away, or the \
                 password was changed.",
                "الواي فاي يعمل، لكن الهاتف لم يتصل بأي شبكة. ربما الراوتر مطفأ أو بعيد، أو تغيرت كلمة المرور.",
            ),
            vec![
                draw(
                    "wifi_list",
                    "Tap the name of your network, and type its password if the phone asks.",
                    "اضغط على اسم شبكتك، واكتب كلمة المرور إذا طلبها الهاتف.",
                ),
                draw(
                    "closer",
                    "If it isn't in the list: check that the router has power, and move closer to it.",
                    "إذا لم تجدها في القائمة: تأكد أن الراوتر موصول بالكهرباء، واقترب منه.",
                ),
            ],
        ),
        "phone_on_mobile_data" => (
            t("The phone uses mobile data", "الهاتف يستخدم بيانات الموبايل"),
            t(
                "It isn't on a Wi-Fi now. That's fine, but your Wi-Fi and router weren't checked.",
                "الهاتف ليس على شبكة واي فاي الآن. لا بأس بذلك، لكن لم يتم فحص الواي فاي والراوتر.",
            ),
            vec![draw(
                "wifi_list",
                "To check your Wi-Fi, tap the name of your network.",
                "لفحص الواي فاي، اضغط على اسم شبكتك.",
            )],
        ),
        "phone_mobile_data_off" => (
            t("Mobile data is off", "بيانات الموبايل مطفأة"),
            t(
                "The phone has no Wi-Fi now and may not use mobile data.",
                "الهاتف بدون واي فاي الآن، ولا يُسمح له باستخدام بيانات الموبايل.",
            ),
            vec![draw("switch", "Tap the switch next to Mobile data.", "اضغط المفتاح بجانب بيانات الموبايل.")],
        ),
        "phone_fixed_address" => (
            t("The address of this phone was set by hand", "عنوان هذا الهاتف مضبوط يدوياً"),
            t(
                "Neither the router nor the internet answers. The address set for this Wi-Fi may be from another \
                 network.",
                "لا يستجيب الراوتر ولا الإنترنت. قد يكون العنوان المضبوط لهذه الشبكة خاصاً بشبكة أخرى.",
            ),
            vec![
                details(),
                draw("switch", "Set \"IP settings\" to DHCP, and save.", "اجعل «إعدادات IP» على DHCP، ثم احفظ."),
            ],
        ),
        "phone_private_dns_broken" => (
            t("A setting on this phone stops websites", "أحد إعدادات هذا الهاتف يمنع فتح المواقع"),
            t(
                "The internet works, but the phone looks for websites with the help of a server that somebody typed in \
                 (Private DNS), and that doesn't work.",
                "الإنترنت يعمل، لكن الهاتف يبحث عن المواقع بمساعدة خادم كتبه شخص ما في الإعدادات (DNS الخاص)، وهذا لا يعمل.",
            ),
            vec![
                draw(
                    "switch",
                    "Tap Private DNS. On Samsung it's under Connections, More connection settings.",
                    "اضغط على «DNS الخاص». في هواتف سامسونج تجده في «الاتصالات» ثم «المزيد من إعدادات الاتصال».",
                ),
                draw("switch", "Choose Automatic, and save.", "اختر «تلقائي» ثم احفظ."),
            ],
        ),
        "phone_vpn_lock" => (
            t("A setting on this phone keeps this app offline", "أحد إعدادات هذا الهاتف يمنع هذا التطبيق من الاتصال"),
            t(
                "The phone is connected, but lets this app through only with a VPN, and that isn't running. Your router \
                 is probably fine, but it couldn't be checked.",
                "الهاتف متصل، لكنه لا يسمح لهذا التطبيق بالاتصال إلا عبر VPN، وهو لا يعمل الآن. الراوتر سليم على الأغلب، لكن لم \
                 يتمكن التطبيق من فحصه.",
            ),
            vec![
                draw(
                    "switch",
                    "Tap the gear next to the VPN. Turn off \"Always-on VPN\" and \"Block connections without VPN\".",
                    "اضغط على رمز الترس بجانب VPN. أطفئ «VPN دائم التشغيل» و«حظر الاتصالات بدون VPN».",
                ),
                draw("switch", "If you need the VPN, turn it on instead.", "إذا كنت تحتاج إلى VPN، فشغّله بدلاً من ذلك."),
                draw(
                    "switch",
                    "If there's no VPN: the phone's settings for this app may forbid it to use Wi-Fi. Allow it there.",
                    "إذا لم تجد أي VPN، فقد تكون إعدادات هذا التطبيق في الهاتف تمنعه من استخدام الواي فاي. اسمح له بذلك.",
                ),
            ],
        ),
        "phone_app_blocked" => (
            t("Something on this phone keeps this app offline", "شيء ما في هذا الهاتف يمنع هذا التطبيق من الاتصال"),
            t(
                "The phone is connected, but this app gets no answer from anywhere, not even from nearby. A setting for \
                 this app is the likeliest reason. Your network is probably fine.",
                "الهاتف متصل، لكن هذا التطبيق لا يحصل على رد من أي مكان. السبب على الأغلب إعداد خاص بهذا التطبيق، وشبكتك سليمة على \
                 الأغلب.",
            ),
            vec![
                draw(
                    "switch",
                    "Look for \"Mobile data\" or \"Data usage\", and allow Wi-Fi and mobile data for this app.",
                    "ابحث عن «بيانات الموبايل» أو «استخدام البيانات»، واسمح لهذا التطبيق باستخدام الواي فاي وبيانات الموبايل.",
                ),
                draw(
                    "switch",
                    "If you have an app that blocks the internet for others, allow this one there.",
                    "إذا كان عندك تطبيق يمنع الإنترنت عن التطبيقات الأخرى، فاسمح لهذا التطبيق من خلاله.",
                ),
            ],
        ),
        "phone_data_saver" => (
            t("Data Saver is on", "توفير البيانات مفعّل"),
            t(
                "Apps get no data while they're closed, so messages may come late. It's a choice, not a fault.",
                "لا تحصل التطبيقات المغلقة على بيانات، لذلك قد تتأخر الرسائل. هذا اختيار وليس عطلاً.",
            ),
            vec![draw(
                "switch",
                "If you don't want it, tap Data Saver and turn it off.",
                "إذا كنت لا تريده، اضغط على «توفير البيانات» وأطفئه.",
            )],
        ),
        "phone_wifi_open" => (
            t("This Wi-Fi isn't protected", "شبكة الواي فاي هذه غير محمية"),
            t(
                "It has no password, or an old kind of protection that's easy to break. Anybody nearby can use it.",
                "لا توجد لها كلمة مرور، أو أن حمايتها قديمة ويسهل كسرها. يمكن لأي شخص قريب استخدامها.",
            ),
            vec![
                draw(
                    "browser",
                    "If it's your own: in the router's Wi-Fi settings, choose WPA2 or WPA3 and set a password.",
                    "إذا كانت شبكتك: من إعدادات الواي فاي في الراوتر، اختر WPA2 أو WPA3 وضع كلمة مرور.",
                ),
                draw(
                    "switch",
                    "If it isn't: do your banking on mobile data instead.",
                    "إذا لم تكن شبكتك: استخدم بيانات الموبايل للأمور البنكية.",
                ),
            ],
        ),
        "phone_android_unsure" => (
            t("Your phone may be using mobile data for nothing", "قد يستهلك هاتفك بيانات الموبايل بدون داعٍ"),
            t(
                "This Wi-Fi has internet, but your phone thinks it hasn't. So it may use your mobile data instead.",
                "الإنترنت يعمل على هذا الواي فاي، لكن هاتفك يظن أنه لا يعمل، لذلك قد يستخدم بيانات الموبايل بدلاً منه.",
            ),
            vec![draw("switch", "Turn Wi-Fi off and on again.", "أطفئ الواي فاي ثم شغّله من جديد.")],
        ),
        "gateway_not_found" => (
            t("The phone got no address from the router", "لم يحصل الهاتف على عنوان من الراوتر"),
            t(
                "The phone is on the Wi-Fi, but the router didn't let it in completely, so there's no internet.",
                "الهاتف على شبكة الواي فاي، لكن الراوتر لم يكمل الاتصال، لذلك لا يوجد إنترنت.",
            ),
            with_unplugging(draw(
                "switch",
                "Turn Wi-Fi off, wait 5 seconds, and turn it on again.",
                "أطفئ الواي فاي وانتظر 5 ثوانٍ ثم شغّله من جديد.",
            )),
        ),
        "gateway_unreachable" if finding["severity"] != "info" => (
            t("The router doesn't answer", "الراوتر لا يستجيب"),
            t(
                "The phone is on the Wi-Fi, but nothing came back from the router, and there's no internet. The router \
                 may be frozen.",
                "الهاتف على شبكة الواي فاي، لكن لم يصل أي رد من الراوتر ولا يوجد إنترنت. قد يكون الراوتر متوقفاً عن العمل.",
            ),
            with_unplugging(lights()),
        ),
        "gateway_packet_loss" => (explain_for_all(finding).title, explain_for_all(finding).meaning, vec![closer()]),
        "gateway_high_latency" => {
            (explain_for_all(finding).title, explain_for_all(finding).meaning, with_unplugging(closer()))
        }
        "gateway_high_jitter" => (explain_for_all(finding).title, explain_for_all(finding).meaning, vec![closer()]),
        "internet_unreachable" if on_mobile => (
            t("There is no internet", "لا يوجد إنترنت"),
            t(
                "The phone is on mobile data, and nothing gets through. The signal may be weak, or your data used up.",
                "الهاتف على بيانات الموبايل، لكن لا يمر أي شيء. قد تكون الإشارة ضعيفة أو انتهت باقة الإنترنت.",
            ),
            vec![
                restart_mobile(),
                draw("open_place", "Go near a window or to an open place.", "اقترب من نافذة أو اذهب إلى مكان مفتوح."),
                draw(
                    "call",
                    "Ask your mobile company whether you still have data.",
                    "اسأل شركة الاتصالات إن كان لديك رصيد إنترنت متبقٍ.",
                ),
            ],
        ),
        "internet_unreachable" => {
            let mut meaning = t(
                "Your Wi-Fi works and the router answers, but it has no internet. The cause is most likely the line or \
                 your internet provider.",
                "الواي فاي يعمل والراوتر يستجيب، لكن لا يصله إنترنت. السبب غالباً في الخط أو عند شركة الإنترنت.",
            );
            if evidence["mobile_instead"] == true {
                meaning.en += " Meanwhile your phone uses mobile data.";
                meaning.ar += " في هذه الأثناء يستخدم هاتفك بيانات الموبايل.";
            }
            (t("There is no internet", "لا يوجد إنترنت"), meaning, with_drawings(explain_for_all(finding)).steps)
        }
        "wifi_channel_recommendation" => {
            // A2 writes the band as "2.4ghz".
            let mut finding = finding.clone();
            finding["target"] = json!(field(&finding, "target").replace("ghz", " GHz"));
            let mut its = with_drawings(explain_for_all(&finding));
            its.meaning = t(
                "Fewer of your neighbours' networks are on this channel, so they disturb yours less there.",
                "عدد أقل من شبكات الجيران على هذه القناة، لذلك تزعج شبكتك أقل هناك.",
            );
            return Some(its);
        }
        "ip_pool_near_exhaustion" => (
            t("The network is almost full", "الشبكة شبه ممتلئة"),
            t(
                "Nearly every address on this network is in use. Another phone or device may not be able to connect.",
                "معظم العناوين في هذه الشبكة مستخدمة. قد لا يتمكن هاتف أو جهاز آخر من الاتصال.",
            ),
            with_drawings(explain_for_all(finding)).steps,
        ),
        "dns_not_configured" => (
            t("The address book for websites (DNS) is missing", "خدمة أسماء المواقع (DNS) غير مضبوطة"),
            t(
                "This phone doesn't know whom to ask where a website is, so websites won't open by name.",
                "هذا الهاتف لا يعرف أين يسأل عن عناوين المواقع، لذلك لن تفتح المواقع بأسمائها.",
            ),
            vec![
                draw("wifi_list", "Tap your network and choose Forget.", "اضغط على شبكتك واختر «نسيان الشبكة»."),
                draw("wifi_list", "Join it again with its password.", "اتصل بها من جديد بكلمة المرور."),
            ],
        ),
        "dns_not_resolving" if on_mobile => (
            explain_for_all(finding).title,
            explain_for_all(finding).meaning,
            vec![
                restart_mobile(),
                draw(
                    "call",
                    "If it's still broken, tell your mobile company that DNS isn't working.",
                    "إذا استمرت المشكلة، أخبر شركة الاتصالات أن DNS لا يعمل.",
                ),
            ],
        ),
        "wifi_crowded" => (
            t("Your Wi-Fi channel is crowded", "قناة الواي فاي عندك مزدحمة"),
            t(
                format!("Many neighbours use the same channel. {}", best_channel(finding).en),
                format!("كثير من الجيران يستخدمون نفس القناة. {}", best_channel(finding).ar),
            ),
            std::iter::once(draw(
                "two_names",
                "If your network has a second name with 5G, join that one.",
                "إذا كان لشبكتك اسم ثانٍ فيه 5G، فاتصل به.",
            ))
            .chain(unplug_router())
            .collect(),
        ),
        "proxy_configured" => (
            t("This Wi-Fi uses a proxy", "شبكة الواي فاي هذه تستخدم بروكسي"),
            t(
                "Websites are opened through another device (a proxy). If that device is gone, websites stop opening.",
                "تُفتح المواقع عن طريق جهاز آخر (بروكسي). إذا توقف ذلك الجهاز، تتوقف المواقع عن الفتح.",
            ),
            vec![
                details(),
                draw(
                    "switch",
                    "Set Proxy to None, and save. Leave it as it is if your work or school needs it.",
                    "اجعل «البروكسي» على «بدون» ثم احفظ. اتركه كما هو إذا كان عملك أو مدرستك تحتاجه.",
                ),
            ],
        ),
        "vpn_active" if finding["severity"] == "critical" => (
            t("A VPN is on, and nothing gets through", "يوجد VPN يعمل ولا يمر شيء"),
            t(
                "Everything goes through a VPN, and there's no internet. The VPN is the first thing to try. While it's on, \
                 your router can't be checked.",
                "يمر كل شيء عبر VPN ولا يوجد إنترنت. ابدأ بإطفاء الـ VPN، فلا يمكن فحص الراوتر وهو يعمل.",
            ),
            vec![draw(
                "switch",
                "Turn the VPN off, here or in the VPN's own app.",
                "أطفئ الـ VPN من هنا أو من تطبيقه الخاص.",
            )],
        ),
        "vpn_active" => (
            t("A VPN is on", "يوجد VPN يعمل"),
            t(
                "Your traffic goes through a VPN, so your Wi-Fi and router couldn't be checked. If websites don't open, \
                 the VPN may be the reason.",
                "يمر اتصالك عبر VPN، لذلك لم يتم فحص الواي فاي والراوتر. إذا لم تفتح المواقع فقد يكون هو السبب.",
            ),
            vec![draw(
                "switch",
                "Turn the VPN off, here or in the VPN's own app.",
                "أطفئ الـ VPN من هنا أو من تطبيقه الخاص.",
            )],
        ),
        "captive_portal" => (
            explain_for_all(finding).title,
            explain_for_all(finding).meaning,
            vec![
                draw(
                    "wifi_list",
                    "Tap the name of your network. The sign-in page opens.",
                    "اضغط على اسم شبكتك، فتفتح صفحة تسجيل الدخول.",
                ),
                draw(
                    "browser",
                    "If it doesn't, pull down from the top of the screen and tap \"Sign in to network\".",
                    "إذا لم تفتح، اسحب من أعلى الشاشة واضغط على «تسجيل الدخول إلى الشبكة».",
                ),
                draw("browser", "Fill in the page, or tap Accept.", "املأ الصفحة، أو اضغط موافق."),
            ],
        ),
        "wifi_weak_signal" => (
            t("The Wi-Fi signal is weak", "إشارة الواي فاي ضعيفة"),
            t(
                "You're far from the router, or something is in between. The internet is slow here or stops at times.",
                "أنت بعيد عن الراوتر أو يوجد حاجز بينكما، لذلك يكون الإنترنت هنا بطيئاً أو ينقطع أحياناً.",
            ),
            with_drawings(explain_for_all(finding)).steps,
        ),
        "clock_not_synced" => (
            t("This phone's clock is wrong", "ساعة هذا الهاتف خاطئة"),
            t(
                "It's more than 5 minutes off. With a wrong time, safe websites and banking apps refuse to work.",
                "الفرق أكثر من 5 دقائق. إذا كان الوقت خاطئاً، ترفض المواقع الآمنة وتطبيقات البنوك أن تعمل.",
            ),
            vec![
                if evidence["auto_time"] == true {
                    draw(
                        "switch",
                        "Turn setting the time automatically off and on again. If that doesn't help, set the time by hand.",
                        "أطفئ ضبط الوقت تلقائياً ثم فعّله من جديد. إذا لم يفد ذلك، اضبط الوقت يدوياً.",
                    )
                } else {
                    draw("switch", "Turn on setting the time automatically.", "فعّل ضبط الوقت تلقائياً.")
                },
                draw("switch", "Check that the time zone is right too.", "تأكد أيضاً من صحة المنطقة الزمنية."),
            ],
        ),
        _ => return None,
    };
    Some(Explained { title, meaning, steps })
}

/// The question before the app restarts the router.
pub struct Restart {
    /// The button, and the yes.
    pub button: Text,
    pub what: Text,
    /// What it means for the people at home.
    pub about: Text,
}

pub fn describe_restart() -> Restart {
    Restart {
        button: t("Restart the router", "أعد تشغيل الراوتر"),
        what: t("Restart the router now?", "هل تريد إعادة تشغيل الراوتر الآن؟"),
        about: t(
            "Everyone on this Wi-Fi will be offline for about 3 minutes. No setting is changed.",
            "سينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. لن يتغير أي إعداد.",
        ),
    }
}

/// The question before something else in the router. `action` is A3's name for it. For a restart
/// it's `describe_restart`.
pub fn describe_in_router(action: &str) -> Restart {
    match action {
        "reconnect_line" => Restart {
            button: t("Connect the router again", "أعد اتصال الراوتر"),
            what: t("Let the router connect to the internet again?", "هل تريد أن يتصل الراوتر بالإنترنت من جديد؟"),
            about: t(
                "Everyone on this Wi-Fi will be offline for about 1 minute, or 3 if the router has to restart. No setting \
                 is changed.",
                "سينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي دقيقة، أو 3 دقائق إذا احتاج الراوتر إلى إعادة التشغيل. \
                 لن يتغير أي إعداد.",
            ),
        },
        "router_dns" => Restart {
            button: t("Give the router another DNS", "ضع DNS آخر في الراوتر"),
            what: t("Change the DNS in the router?", "هل تريد تغيير DNS في الراوتر؟"),
            about: t(
                "DNS finds websites by their name. The app keeps the present one in mind and sets another. Then the \
                 router restarts, so everyone on this Wi-Fi is offline for about 3 minutes. If it doesn't help, the app \
                 puts the earlier one back. You can also do that later, in History.",
                "خدمة DNS تجد المواقع بأسمائها. يحفظ التطبيق الإعداد الحالي ويضع غيره. ثم يعيد الراوتر التشغيل، فينقطع \
                 الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. إذا لم يفد ذلك، يعيد التطبيق الإعداد السابق. ويمكنك أن \
                 تفعل ذلك لاحقاً من السجل.",
            ),
        },
        "router_dns_back" => Restart {
            button: t("Put it back", "أعده كما كان"),
            what: t("Put the router's earlier DNS back?", "هل تريد إعادة DNS السابق في الراوتر؟"),
            about: t(
                "The router restarts after that, so everyone on this Wi-Fi is offline for about 3 minutes.",
                "يعيد الراوتر التشغيل بعد ذلك، فينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق.",
            ),
        },
        "wifi_channel" => Restart {
            button: t("Change the Wi-Fi channel", "غيّر قناة الواي فاي"),
            what: t("Move your Wi-Fi to a quieter channel?", "هل تريد نقل شبكتك إلى قناة أهدأ؟"),
            about: t(
                "A channel is like a road, and your neighbours' networks are on the same one. The app keeps the present \
                 channel in mind and sets another in the router. The Wi-Fi is gone for a few seconds, then the phone joins \
                 it again. If it isn't better, the app puts the earlier channel back. You can also do that later, in \
                 History. The name and the password of the Wi-Fi stay the same.",
                "القناة مثل الطريق، وشبكات الجيران على الطريق نفسه. يحفظ التطبيق القناة الحالية ويضع غيرها في الراوتر. \
                 تختفي الشبكة بضع ثوانٍ ثم يتصل بها الهاتف من جديد. إذا لم تتحسن، يعيد التطبيق القناة السابقة. ويمكنك أن تفعل \
                 ذلك لاحقاً من السجل. اسم الشبكة وكلمة مرورها لا يتغيران.",
            ),
        },
        "wifi_channel_back" => Restart {
            button: t("Put it back", "أعدها كما كانت"),
            what: t("Put the earlier Wi-Fi channel back?", "هل تريد إعادة قناة الواي فاي السابقة؟"),
            about: t(
                "The Wi-Fi is gone for a few seconds, then the phone joins it again.",
                "تختفي الشبكة بضع ثوانٍ ثم يتصل بها الهاتف من جديد.",
            ),
        },
        "wps_off" => Restart {
            button: t("Switch WPS off", "أطفئ WPS"),
            what: t("Switch WPS off in the router?", "هل تريد إطفاء WPS في الراوتر؟"),
            about: t(
                "Then a stranger can't use it to get into your Wi-Fi. The name and the password of the Wi-Fi stay the \
                 same. Only the WPS button on the router doesn't work any more. The Wi-Fi may be gone for a few seconds. \
                 In History you can switch it on again.",
                "عندها لا يستطيع غريب أن يدخل شبكتك عن طريقه. اسم الشبكة وكلمة مرورها لا يتغيران. فقط زر WPS على الراوتر \
                 لا يعمل بعد ذلك. قد تختفي الشبكة بضع ثوانٍ. يمكنك تشغيله من جديد من السجل.",
            ),
        },
        "wps_off_back" => Restart {
            button: t("Switch it on again", "شغّله من جديد"),
            what: t("Switch WPS on again in the router?", "هل تريد تشغيل WPS في الراوتر من جديد؟"),
            about: t(
                "The WPS button on the router works again then. It's also an easy way in for a stranger.",
                "عندها يعمل زر WPS على الراوتر من جديد، لكنه طريقة سهلة أيضاً لدخول الغرباء.",
            ),
        },
        "router_dhcp" => Restart {
            button: t("Let the router give out addresses", "اجعل الراوتر يوزع العناوين"),
            what: t("Let the router give out addresses again?", "هل تريد أن يوزع الراوتر العناوين من جديد؟"),
            about: t(
                "Without that, no new device can join. Say no if another router at home gives the addresses. In History \
                 you can switch it off again.",
                "من دون ذلك لا يستطيع أي جهاز جديد الاتصال. لا توافق إذا كان راوتر آخر في البيت يوزع العناوين. يمكنك \
                 إطفاء ذلك من السجل.",
            ),
        },
        "router_dhcp_back" => Restart {
            button: t("Put it back", "أعده كما كان"),
            what: t("Stop the router from giving out addresses?", "هل تريد أن يتوقف الراوتر عن توزيع العناوين؟"),
            about: t(
                "Then new devices can only join if another router gives them an address.",
                "عندها لا تستطيع الأجهزة الجديدة الاتصال إلا إذا أعطاها راوتر آخر عنواناً.",
            ),
        },
        _ => describe_restart(),
    }
}

/// How something in the router ended, or why nothing was done. `reason` is a word of `Trouble`,
/// or one of `RESTART_ENDS` or `ROUTER_ENDS` in A3.
pub fn describe_router_end(action: &str, reason: &str) -> Text {
    let end = describe_end_inside(action, reason);
    // Nobody saw how it went, but the change may be in the router.
    let unseen = ["not_back", "other_network", "vpn_on", "cut_off"].contains(&reason);
    let way_back = match action {
        "router_dns" if unseen => t(
            "If the router has another DNS now, you can put the earlier one back in History.",
            "إذا أصبح في الراوتر DNS آخر، يمكنك إعادة السابق من السجل.",
        ),
        "wifi_channel" if unseen => t(
            "If the Wi-Fi is on another channel now, you can put the earlier one back in History.",
            "إذا أصبحت الشبكة على قناة أخرى، يمكنك إعادة السابقة من السجل.",
        ),
        "wps_off" | "router_dhcp" if unseen => t(
            "If the setting in the router has changed, you can put it back in History.",
            "إذا تغيّر الإعداد في الراوتر، يمكنك إعادته من السجل.",
        ),
        _ => return end,
    };
    t(format!("{} {}", end.en, way_back.en), format!("{} {}", end.ar, way_back.ar))
}

fn describe_end_inside(action: &str, reason: &str) -> Text {
    match (action, reason) {
        ("restart_router", reason) => describe_restart_end(reason),
        ("router_dns", "solved") => t(
            "The router has another DNS now, and the internet works again. In History you can put the earlier one back.",
            "في الراوتر الآن DNS آخر، وعاد الإنترنت للعمل. يمكنك إعادة السابق من السجل.",
        ),
        ("router_dns_back", "dns_back") => t("The router has its earlier DNS again.", "عاد DNS السابق إلى الراوتر."),
        ("wifi_channel_back", "channel_back") => {
            t("The Wi-Fi is on its earlier channel again.", "عادت شبكة الواي فاي إلى قناتها السابقة.")
        }
        (_, "channel_better") => t(
            "The Wi-Fi is on a quieter channel now, and it's better. In History you can put the earlier one back.",
            "شبكتك الآن على قناة أهدأ وأصبحت أفضل. يمكنك إعادة القناة السابقة من السجل.",
        ),
        ("wps_off", "switched") => t(
            "WPS is off in the router. Strangers can't use it any more.",
            "أُطفئ WPS في الراوتر. لم يعد الغرباء يستطيعون استخدامه.",
        ),
        ("wps_off_back", "switch_back") => t("WPS is on again in the router.", "عاد WPS للعمل في الراوتر."),
        ("router_dhcp_back", "switch_back") => {
            t("The router gives out no addresses, as before.", "لا يوزع الراوتر العناوين، كما كان سابقاً.")
        }
        (_, "switched") => t(
            "The router gives out addresses again. Try now to join with the other device.",
            "عاد الراوتر إلى توزيع العناوين. جرّب الآن أن تتصل بالجهاز الآخر.",
        ),
        (_, "switch_back") => t(
            "The router didn't keep the new setting, so it's as it was before.",
            "لم يحتفظ الراوتر بالإعداد الجديد، فبقي كما كان سابقاً.",
        ),
        (_, "switch_unknown") => t(
            "The router answered strangely, so the app can't tell how this setting is now. Look at its settings page.",
            "كان رد الراوتر غريباً، لذلك لا يعرف التطبيق حالة هذا الإعداد الآن. انظر في صفحة إعداداته.",
        ),
        (_, "switch_other") => t(
            "Somebody else has changed this setting since then, so the app left it as it is.",
            "غيّر شخص آخر هذا الإعداد بعد ذلك، فتركه التطبيق كما هو.",
        ),
        (_, "channel_quieter") => t(
            "The Wi-Fi is on a quieter channel now, and works as well as before. In History you can put the earlier one back.",
            "شبكتك الآن على قناة أهدأ وتعمل جيداً كما كانت. يمكنك إعادة القناة السابقة من السجل.",
        ),
        (_, "channel_back") => t(
            "Another Wi-Fi channel didn't help, so the app put the earlier one back.",
            "لم تفد قناة الواي فاي الأخرى، فأعاد التطبيق السابقة.",
        ),
        (_, "channel_left") => t(
            "Another Wi-Fi channel didn't help, and the app couldn't put the earlier one back yet. You can do that in History.",
            "لم تفد قناة الواي فاي الأخرى، ولم يتمكن التطبيق من إعادة السابقة بعد. يمكنك فعل ذلك من السجل.",
        ),
        (_, "channel_unknown") => t(
            "The router answered strangely, so the app can't tell which Wi-Fi channel it uses now. Look at its settings page.",
            "كان رد الراوتر غريباً، لذلك لا يعرف التطبيق أي قناة يستخدم الآن. انظر في صفحة إعداداته.",
        ),
        (_, "channel_other") => t(
            "Somebody else has changed the Wi-Fi channel since then, so the app left it as it is.",
            "غيّر شخص آخر قناة الواي فاي بعد ذلك، فتركها التطبيق كما هي.",
        ),
        ("wifi_channel", "not_back") => t(
            "The Wi-Fi hasn't come back yet. Open the phone's Wi-Fi settings and choose your network.",
            "لم تعد الشبكة بعد. افتح إعدادات الواي فاي في الهاتف واختر شبكتك.",
        ),
        (_, "looked") => {
            t("The app looked inside the router and changed nothing.", "نظر التطبيق داخل الراوتر ولم يغيّر شيئاً.")
        }
        (_, "line_back") => {
            t("The router connected again, and the internet works.", "اتصل الراوتر من جديد وعاد الإنترنت.")
        }
        (_, "line_still_down") => {
            t("The router connected again, but there's still no internet.", "أعاد الراوتر الاتصال، لكن الإنترنت لم يعد.")
        }
        (_, "dns_back") => {
            t("Another DNS didn't help, so the app put the earlier one back.", "لم يفد DNS الآخر، فأعاد التطبيق السابق.")
        }
        (_, "dns_left") => t(
            "Another DNS didn't help, and the app couldn't put the earlier one back yet. You can do that in History.",
            "لم يفد DNS الآخر، ولم يتمكن التطبيق من إعادة السابق بعد. يمكنك فعل ذلك من السجل.",
        ),
        (_, "dns_unknown") => t(
            "The router answered strangely, so the app can't tell which DNS it uses now. Look at its settings page.",
            "كان رد الراوتر غريباً، لذلك لا يعرف التطبيق أي DNS يستخدم الآن. انظر في صفحة إعداداته.",
        ),
        (_, "dns_other") => t(
            "Somebody else has changed the router's DNS since then, so the app left it as it is.",
            "غيّر شخص آخر DNS في الراوتر بعد ذلك، فتركه التطبيق كما هو.",
        ),
        (_, "not_possible") => t(
            "This doesn't work with this router or its settings. Nothing was changed.",
            "لا يمكن هذا مع هذا الراوتر أو إعداداته. لم يتغير شيء.",
        ),
        (_, "line_off") => t(
            "The router ended its line and doesn't answer any more. Unplug it for 30 seconds and plug it back in.",
            "أنهى الراوتر اتصاله ولم يعد يرد. افصله عن الكهرباء 30 ثانية ثم أعد توصيله.",
        ),
        (_, "not_understood" | "refused") => t(
            "The app doesn't know this router well enough for that.",
            "لا يعرف التطبيق هذا الراوتر جيداً بما يكفي لذلك.",
        ),
        (_, "stopped") => t(
            "The phone changed its network, or the problem changed, so the app stopped. Check again.",
            "غيّر الهاتف شبكته أو تغيّرت المشكلة، فتوقف التطبيق. افحص مرة أخرى.",
        ),
        (_, reason) => describe_restart_end(reason),
    }
}

/// What was done in the router, for the history. Only what is certain counts as done.
fn describe_router_done(action: &str, reason: &str) -> Text {
    let done = match action {
        "look_router" => reason == "looked",
        "reconnect_line" => ["line_back", "line_still_down", "solved", "no_internet", "not_back"].contains(&reason),
        "router_dns" => ["solved", "dns_back", "dns_left", "dns_other", "not_back"].contains(&reason),
        "router_dns_back" => reason == "dns_back",
        "wifi_channel" => {
            ["channel_better", "channel_quieter", "channel_back", "channel_left", "channel_other", "not_back"]
                .contains(&reason)
        }
        "wifi_channel_back" => reason == "channel_back",
        "wps_off" | "router_dhcp" => ["switched", "switch_other"].contains(&reason),
        "wps_off_back" | "router_dhcp_back" => reason == "switch_back",
        _ => return describe_restart_done(reason),
    };
    match (action, done) {
        ("look_router", true) => t("Looked inside the router", "النظر داخل الراوتر"),
        ("look_router", false) => t("Tried to look inside the router", "محاولة النظر داخل الراوتر"),
        ("reconnect_line", true) => t("Let the router connect again", "إعادة اتصال الراوتر"),
        ("reconnect_line", false) => t("Tried to let the router connect again", "محاولة إعادة اتصال الراوتر"),
        ("router_dns", true) => t("Gave the router another DNS", "وضع DNS آخر في الراوتر"),
        ("router_dns", false) => t("Tried to give the router another DNS", "محاولة وضع DNS آخر في الراوتر"),
        ("wifi_channel", true) => t("Moved the Wi-Fi to another channel", "نقل الواي فاي إلى قناة أخرى"),
        ("wifi_channel", false) => {
            t("Tried to move the Wi-Fi to another channel", "محاولة نقل الواي فاي إلى قناة أخرى")
        }
        ("wifi_channel_back", true) => t("Put the earlier Wi-Fi channel back", "إعادة قناة الواي فاي السابقة"),
        ("wifi_channel_back", false) => {
            t("Tried to put the earlier Wi-Fi channel back", "محاولة إعادة قناة الواي فاي السابقة")
        }
        ("wps_off", true) => t("Switched WPS off in the router", "إطفاء WPS في الراوتر"),
        ("wps_off", false) => t("Tried to switch WPS off in the router", "محاولة إطفاء WPS في الراوتر"),
        ("wps_off_back", true) => t("Switched WPS on again in the router", "تشغيل WPS في الراوتر من جديد"),
        ("wps_off_back", false) => {
            t("Tried to switch WPS on again in the router", "محاولة تشغيل WPS في الراوتر من جديد")
        }
        ("router_dhcp", true) => t("Let the router give out addresses", "جعل الراوتر يوزع العناوين"),
        ("router_dhcp", false) => t("Tried to let the router give out addresses", "محاولة جعل الراوتر يوزع العناوين"),
        ("router_dhcp_back", true) => {
            t("Stopped the router from giving out addresses", "إيقاف توزيع العناوين في الراوتر")
        }
        ("router_dhcp_back", false) => {
            t("Tried to stop the router from giving out addresses", "محاولة إيقاف توزيع العناوين في الراوتر")
        }
        (_, true) => t("Put the router's earlier DNS back", "إعادة DNS السابق في الراوتر"),
        (_, false) => t("Tried to put the router's earlier DNS back", "محاولة إعادة DNS السابق في الراوتر"),
    }
}

/// The news after the app did small things in the router by itself.
pub fn describe_small(actions: &[&str]) -> Text {
    let all: Vec<Text> = actions.iter().map(|action| describe_action(action, "", &Value::Null)).collect();
    let join = |lang: fn(&Text) -> &String, comma: &str| all.iter().map(lang).cloned().collect::<Vec<_>>().join(comma);
    let (en, ar) = (join(|text| &text.en, ". "), join(|text| &text.ar, "، "));
    t(
        format!(
            "Everything works, and the app did this by itself in your router: {en}. You can put it back in History."
        ),
        format!("كل شيء يعمل، وفعل التطبيق هذا بنفسه في الراوتر: {ar}. يمكنك إعادته كما كان من السجل."),
    )
}

/// The router didn't take the saved password when the app wanted to make its backup.
pub fn describe_backup_refused() -> Text {
    t(
        "The router didn't take the saved password, so the app deleted it. Save the right one under More, Passwords.",
        "لم يقبل الراوتر كلمة المرور المحفوظة، لذلك حذفها التطبيق. احفظ الصحيحة من «المزيد» ثم «كلمات المرور».",
    )
}

/// The app wasn't able to open its saved passwords, so it couldn't add one.
pub fn describe_not_saved() -> Text {
    t(
        "The password couldn't be saved, because the saved passwords can't be opened right now. See More, Passwords.",
        "لم تُحفظ كلمة المرور لأن كلمات المرور المحفوظة لا يمكن فتحها الآن. انظر «المزيد» ثم «كلمات المرور».",
    )
}

/// One of the router's settings in the backup, or None if there's nothing to say about it.
fn describe_kept(key: &str, value: &Value) -> Option<Text> {
    let on = |en: &str, ar: &str| {
        value.as_bool().map(|on| {
            let (is, is_ar) = if on { ("on", "يعمل") } else { ("off", "مطفأ") };
            t(format!("{en}: {is}"), format!("{ar}: {is_ar}"))
        })
    };
    match key {
        "kind" => Some(match value.as_str()? {
            "pppoe" => t("Internet: with a user name from the company", "الإنترنت: باسم مستخدم من الشركة"),
            "dhcp" => t("Internet: gets its address by itself", "الإنترنت: يحصل على عنوانه تلقائياً"),
            "static" => t("Internet: a fixed address", "الإنترنت: عنوان ثابت"),
            "mobile" => t("Internet: with a SIM card", "الإنترنت: بشريحة اتصال"),
            _ => return None,
        }),
        "dns" => {
            let all: Vec<&str> = value.as_array()?.iter().filter_map(Value::as_str).collect();
            (!all.is_empty()).then(|| t(format!("DNS: {}", all.join(", ")), format!("DNS: {}", all.join("، "))))
        }
        "channel" => match value.as_u64() {
            Some(channel) => Some(t(format!("Wi-Fi channel: {channel}"), format!("قناة الواي فاي: {channel}"))),
            None => {
                value.is_string().then(|| t("Wi-Fi channel: chosen by the router", "قناة الواي فاي: يختارها الراوتر"))
            }
        },
        "lan_dhcp" => on("Gives addresses to new devices", "إعطاء العناوين للأجهزة الجديدة"),
        "wifi_on" => on("Wi-Fi", "الواي فاي"),
        "wifi_timer" => on("Wi-Fi timer", "مؤقت الواي فاي"),
        "filter_on" => on("Device filter", "تصفية الأجهزة"),
        "wps" => on("WPS", "WPS"),
        _ => None,
    }
}

/// The router's settings as the backup has them, in words.
pub fn describe_backup(settings: &Value) -> Vec<Text> {
    settings.as_object().into_iter().flatten().filter_map(|(key, value)| describe_kept(key, value)).collect()
}

/// What changed between two backups: `[{"key", "old", "new"}]`.
pub fn describe_backup_changes(changes: &Value) -> Vec<Text> {
    let one = |change: &Value| {
        let of = |side: &str| describe_kept(change["key"].as_str()?, &change[side]);
        let (old, new) = (of("old")?, of("new")?);
        Some(t(format!("{} (before: {})", new.en, old.en), format!("{} (قبل ذلك: {})", new.ar, old.ar)))
    };
    changes.as_array().into_iter().flatten().filter_map(one).collect()
}

/// A3's `IN_ROUTER`.
fn is_in_router(action: &str) -> bool {
    let settings = ["router_dns", "wifi_channel", "wps_off", "router_dhcp"];
    ["restart_router", "look_router", "reconnect_line"].contains(&action)
        || settings.contains(&action.strip_suffix("_back").unwrap_or(action))
}

/// How a restart ended, or why there was none. `reason` is a word of `Trouble`, or one
/// of `RESTART_ENDS` in A3. Without one it has no end.
pub fn describe_restart_end(reason: &str) -> Text {
    match reason {
        "solved" => t("The router was restarted, and the internet works again.", "أُعيد تشغيل الراوتر وعاد الإنترنت."),
        "works" => t("The internet works again.", "عاد الإنترنت للعمل."),
        "still_slow" => {
            t("The router was restarted, but it's still slow.", "أُعيد تشغيل الراوتر، لكن البطء ما زال موجوداً.")
        }
        "no_internet" => {
            t("The router was restarted, but there's still no internet.", "أُعيد تشغيل الراوتر، لكن الإنترنت لم يعد.")
        }
        "not_back" => t(
            "The router hasn't come back yet. Wait 2 minutes. If its lights stay off, unplug it for 30 seconds.",
            "لم يعد الراوتر للعمل بعد. انتظر دقيقتين. إذا بقيت أضواؤه مطفأة، افصله عن الكهرباء 30 ثانية.",
        ),
        "other_network" => t(
            "It looks like the phone isn't on that router's Wi-Fi, so the app can't see whether it helped. Join it and \
             check again.",
            "يبدو أن الهاتف ليس على شبكة ذلك الراوتر، لذلك لا يعرف التطبيق إن أفاد ذلك. اتصل بها ثم افحص مرة أخرى.",
        ),
        "vpn_on" => t(
            "A VPN is on, so the app can't see whether it helped. Turn the VPN off and check again.",
            "يوجد VPN يعمل، لذلك لا يعرف التطبيق إن أفاد ذلك. أطفئ الـ VPN ثم افحص مرة أخرى.",
        ),
        "still_on" => t(
            "The router didn't restart. Unplug it for 30 seconds instead.",
            "لم يُعد الراوتر التشغيل. افصله عن الكهرباء 30 ثانية بدلاً من ذلك.",
        ),
        "wrong_password" => t(
            "The router didn't accept the password. Nothing was changed.",
            "لم يقبل الراوتر كلمة المرور. لم يتغير شيء.",
        ),
        "locked" => t(
            "The router accepts no sign-in right now, after too many tries. Try again in 2 hours.",
            "لا يقبل الراوتر الدخول الآن بسبب كثرة المحاولات. حاول بعد ساعتين.",
        ),
        "busy" => t(
            "Somebody else is signed in to the router. Close its page and try again.",
            "شخص آخر داخل صفحة الراوتر الآن. أغلق الصفحة وحاول مرة أخرى.",
        ),
        "no_answer" => t("The router didn't answer. Nothing was changed.", "لم يرد الراوتر. لم يتغير شيء."),
        "no_password" => t(
            "This router has no password. Set one in its settings page first.",
            "لا توجد كلمة مرور لهذا الراوتر. ضع كلمة مرور في صفحة إعداداته أولاً.",
        ),
        "not_understood" | "refused" => t(
            "The app doesn't know this router well enough. Restart it by hand.",
            "لا يعرف التطبيق هذا الراوتر جيداً. أعد تشغيله بنفسك.",
        ),
        "stopped" => t(
            "The phone changed its network, or the problem changed, so the app stopped. The router wasn't restarted. \
             Check again.",
            "غيّر الهاتف شبكته أو تغيّرت المشكلة، فتوقف التطبيق. لم تتم إعادة تشغيل الراوتر. افحص مرة أخرى.",
        ),
        _ => t("It was interrupted. Check again to see how things are.", "انقطعت العملية. افحص مرة أخرى لترى النتيجة."),
    }
}

/// What was done, for the history. Only what is certain counts as a restart.
fn describe_restart_done(reason: &str) -> Text {
    match reason {
        "solved" | "no_internet" | "still_slow" | "not_back" => t("Restarted the router", "إعادة تشغيل الراوتر"),
        _ => t("Tried to restart the router", "محاولة إعادة تشغيل الراوتر"),
    }
}

/// What is going on during a restart. `step` is A3's name for it. `join`: the phone has
/// been on another network for too long.
pub fn describe_restart_step(step: &str, join: bool) -> Text {
    match step {
        _ if join => t(
            "It looks like the phone left your Wi-Fi. Open the Wi-Fi settings and choose your network.",
            "يبدو أن الهاتف خرج من شبكتك. افتح إعدادات الواي فاي واختر شبكتك.",
        ),
        "signing_in" => t("Talking to the router...", "جارٍ الاتصال بالراوتر..."),
        "moving" => t(
            "The Wi-Fi is moving to another channel. The phone joins it again by itself. Keep the app open.",
            "تنتقل الشبكة إلى قناة أخرى. سيتصل بها الهاتف من نفسه. اترك التطبيق مفتوحاً.",
        ),
        "back" => t("The router is back. Waiting for the internet...", "عاد الراوتر للعمل. بانتظار الإنترنت..."),
        _ => t(
            "The router is restarting. This takes about 3 minutes. Keep the app open.",
            "الراوتر يعيد التشغيل. يستغرق ذلك حوالي 3 دقائق. اترك التطبيق مفتوحاً.",
        ),
    }
}

/// Why the app won't restart this router now. `why` is one of A3's `BLOCKED`.
pub fn describe_blocked(why: &str) -> Text {
    match why {
        "tries" => t(
            "The app couldn't sign in to the router 3 times. To be safe, it waits until tomorrow.",
            "لم يتمكن التطبيق من الدخول إلى الراوتر 3 مرات. للأمان ينتظر حتى الغد.",
        ),
        "twice" => t(
            "The app has already told this router to restart twice today. More won't help.",
            "طلب التطبيق من الراوتر إعادة التشغيل مرتين اليوم. المزيد لن يفيد.",
        ),
        // These say themselves how long to wait.
        ended => describe_restart_end(ended),
    }
}

/// What a button on a phone says, and what the person will do there.
pub struct Visit {
    pub what: Text,
    pub button: Text,
}

/// What the app says before it taps in the phone's Wi-Fi settings.
pub struct Hand {
    pub what: Text,
    pub about: Text,
    /// What the person does first, if they haven't allowed it yet.
    pub steps: Vec<Text>,
    pub yes: Text,
    pub button: Text,
}

/// `may`: the person has already switched on that the app may tap there. If not, this says what it is that they
/// switch on: Google asks for these words, and the person has to know them.
pub fn describe_hand(may: bool) -> Hand {
    let about = if may {
        t(
            "The app opens your Wi-Fi settings, sets \"IP settings\" to DHCP, saves, and comes back. That takes a few \
             seconds. Please don't touch the screen meanwhile.",
            "يفتح التطبيق إعدادات الواي فاي، ويجعل «إعدادات IP» على DHCP، ثم يحفظ ويعود. يستغرق ذلك ثواني قليلة. من فضلك لا \
             تلمس الشاشة خلالها.",
        )
    } else {
        t(
            "Android lets an app do this only through its accessibility service. With it the app can read and tap the \
             screen of your phone's Settings. It does that only after you tap here, only in the Wi-Fi settings, and only \
             to repair this address. It looks at no other app, and nothing it reads is kept or sent. You switch it on \
             once, and can switch it off at any time.",
            "لا يسمح أندرويد للتطبيق بذلك إلا عبر «خدمة إمكانية الوصول». بها يستطيع التطبيق قراءة شاشة إعدادات هاتفك والضغط \
             عليها. يفعل ذلك فقط بعد أن تضغط هنا، وفي إعدادات الواي فاي فقط، ولإصلاح هذا العنوان فقط. لا ينظر إلى أي تطبيق \
             آخر، ولا يحفظ ما يقرأه ولا يرسله. تشغّلها مرة واحدة، ويمكنك إطفاؤها في أي وقت.",
        )
    };
    let steps = vec![
        t(
            "Find \"Network App\" in the list. On Samsung it's under \"Installed apps\".",
            "ابحث عن «تطبيق الشبكة» في القائمة. في سامسونج تجده تحت «التطبيقات المثبتة».",
        ),
        t("Switch it on and allow it. The app does the rest.", "شغّله واسمح به. والتطبيق يكمل الباقي."),
        t(
            "If Android says \"Restricted setting\": open this app's info in the settings, tap the three dots, then \
             \"Allow restricted settings\", and try again.",
            "إذا ظهر «إعداد محظور»: افتح معلومات هذا التطبيق في الإعدادات، اضغط النقاط الثلاث، ثم «السماح بالإعدادات \
             المحظورة»، وحاول مرة أخرى.",
        ),
    ];
    Hand {
        what: t("Let the router give the address", "اجعل الراوتر يعطي العنوان تلقائياً"),
        about,
        steps: if may { vec![] } else { steps },
        yes: if may {
            t("Yes, do it", "نعم، موافق")
        } else {
            t("I agree, switch it on", "أوافق، لنشغّلها")
        },
        button: t("Fix it for me", "أصلحه لي"),
    }
}

/// For the problems that are solved in the phone's own settings.
pub fn describe_visit(rule: &str) -> Visit {
    let wifi = || t("Open Wi-Fi settings", "افتح إعدادات الواي فاي");
    let (what, button) = match rule {
        "phone_airplane_mode" => {
            (t("Turn airplane mode off", "إطفاء وضع الطيران"), t("Open airplane mode", "افتح وضع الطيران"))
        }
        "wifi_radio_software_off" => (t("Turn Wi-Fi on", "تشغيل الواي فاي"), wifi()),
        "phone_not_connected" | "phone_on_mobile_data" => (t("Join your Wi-Fi", "الاتصال بشبكة الواي فاي"), wifi()),
        "phone_mobile_data_off" => {
            (t("Turn mobile data on", "تشغيل بيانات الموبايل"), t("Open internet settings", "افتح إعدادات الإنترنت"))
        }
        "phone_fixed_address" => (t("Let the router give the address", "اجعل الراوتر يعطي العنوان تلقائياً"), wifi()),
        "phone_private_dns_broken" => (
            t("Set Private DNS to Automatic", "جعل DNS الخاص تلقائياً"),
            t("Open network settings", "افتح إعدادات الشبكة"),
        ),
        "phone_vpn_lock" => (
            t("Let apps through without the VPN", "السماح بالاتصال بدون VPN"),
            t("Open VPN settings", "افتح إعدادات VPN"),
        ),
        "phone_app_blocked" => (
            t("Allow this app to use the network", "السماح لهذا التطبيق باستخدام الشبكة"),
            t("Open this app's settings", "افتح إعدادات هذا التطبيق"),
        ),
        "phone_data_saver" => {
            (t("Turn Data Saver off", "إطفاء توفير البيانات"), t("Open data settings", "افتح إعدادات البيانات"))
        }
        "gateway_not_found" => (t("Turn Wi-Fi off and on again", "إطفاء الواي فاي وتشغيله من جديد"), wifi()),
        "dns_not_configured" => (t("Join your Wi-Fi again", "الاتصال بشبكة الواي فاي من جديد"), wifi()),
        "proxy_configured" => (t("Turn the proxy off", "إطفاء البروكسي"), wifi()),
        "vpn_active" => (t("Turn the VPN off", "إطفاء الـ VPN"), t("Open VPN settings", "افتح إعدادات VPN")),
        "captive_portal" => (t("Sign in to this network", "تسجيل الدخول إلى هذه الشبكة"), wifi()),
        "clock_not_synced" => {
            (t("Set the clock right", "ضبط الساعة"), t("Open date and time", "افتح إعدادات التاريخ والوقت"))
        }
        _ => (t("Change this in the settings", "تغيير هذا من الإعدادات"), t("Open the settings", "افتح الإعدادات")),
    };
    Visit { what, button }
}

/// Which drawing goes with a step that names none: those of an older set of cards (format 3),
/// and those that are for a computer too.
fn picture(step: &str) -> Option<&'static str> {
    let has = |any: &[&str]| any.iter().any(|word| step.to_lowercase().contains(word));
    [
        ("plug_out", &["unplug"][..]),
        ("call", &["provider", "company"]),
        ("lights", &["light", "power"]),
        ("closer", &["closer", "higher", "open place"]),
        ("wait", &["wait 2 minutes"]),
        ("switch", &["devices that aren't used", "on all devices"]),
    ]
    .iter()
    .find(|(_, words)| has(words))
    .map(|(name, _)| *name)
}

/// How strong a Wi-Fi signal is, as 0 to 4 bars.
pub fn signal_bars(dbm: Option<i64>) -> Option<u8> {
    dbm.map(|dbm| [-85, -75, -67, -55].iter().filter(|limit| dbm >= **limit).count() as u8)
}

/// The way from the phone to a website: where it works, and where it stops.
/// Everything behind the place where it stops is unknown.
pub fn way(scan: &Value) -> Value {
    let phone = &scan["phone"];
    let checked = phone["checked"].as_str().unwrap_or("none");
    let internet = scan["internet"]["reachable"].as_bool();
    let latency = &scan["gateway_latency"];
    let yes_no = |v: Option<bool>| v.map_or("unknown", |ok| if ok { "good" } else { "bad" });
    let router = if scan["gateway"].is_null() {
        // Expected on mobile data and behind a VPN, where it isn't looked at.
        let expected = ["wifi", "cable"].contains(&checked) && phone["vpn"] != true;
        if expected && internet == Some(false) { "bad" } else { "unknown" }
    } else if latency["received"].as_u64() > Some(0) || latency["answers_tcp"] == true || internet == Some(true) {
        let loss = latency["loss_percent"].as_f64().filter(|l| *l < 100.0);
        if loss >= Some(20.0) { "weak" } else { "good" }
    } else {
        yes_no(internet)
    };
    // The phone keeps this app offline. A2 has the same condition, with the reasons.
    let held_back = phone["blocked"] == true || latency["held_back"] == true;
    let no_network = phone["default"] == "none" && phone["blocked"] != false;
    let kept_out = ["wifi", "cable"].contains(&checked)
        && phone["vpn"] != true
        && phone["captive"] != true
        && internet == Some(false)
        && router == "bad"
        && !scan["gateway"].is_null()
        && (held_back || no_network && phone["link"]["fixed_address"] != true)
        || checked == "mobile" && internet == Some(false) && (held_back || no_network);
    let places = [
        (
            "phone",
            match () {
                _ if kept_out => "bad",
                _ if phone["airplane"] == true && checked == "none" => "bad",
                _ if scan["clock_drift"]["synchronized"] == false => "weak",
                _ => "good",
            },
        ),
        (
            "link",
            match (checked, scan["wifi_connection"]["signal_dbm"].as_i64()) {
                ("none", _) => "bad",
                ("wifi", Some(..=-80)) => "weak",
                _ => "good",
            },
        ),
        ("router", router),
        (
            "internet",
            match scan["throughput"]["mbps"].as_f64() {
                _ if scan["captive_portal"]["portal_detected"] == true => "bad",
                Some(speed) if speed < 1.0 && internet == Some(true) => "weak",
                _ => yes_no(internet),
            },
        ),
        ("websites", yes_no(scan["dns_resolution"]["any_working"].as_bool())),
    ];
    let mut stopped = false;
    let mut path = json!({});
    for (place, value) in places {
        path[place] = json!(if stopped { "unknown" } else { value });
        stopped |= value == "bad";
    }
    path
}

/// What a repair does, told from the settings it changes. `what` is A3's own
/// English text, only used for a repair this file doesn't know.
pub fn describe_action(action: &str, what: &str, changes: &Value) -> Text {
    let first = &list(changes).first().cloned().unwrap_or_default();
    let target = own(&first["target"]);
    let joined = |values: Vec<&Value>| {
        let names: Vec<String> = values.into_iter().map(own).collect();
        (names.join(", "), names.join("، "))
    };
    match action {
        "restart_router" => t("Restarted the router", "إعادة تشغيل الراوتر"),
        "look_router" => describe_router_done(action, "looked"),
        "reconnect_line" => describe_router_done(action, "line_back"),
        "router_dns" => describe_router_done(action, "solved"),
        "router_dns_back" => describe_router_done(action, "dns_back"),
        "wifi_channel" => describe_router_done(action, "channel_better"),
        "wifi_channel_back" => describe_router_done(action, "channel_back"),
        "wps_off" | "router_dhcp" => describe_router_done(action, "switched"),
        "wps_off_back" | "router_dhcp_back" => describe_router_done(action, "switch_back"),
        "retest" => t("Let Android test this network again", "جعل أندرويد يفحص هذه الشبكة من جديد"),
        "visit_wifi_panel" | "visit_wifi" => t("Opened the Wi-Fi settings", "فتح إعدادات الواي فاي"),
        "visit_airplane" => t("Opened airplane mode", "فتح وضع الطيران"),
        "visit_app" => t("Opened this app's settings", "فتح إعدادات هذا التطبيق"),
        "visit_vpn" => t("Opened the VPN settings", "فتح إعدادات VPN"),
        "visit_network" => t("Opened the network settings", "فتح إعدادات الشبكة"),
        "visit_date" => t("Opened the date and time settings", "فتح إعدادات التاريخ والوقت"),
        "visit_mobile" => t("Opened the internet settings", "فتح إعدادات الإنترنت"),
        "visit_data_usage" => t("Opened the data settings", "فتح إعدادات البيانات"),
        "flush_dns_cache" => t("Clear the remembered website addresses", "مسح عناوين المواقع المحفوظة"),
        "switch_dns" => {
            let (en, ar) = joined(list(&first["baseline"]).iter().collect());
            t(format!("Use other DNS servers on {target}: {en}"), format!("استخدام خوادم DNS أخرى على {target}: {ar}"))
        }
        "sync_clock" => t("Set this computer's clock from the internet", "ضبط ساعة الكمبيوتر من الإنترنت"),
        "renew_address" => t("Ask the router for a new address", "طلب عنوان جديد من الراوتر"),
        "wifi_on" => t("Turn Wi-Fi on", "تشغيل الواي فاي"),
        "enable_adapter" => t(format!("Turn on the network adapter {target}"), format!("تشغيل كرت الشبكة {target}")),
        "remove_hosts_line" => {
            let (en, ar) = joined(list(changes).iter().map(|c| &c["current"]["line_raw"]).collect());
            t(format!("Remove {en} from this computer's hosts file"), format!("حذف {ar} من ملف hosts في هذا الكمبيوتر"))
        }
        "firewall_rule_off" => t(
            format!("Switch off (not delete) the firewall rule {target}"),
            format!("إيقاف (وليس حذف) قاعدة جدار الحماية {target}"),
        ),
        "proxy_off" => t("Turn off the proxy (its address stays saved)", "إيقاف البروكسي (يبقى عنوانه محفوظاً)"),
        "lower_mtu" => {
            let mtu = own(&first["baseline"]);
            t(
                format!("Send smaller packets on {target} (MTU {mtu})"),
                format!("إرسال حزم أصغر على {target} (MTU {mtu})"),
            )
        }
        "wifi_power_saving_off" => t("Turn off Wi-Fi power saving", "إيقاف توفير طاقة الواي فاي"),
        "restore" => {
            let what = describe_changes(changes);
            t(format!("Go back to an earlier check. {}", what.en), format!("العودة إلى فحص سابق. {}", what.ar))
        }
        _ => {
            let what = own(&json!(what));
            t(what.clone(), what)
        }
    }
}

/// What each setting becomes, for asking before an undo.
pub fn describe_changes(changes: &Value) -> Text {
    let each: Vec<Text> = list(changes)
        .iter()
        .map(|d| {
            let (name, value) = (describe_setting(field(d, "category"), field(d, "target")), describe_value(d));
            t(format!("{}: {}", name.en, value.en), format!("{}: {}", name.ar, value.ar))
        })
        .collect();
    let join = |pick: fn(&Text) -> &str, mark| each.iter().map(pick).collect::<Vec<_>>().join(mark);
    t(join(|x| &x.en, "; "), join(|x| &x.ar, "؛ "))
}

/// The new value of one change, as A4 stores it.
fn describe_value(d: &Value) -> Text {
    let v = &d["baseline"];
    let on = |on: bool| if on { t("on", "مشغّل") } else { t("off", "مطفأ") };
    let automatic = || t("automatic, from the router", "تلقائي من الراوتر");
    let plain = |v: &Value| t(own(v), own(v));
    match field(d, "category") {
        "interface_dns" if list(v).is_empty() => automatic(),
        "interface_dns" => {
            let servers: Vec<String> = list(v).iter().map(own).collect();
            t(servers.join(", "), servers.join("، "))
        }
        "interface_ip_mode" if v["mode"] == "dhcp" => automatic(),
        "interface_ip_mode" => plain(&v["ip_address"]),
        "hosts_file_entries" if v.is_null() => {
            let line = own(&d["current"]["line_raw"]);
            t(format!("remove {line}"), format!("حذف {line}"))
        }
        "hosts_file_entries" => plain(&v["line_raw"]),
        "system_proxy_config" => {
            match ["proxy_server", "HTTPProxy", "HTTPSProxy"].iter().find(|k| v[**k].is_string()) {
                Some(key) if v["proxy_enabled"] == true || v["HTTPEnable"] == "1" || v["HTTPSEnable"] == "1" => {
                    plain(&v[*key])
                }
                _ => on(v["proxy_enabled"] == true),
            }
        }
        "firewall_rule" => on(v["enabled"] == true),
        "interface_mtu" => plain(v),
        _ => on(v == "on" || v == true),
    }
}

/// How a repair ended. `status` is A3's name for it.
pub fn describe_status(status: &str) -> Text {
    match status {
        "fixed" => t("Done, and the problem is gone.", "تم، ولم تعد المشكلة موجودة."),
        "already-gone" => {
            t("The problem isn't there any more, so nothing was changed.", "المشكلة لم تعد موجودة، فلم يتغير شيء.")
        }
        "needs-yes" => t("Nothing was changed, because you didn't agree.", "لم يتغير شيء لأنك لم توافق."),
        "manual" => t(
            "The app can't do this one by itself. Nothing was changed. Follow the steps below.",
            "لا يستطيع البرنامج حل هذه المشكلة بنفسه. لم يتغير شيء. اتبع الخطوات أدناه.",
        ),
        "not-fixable" => t(
            "This can't be fixed from this computer. Nothing was changed.",
            "لا يمكن إصلاح هذا من هذا الكمبيوتر. لم يتغير شيء.",
        ),
        "stopped" => t(
            "Stopped, because this repair was tried before and didn't last. Something else is causing the problem.",
            "تم الإيقاف، لأن هذا الإصلاح جُرّب من قبل ولم يدم. هناك سبب آخر للمشكلة.",
        ),
        "unconfirmed" => {
            t("Done, but the app can't check whether it helped.", "تم، لكن البرنامج لا يستطيع التأكد من أنه أفاد.")
        }
        "no-help" => {
            t("It didn't help, so everything was put back as it was.", "لم يفد ذلك، فتمت إعادة كل شيء كما كان.")
        }
        "rolled-back" => t(
            "It made the connection worse, so everything was put back as it was.",
            "جعل ذلك الاتصال أسوأ، فتمت إعادة كل شيء كما كان.",
        ),
        "failed" => t("It didn't work.", "لم ينجح ذلك."),
        "looked" => t("Looked, and changed nothing.", "تم النظر دون تغيير أي شيء."),
        "undo-failed" => t(
            "Something went wrong, and a setting could not be put back. Try Undo again.",
            "حدث خطأ ولم نتمكن من إعادة أحد الإعدادات. حاول التراجع مرة أخرى.",
        ),
        "needs-admin" => {
            t("This needs administrator rights. Nothing was changed.", "هذا يحتاج صلاحيات المسؤول. لم يتغير شيء.")
        }
        "not-yet" => {
            t("It isn't solved yet. Try again, or follow the steps.", "لم تُحل بعد. حاول مرة أخرى أو اتبع الخطوات.")
        }
        "undone" => t("Undone. The earlier setting is back.", "تم التراجع، وعاد الإعداد السابق."),
        "started" => t("Interrupted before it finished. You can undo it.", "انقطع قبل أن يكتمل. يمكنك التراجع عنه."),
        other => t(other, other),
    }
}

/// The same on a phone, where no setting is ever changed by the app, so nothing
/// is put back or undone.
pub fn describe_status_on_phone(status: &str) -> Text {
    match status {
        "manual" => t(
            "The app can't do this one by itself. Nothing was changed. Follow the steps.",
            "لا يستطيع التطبيق حل هذه المشكلة بنفسه. لم يتغير شيء. اتبع الخطوات.",
        ),
        "not-fixable" => {
            t("The app can't fix this one. Nothing was changed.", "لا يستطيع التطبيق حل هذه المشكلة. لم يتغير شيء.")
        }
        // Android ended the app meanwhile, or the test couldn't tell.
        "unconfirmed" => t(
            "The app couldn't see whether it helped. Check again to find out.",
            "لم يتمكن التطبيق من معرفة ما إذا أفاد ذلك. افحص مرة أخرى لتعرف.",
        ),
        "no-help" => t("It didn't help. Nothing was changed.", "لم يفد ذلك. لم يتغير شيء."),
        "started" => t("Interrupted before it finished.", "انقطع قبل أن يكتمل."),
        other => describe_status(other),
    }
}

/// How this repair ended. What only a phone does is told in a phone's words.
fn describe_end(fix: &Fix) -> Text {
    if is_in_router(&fix.action) && fix.status != "undone" {
        describe_router_end(&fix.action, field(&fix.details, "reason"))
    } else if fix.action == "retest" || fix.action.starts_with("visit_") {
        describe_status_on_phone(&fix.status)
    } else {
        describe_status(&fix.status)
    }
}

/// A kind of setting, as A4 names it.
pub fn describe_setting(category: &str, target: &str) -> Text {
    let name = own(&json!(target));
    match category {
        "interface_admin_state" => t(format!("Adapter {name} on or off"), format!("تشغيل أو إطفاء الكرت {name}")),
        "interface_mtu" => t(format!("Packet size (MTU) of {name}"), format!("حجم الحزم (MTU) في {name}")),
        "interface_dns" => t(format!("DNS servers of {name}"), format!("خوادم DNS في {name}")),
        "interface_ip_mode" => t(format!("Address of {name}"), format!("عنوان {name}")),
        "wifi_radio" => t("Wi-Fi on or off", "تشغيل أو إطفاء الواي فاي"),
        "wifi_power_management" => t("Wi-Fi power saving", "توفير طاقة الواي فاي"),
        "hosts_file_entries" => t("A line in the hosts file", "سطر في ملف hosts"),
        "system_proxy_config" => t("Proxy", "البروكسي"),
        "firewall_rule" => t(format!("Firewall rule {name}"), format!("قاعدة جدار الحماية {name}")),
        other => t(format!("{} {name}", other.replace('_', " ")), format!("{} {name}", other.replace('_', " "))),
    }
}

// ---- A2's verdict, on a phone ----

/// A sign that a verdict comes from. None for those that say nothing to a person.
pub fn describe_sign(sign: &str) -> Option<Text> {
    let (en, ar) = match sign {
        "on_wifi" => ("The phone is connected to the Wi-Fi.", "الهاتف متصل بالواي فاي."),
        "off_wifi" => ("The phone isn't on a Wi-Fi now.", "الهاتف ليس على شبكة واي فاي الآن."),
        "hotspot" => (
            "The phone treats this Wi-Fi like the hotspot of another phone.",
            "يتعامل الهاتف مع هذه الشبكة كأنها نقطة اتصال من هاتف آخر.",
        ),
        "wifi_off" => ("Wi-Fi is switched off on this phone.", "الواي فاي مطفأ في هذا الهاتف."),
        "home_visible" => ("A Wi-Fi you used before is in sight.", "توجد هنا شبكة استخدمتها من قبل."),
        "told_home_seen" => ("Your Wi-Fi is in the phone's list.", "شبكتك موجودة في قائمة الهاتف."),
        "home_missing" => ("The Wi-Fi you usually use isn't in sight.", "الشبكة التي تستخدمها عادةً غير ظاهرة."),
        "told_home_unseen" => ("Your Wi-Fi isn't in the phone's list.", "شبكتك ليست في قائمة الهاتف."),
        "others_visible" => ("Other Wi-Fi networks are in sight.", "توجد شبكات واي فاي أخرى ظاهرة."),
        "sky_empty" => ("No Wi-Fi network is in sight.", "لا توجد أي شبكة واي فاي ظاهرة."),
        "told_at_home" => ("You're at home.", "أنت في البيت."),
        "told_away" => ("You aren't at home.", "أنت لست في البيت."),
        "sim_absent" => ("The phone finds no SIM card.", "الهاتف لا يجد شريحة."),
        "sim_locked" => ("The SIM card is locked.", "الشريحة مقفلة."),
        "data_off" => ("Mobile data is switched off.", "بيانات الموبايل مطفأة."),
        "signal_none" => ("There's no mobile signal.", "لا توجد إشارة موبايل."),
        "signal_weak" => ("The mobile signal is weak.", "إشارة الموبايل ضعيفة."),
        "signal_fine" => ("The mobile signal is good enough.", "إشارة الموبايل كافية."),
        "portal" => ("Another page answers in place of the websites.", "تظهر صفحة أخرى بدلاً من المواقع."),
        "router_answers" => ("The router answers.", "الراوتر يستجيب."),
        "router_silent" => ("The router answers nothing at all.", "الراوتر لا يرد على أي شيء."),
        "waited" => ("The app waited and asked again, without an answer.", "انتظر التطبيق وسأل مرة أخرى بدون رد."),
        "router_absent" => ("Nothing is at the router's address.", "لا يوجد شيء على عنوان الراوتر."),
        "just_started" => ("The router began to answer during this check.", "بدأ الراوتر يستجيب أثناء هذا الفحص."),
        "wifi_strong" => ("The Wi-Fi signal is strong enough.", "إشارة الواي فاي كافية."),
        "wifi_weak" => ("The Wi-Fi signal is weak.", "إشارة الواي فاي ضعيفة."),
        "internet_down" => ("Nothing from the internet arrives.", "لا يصل أي شيء من الإنترنت."),
        "link_down" => {
            ("The router says its internet side isn't connected.", "يقول الراوتر إن جهة الإنترنت غير موصولة.")
        }
        "link_up" => ("The router says its internet side is connected.", "يقول الراوتر إن جهة الإنترنت موصولة."),
        "wan_up" => ("The router says it's connected to the internet company.", "يقول الراوتر إنه متصل بشركة الإنترنت."),
        "wan_down" => (
            "The router says it has no connection to the internet company.",
            "يقول الراوتر إنه غير متصل بشركة الإنترنت.",
        ),
        "line_cable_out" => (
            "The router says: nothing is plugged into the internet port.",
            "يقول الراوتر: لا شيء موصول في منفذ الإنترنت.",
        ),
        "line_login_refused" => (
            "The router says: the company refused the line's name or password.",
            "يقول الراوتر: رفضت الشركة اسم الخط أو كلمة مروره.",
        ),
        "line_no_answer" => (
            "The router says: it asks the company for a connection, and nobody answers.",
            "يقول الراوتر: يطلب الاتصال من الشركة ولا أحد يرد.",
        ),
        "router_dns_bad" => (
            "The line works, but the router's DNS doesn't find the websites.",
            "الخط يعمل، لكن خدمة DNS في الراوتر لا تجد المواقع.",
        ),
        "company_dns_bad" => {
            ("The line works, but the company's DNS doesn't answer.", "الخط يعمل، لكن خدمة DNS لدى الشركة لا ترد.")
        }
        "router_dhcp_off" => {
            ("The router gives out no addresses (DHCP is off).", "الراوتر لا يوزع العناوين (خدمة DHCP مطفأة).")
        }
        "told_red" => ("The LOS light is red.", "ضوء LOS أحمر."),
        "told_no_red" => ("The LOS light isn't red.", "ضوء LOS ليس أحمر."),
        "told_restarted" => ("The router was restarted, and it didn't help.", "أُعيد تشغيل الراوتر ولم يفد ذلك."),
        "told_no_light" => ("The LOS light couldn't be found.", "لم يُعثر على ضوء LOS."),
        "android_happy" => ("The phone itself says that the internet works.", "يقول الهاتف نفسه إن الإنترنت يعمل."),
        "told_dark" => ("The fibre box has no light at all.", "جهاز الفايبر بلا أي ضوء."),
        "told_dish" => ("Your internet comes from a dish on the roof.", "يأتي الإنترنت عندك من صحن على السطح."),
        "told_slow" => ("You say: it's slow.", "تقول إنه بطيء."),
        "told_drops" => ("You say: it cuts out.", "تقول إنه ينقطع."),
        "told_some" => ("You say: one app or site doesn't work.", "تقول إن تطبيقاً أو موقعاً واحداً لا يعمل."),
        "told_this_phone" => ("You say: only this phone has the problem.", "تقول إن المشكلة في هذا الهاتف فقط."),
        "told_one_place" => ("You say: it's only bad in one room.", "تقول إن المشكلة في غرفة واحدة فقط."),
        "told_cant_join" => ("You say: a device can't join.", "تقول إن جهازاً لا يستطيع الاتصال."),
        "told_password" => ("The phone says that the password is wrong.", "يقول الهاتف إن كلمة المرور خاطئة."),
        "told_no_ip" => ("The phone tries to join and gives up.", "يحاول الهاتف الاتصال ثم يتوقف."),
        "told_join_other" => ("The phone joins and drops out again.", "يتصل الهاتف ثم ينقطع."),
        "told_others_out" => ("You say: nobody near has internet.", "تقول إن الإنترنت مقطوع عند الجميع."),
        "told_only_mine" => ("You say: others near you have internet.", "تقول إن الإنترنت يعمل عند غيرك."),
        "told_others_unknown" => {
            ("Not known whether others near you have internet.", "لا نعرف إن كان الإنترنت يعمل عند غيرك.")
        }
        "told_ended" => ("You say: the subscription has ended.", "تقول إن الاشتراك انتهى."),
        "told_paid" => ("You say: the subscription is paid.", "تقول إن الاشتراك مدفوع."),
        "told_paid_unknown" => {
            ("Not known whether the subscription still runs.", "لا نعرف إن كان الاشتراك ما زال سارياً.")
        }
        "on_mobile" => ("The phone is on mobile data.", "الهاتف يستخدم بيانات الموبايل."),
        "on_5ghz" => ("The phone is on the 5 GHz Wi-Fi.", "الهاتف على واي فاي 5 غيغا."),
        "on_24ghz" => ("The phone is on the 2.4 GHz Wi-Fi.", "الهاتف على واي فاي 2.4 غيغا."),
        "other_band_near" => ("Your other Wi-Fi name is strong here.", "اسم شبكتك الآخر قوي هنا."),
        "stronger_near" => ("The same Wi-Fi is stronger from another device.", "نفس الشبكة أقوى من جهاز آخر."),
        "line_slow" => ("The download was slow in this check.", "كان التحميل بطيئاً في هذا الفحص."),
        "below_plan" => ("It's much slower than what you pay for.", "السرعة أقل بكثير مما تدفع ثمنه."),
        "link_slow" => (
            "This phone's Wi-Fi connection is slower than your subscription.",
            "اتصال هذا الهاتف بالواي فاي أبطأ من اشتراكك.",
        ),
        "old_port" => ("It stops just below 100 Mbps.", "تتوقف السرعة تحت 100 ميغابت بقليل."),
        "far_slow" => ("Far websites answer late.", "المواقع البعيدة ترد متأخرة."),
        "router_slow" => ("The router answers slowly.", "الراوتر يرد ببطء."),
        "many_devices" => ("Many devices are on this Wi-Fi.", "أجهزة كثيرة على هذه الشبكة."),
        "sim_router" => ("This router works with a SIM card.", "يعمل هذا الراوتر بشريحة."),
        "dhcp_other" => ("Another device than the router gave the address.", "أعطى العنوان جهاز غير الراوتر."),
        "line_just_back" => ("The line came back only minutes ago.", "عاد الخط قبل دقائق فقط."),
        "phone_busy" => ("This phone is loading a lot.", "هذا الهاتف يحمّل الكثير."),
        "battery_saver" => ("Battery Saver is on.", "توفير البطارية مفعّل."),
        "roaming" => ("The SIM card is on a foreign network.", "الشريحة على شبكة أجنبية."),
        "mobile_dead" => ("Mobile data gets nothing through either.", "بيانات الموبايل لا تعمل أيضاً."),
        "mobile_works" => ("Mobile data works meanwhile.", "بيانات الموبايل تعمل الآن."),
        "exam_hours" => ("It's the time of day when exams begin.", "هذا وقت بدء الامتحانات."),
        "known_home" => ("This is your usual Wi-Fi.", "هذه شبكتك المعتادة."),
        "router_moved" => ("The router has another address than usual.", "للراوتر عنوان غير المعتاد."),
        "router_reset" => ("The Wi-Fi has the factory's name again.", "عاد اسم الشبكة إلى اسم المصنع."),
        "drops_often" => ("The internet came and went several times today.", "انقطع الإنترنت وعاد عدة مرات اليوم."),
        "router_no_sim" => ("The router finds no SIM card that it can use.", "لا يجد الراوتر شريحة يستطيع استخدامها."),
        "lan_clash" => {
            ("The router and the box use the same addresses.", "الراوتر والجهاز الذي قبله لهما نفس العناوين.")
        }
        "wifi_schedule" => ("A timetable for the Wi-Fi is on in the router.", "جدول أوقات الواي فاي مفعّل في الراوتر."),
        "wifi_filter" => ("A list of allowed devices is on in the router.", "قائمة الأجهزة المسموحة مفعّلة في الراوتر."),
        _ => return None,
    };
    Some(t(en, ar))
}

/// Who is at fault, and how sure that is.
pub fn describe_blame(who: &str, sure: &str) -> Text {
    let who = match who {
        "phone" => t("this phone", "هذا الهاتف"),
        "router" => t("the router", "الراوتر"),
        "line" => t("the line or the fibre box", "الخط أو جهاز الفايبر"),
        "company" => t("the internet company", "شركة الإنترنت"),
        "signal" => t("the mobile signal here", "إشارة الموبايل هنا"),
        "bundle" => t("your data bundle", "باقة الإنترنت"),
        "mobile" => t("the mobile company", "شركة الاتصالات"),
        "subscription" => t("the subscription", "الاشتراك"),
        _ => t("", ""),
    };
    match sure {
        "certain" if !who.en.is_empty() => t(format!("Certain: {}", who.en), format!("المؤكد: {}", who.ar)),
        "probably" if !who.en.is_empty() => t(format!("Probably: {}", who.en), format!("على الأغلب: {}", who.ar)),
        // Without a name: a guess would stay in people's heads.
        _ => t("Not certain yet", "ليس مؤكداً بعد"),
    }
}

/// A question that only a person can answer. `wifi` is the network that they used
/// before, if the question is about it. The ids of the answers are A2's.
pub fn describe_question(question: &str, wifi: &Value) -> Value {
    let named = wifi.is_string();
    let name = own(wifi);
    let (text, about, answers) = match question {
        "goal" => (
            t("What do you want to fix?", "ماذا تريد أن تصلح؟"),
            None,
            vec![("home", t("Home internet", "إنترنت البيت")), ("mobile", t("Mobile data", "بيانات الموبايل"))],
        ),
        "home_seen" => (
            t("Is your home Wi-Fi in the phone's list?", "هل شبكة بيتك موجودة في قائمة الهاتف؟"),
            Some(t("Open the Wi-Fi settings and look.", "افتح إعدادات الواي فاي وانظر.")),
            vec![("yes", t("Yes, it's there", "نعم، موجودة")), ("no", t("No, it isn't", "لا، غير موجودة"))],
        ),
        "at_home" => {
            let mut answers = vec![("yes", t("Yes", "نعم")), ("no", t("No", "لا"))];
            if named {
                answers.push(("other", t("That isn't my home Wi-Fi", "هذه ليست شبكة بيتي")));
            }
            let about = t(
                format!("The app doesn't see {name}, which you used before."),
                format!("لا يرى التطبيق شبكة {name} التي استخدمتها من قبل."),
            );
            (t("Are you at home now?", "هل أنت في البيت الآن؟"), named.then_some(about), answers)
        }
        "light" => (
            t("Is the LOS light on the fibre box red?", "هل ضوء LOS على جهاز الفايبر أحمر؟"),
            Some(t("It's red when it shines or blinks red.", "يُعد أحمر إذا كان ثابتاً أو يومض.")),
            vec![
                ("red", t("Yes, red", "نعم، أحمر")),
                ("fine", t("No", "لا")),
                ("none", t("I can't find it", "لا أجده")),
                ("dark", t("No light at all", "لا يوجد أي ضوء")),
                ("dish", t("I have a dish on the roof", "عندي صحن على السطح")),
            ],
        ),
        "trouble" => (
            t("What's wrong?", "ما المشكلة؟"),
            None,
            vec![
                ("slow", t("It's slow", "بطيء")),
                ("drops", t("It cuts out", "ينقطع")),
                ("some", t("One app or site", "تطبيق أو موقع واحد")),
                ("phone", t("Only this phone", "هذا الهاتف فقط")),
                ("place", t("Only in one room", "في غرفة واحدة فقط")),
                ("join", t("A device can't join", "جهاز لا يستطيع الاتصال")),
            ],
        ),
        "join" => (
            t("What happens when you tap your Wi-Fi?", "ماذا يحدث عندما تضغط على شبكتك؟"),
            None,
            vec![
                ("password", t("It says wrong password", "يقول كلمة المرور خاطئة")),
                ("no_ip", t("It tries and gives up", "يحاول ثم يتوقف")),
                ("other", t("It joins and drops", "يتصل ثم ينقطع")),
            ],
        ),
        "others" => (
            t("Do others near you have internet now?", "هل يوجد إنترنت عند غيرك قربك الآن؟"),
            Some(t("Ask a neighbour with the same company.", "اسأل جاراً عنده نفس الشركة.")),
            vec![
                ("no", t("No, nobody", "لا، عند لا أحد")),
                ("yes", t("Yes", "نعم")),
                ("unknown", t("I don't know", "لا أعرف")),
            ],
        ),
        "paid" => (
            t("Is your subscription still running?", "هل اشتراكك ما زال سارياً؟"),
            None,
            vec![
                ("ended", t("No, it ended", "لا، انتهى")),
                ("yes", t("Yes, it's paid", "نعم، مدفوع")),
                ("unknown", t("I don't know", "لا أعرف")),
            ],
        ),
        _ => return Value::Null,
    };
    let answers: Vec<Value> = answers.iter().map(|(id, text)| json!({"id": id, "text": text})).collect();
    json!({"id": question, "text": text, "about": about, "answers": answers})
}

/// A ready message for the internet or mobile company. It holds what was seen, and
/// nothing about who sends it: no address and no name of a network.
/// `company` is the name of the internet company, if the app knows it. `card` is A2's: a slow
/// line isn't a dead one.
fn message_for(tell: &str, card: &str, signs: &[Text], at: &str, company: Option<&Text>) -> Option<Text> {
    let at = own(&json!(local_time(at)));
    let lines = |pick: fn(&Text) -> &str| signs.iter().map(|s| format!("- {}\n", pick(s))).collect::<String>();
    let (en, ar) = (lines(|s| &s.en), lines(|s| &s.ar));
    // The signs speak to the person, and this message is from the person.
    let (en, ar) = (en.replace("- You say: ", "- "), ar.replace("- تقول إن ", "- "));
    let (what, wish) = match (tell, card) {
        ("company", "line_slow") => {
            (t("my home internet is very slow", "الإنترنت في بيتي بطيء جداً"), t("it will be faster", "سيصبح أسرع"))
        }
        ("company", "line_drops") => (
            t("my home internet cuts out again and again", "الإنترنت في بيتي ينقطع باستمرار"),
            t("it will stay on", "سيتوقف الانقطاع"),
        ),
        ("company", _) => {
            (t("my home internet isn't working", "الإنترنت في بيتي لا يعمل"), t("it will work again", "سيعود"))
        }
        ("mobile", "sim_router_down") => (
            t("the internet of my router with your SIM card isn't working", "إنترنت الراوتر الذي فيه شريحتكم لا يعمل"),
            t("", ""),
        ),
        ("mobile", "mobile_slow") => {
            (t("the mobile data on my phone is very slow", "بيانات الموبايل في هاتفي بطيئة جداً"), t("", ""))
        }
        ("mobile", _) => (t("the mobile data on my phone isn't working", "بيانات الموبايل في هاتفي لا تعمل"), t("", "")),
        _ => return None,
    };
    Some(if tell == "company" {
        t(
            format!(
                "Hello{}, {}. I checked it with an app at {at}:\n{en}Please check my line and tell me when {}.",
                company.map(|name| format!(" {}", own(&json!(name.en)))).unwrap_or_default(),
                what.en,
                wish.en
            ),
            format!(
                "مرحباً{}، {}. فحصته بتطبيق في {at}:\n{ar}أرجو فحص الخط وإخباري متى {}.",
                company.map(|name| format!(" {}", own(&json!(name.ar)))).unwrap_or_default(),
                what.ar,
                wish.ar
            ),
        )
    } else {
        t(
            format!(
                "Hello, {}. I checked it at {at}:\n{en}Please check whether I still have data and whether there's a fault in \
                 my area.",
                what.en
            ),
            format!(
                "مرحباً، {}. فحصت الخدمة في {at}:\n{ar}أرجو التأكد من رصيد الإنترنت ومن وجود عطل في منطقتي.",
                what.ar
            ),
        )
    })
}

/// Puts A2's verdict in the first place, instead of the problems that it explains.
fn apply_verdict(report: &mut Value, verdict: &Value, company: Option<&Text>) {
    let is_own = |p: &Value| p["finding_id"].is_string() && p["finding_id"] == verdict["finding_id"];
    let mut problems = report["problems"].as_array().cloned().unwrap_or_default();
    let own = problems.iter().find(|p| is_own(p)).cloned();
    if own.as_ref().is_some_and(|p| p["solved"] == true) {
        return; // A repair helped since then.
    }
    problems.retain(|p| !is_own(p) && !list(&verdict["covers"]).contains(&p["finding_id"]));
    let mut first = own.unwrap_or_else(|| {
        json!({
            "finding_id": "verdict", "rule_id": "verdict", "severity": null, "fix_classification": "not-fixable",
            "title": null, "meaning": null, "steps": [], "solved": false, "last_result": null, "technical": null,
        })
    });
    first["severity"] = verdict["severity"].clone();
    let text = &verdict["text"];
    if text.is_object() {
        first["title"] = text["title"].clone();
        first["meaning"] = text["meaning"].clone();
        first["steps"] = with_pictures(&text["steps"]);
    }
    let signs: Vec<Text> = list(&verdict["signs"]).iter().filter_map(|s| describe_sign(s.as_str()?)).collect();
    let ids: Vec<&str> = list(&verdict["signs"]).iter().filter_map(Value::as_str).collect();
    if ids.contains(&"told_restarted") {
        first["steps"] = without_unplugging(&first["steps"]);
    }
    let card_id = field(verdict, "card");
    // How slow, for the company.
    let mut seen = signs.clone();
    let (mbps, plan) = (report["facts"]["download_mbps"].as_f64(), &report["facts"]["plan_mbps"]);
    if let Some(mbps) = mbps.filter(|_| ["line_slow", "mobile_slow"].contains(&card_id) || ids.contains(&"below_plan"))
    {
        seen.push(t(format!("Measured: {mbps:.1} Mbps."), format!("السرعة المقاسة: {mbps:.1} ميغابت في الثانية.")));
        if plan.is_number() {
            seen.push(t(format!("Subscription: {plan} Mbps."), format!("الاشتراك: {plan} ميغابت في الثانية.")));
        }
    }
    let card = format!("card {}, library {}: {}", field(verdict, "card"), verdict["library"], ids.join(", "));
    first["technical"] = json!(match first["technical"].as_str() {
        Some(summary) => format!("{summary} ({card})"),
        None => card,
    });
    first["verdict"] = json!({
        "card": verdict["card"],
        "who": verdict["who"],
        "sure": verdict["sure"],
        "blame": describe_blame(field(verdict, "who"), field(verdict, "sure")),
        "signs": signs,
        "button": verdict["button"],
        "restart": verdict["restart"] == true,
        "answered": verdict["answered"],
        "question": describe_question(field(verdict, "question"), &verdict["wifi"]),
        "message": message_for(field(verdict, "tell"), card_id, &seen, field(report, "scanned_at"), company),
    });
    problems.insert(0, first);
    report["problems"] = json!(problems);

    // What a person saw can move the place where the way stops.
    let path = &mut report["facts"]["path"];
    if let (Some(place), Some(path)) = (verdict["place"].as_str(), path.as_object_mut())
        && path.contains_key(place)
    {
        let mut behind = false;
        for (name, value) in path.iter_mut() {
            if name == place {
                (*value, behind) = (json!("bad"), true);
            } else if behind {
                *value = json!("unknown");
            } else if *value == "bad" {
                *value = json!("good");
            }
        }
    }
}

// ---- Helping others (A7) ----

/// One field of a case or more, as a person reads it.
struct Row {
    /// The fields that it stands for. A test compares them with those of a case.
    fields: &'static [&'static str],
    label: Text,
    value: Text,
    note: Option<Text>,
}

/// Lines below each other, or `none` if there aren't any.
fn lines_of(lines: Vec<Text>, none: Text) -> Text {
    if lines.is_empty() {
        return none;
    }
    let all = |pick: fn(&Text) -> &str| lines.iter().map(pick).collect::<Vec<_>>().join("\n");
    t(all(|line| &line.en), all(|line| &line.ar))
}

/// A sign of a case. A word that has no text is shown as it is: nothing is sent unseen.
fn describe_case_sign(sign: &str) -> Text {
    let as_it_is = || t(own(&json!(sign)), own(&json!(sign)));
    let title = |rule: &str| explain(&json!({"rule_id": rule, "evidence": {"device": "phone"}})).title;
    match sign.split_once(':') {
        Some(("problem", rule)) => {
            let title = title(rule);
            t(format!("Problem: {}", title.en), format!("مشكلة: {}", title.ar))
        }
        Some(("note", rule)) => {
            let title = title(rule);
            t(format!("Note: {}", title.en), format!("ملاحظة: {}", title.ar))
        }
        Some(_) => as_it_is(),
        None => match sign {
            "goal_home" => t("You wanted to fix the home internet.", "أردت إصلاح إنترنت البيت."),
            "goal_mobile" => t("You wanted to fix mobile data.", "أردت إصلاح بيانات الموبايل."),
            "goal_open" => t("Nobody said what should be fixed.", "لم يقل أحد ما الذي يجب إصلاحه."),
            _ => describe_sign(sign).unwrap_or_else(as_it_is),
        },
    }
}

fn describe_solution(word: &str) -> Text {
    match word {
        "app" => t("A repair in the app", "إصلاح من التطبيق"),
        "restart" => t("I restarted the router", "أعدت تشغيل الراوتر"),
        "phone_restart" => t("I restarted the phone", "أعدت تشغيل الهاتف"),
        "cable" => t("A wire was loose", "كان أحد الأسلاك مرتخياً"),
        "power" => t("The electricity came back", "عادت الكهرباء"),
        "company" => t("The company fixed it", "أصلحته الشركة"),
        "paid" => t("I paid or renewed", "دفعت أو جددت الاشتراك"),
        "settings" => t("I changed a setting", "غيّرت أحد الإعدادات"),
        "router_changed" => t("A new router or a new setting in it", "راوتر جديد أو تغيير في إعداداته"),
        "itself" => t("It came back by itself", "عاد وحده"),
        "other" => t("Something else, or I don't know", "شيء آخر أو لا أعرف"),
        "not_yet" => t("Still not working", "ما زال لا يعمل"),
        other => t(own(&json!(other)), own(&json!(other))),
    }
}

fn case_rows(case: &Value) -> Vec<Row> {
    let same = |text: String| t(text.clone(), text);
    let row = |fields, label, value| Row { fields, label, value, note: None };
    let nothing = || t("Nothing", "لا شيء");

    let router = &case["router"];
    let name = ["brand", "model"].iter().filter_map(|key| router[*key].as_str()).collect::<Vec<_>>().join(" ");
    let router = match (name.is_empty(), router["family"].as_str()) {
        (true, None) => t("Not known", "غير معروف"),
        (_, None) => same(own(&json!(name))),
        (_, Some(family)) => same(own(&json!(format!("{name} ({family})").trim()))),
    };
    let signs = list(&case["signs"]).iter().map(|sign| describe_case_sign(sign.as_str().unwrap_or("?"))).collect();

    let (who, sure) = (field(case, "who"), field(case, "sure"));
    let blame = match describe_blame(who, "probably") {
        // The report gives no name if it isn't sure. Here it has to say what is sent.
        named if sure == "unsure" && !who.is_empty() => {
            let name = |text: &str| text.split_once(": ").map_or(text, |(_, name)| name).to_string();
            t(format!("Perhaps: {}", name(&named.en)), format!("ربما: {}", name(&named.ar)))
        }
        _ => describe_blame(who, sure),
    };
    let card = own(&case["card"]);
    let verdict = t(format!("{} (card {card})", blame.en), format!("{} (البطاقة {card})", blame.ar));

    let tried = |step: &Value| {
        let what = describe_action(field(step, "what"), "", &Value::Null);
        let end = match field(step, "end") {
            "fixed" => t("solved", "حُلّت المشكلة"),
            "already-gone" => t("the problem was gone already", "كانت المشكلة قد انتهت"),
            "not-yet" => t("not solved yet", "لم تُحل بعد"),
            "no-help" => t("it didn't help", "لم يفد ذلك"),
            "unconfirmed" => t("not known whether it helped", "لا نعرف إن أفاد ذلك"),
            "failed" => t("it didn't work", "لم ينجح ذلك"),
            other => same(own(&json!(other))),
        };
        t(format!("{}: {}", what.en, end.en), format!("{}: {}", what.ar, end.ar))
    };
    let ai = &case["ai"];
    let advice = if ai.is_null() {
        nothing()
    } else {
        let what = match field(ai, "pick").split_once(':') {
            Some(("ask", question)) => {
                let text = &describe_question(question, &Value::Null)["text"];
                t(field(text, "en"), field(text, "ar"))
            }
            Some(("do", action)) => describe_action(action, "", &Value::Null),
            Some(("card", card)) => {
                let card = own(&json!(card));
                t(format!("The card {card}"), format!("البطاقة {card}"))
            }
            Some(("check", _)) => t("Check again", "افحص مرة أخرى"),
            _ => nothing(),
        };
        let more = own(&json!(format!("{}, {}", field(ai, "model"), field(ai, "sure"))));
        t(format!("{} ({more})", what.en), format!("{} ({more})", what.ar))
    };
    let end = match (field(case, "result"), case["solved_by"].as_str()) {
        ("solved", Some(word)) => {
            let how = describe_solution(word);
            t(format!("Solved. {}", how.en), format!("انتهت المشكلة. {}", how.ar))
        }
        ("solved", None) => t("Solved. Nobody said how", "انتهت المشكلة. لم يقل أحد كيف"),
        ("unsolved", _) => t("Not solved", "لم تُحل المشكلة"),
        _ => t("Nobody said", "لم يقل أحد"),
    };
    vec![
        row(&["day"], t("Day", "اليوم"), same(own(&case["day"]))),
        row(&["router"], t("Router", "الراوتر"), router),
        row(&["signs"], t("What the app saw", "ما رآه التطبيق"), lines_of(signs, nothing())),
        row(&["card", "who", "sure"], t("Its verdict", "حكمه"), verdict),
        row(
            &["tried"],
            t("What was tried", "ما جُرّب"),
            lines_of(list(&case["tried"]).iter().map(tried).collect(), nothing()),
        ),
        row(&["ai"], t("What the app suggested", "ما اقترحه التطبيق"), advice),
        row(&["result", "solved_by"], t("How it ended", "كيف انتهى"), end),
        row(&["app"], t("App version", "إصدار التطبيق"), same(own(&case["app"]))),
        row(&["library"], t("Card version", "إصدار البطاقات"), same(own(&case["library"]))),
        Row {
            fields: &["id", "format"],
            label: t("Random number", "رقم عشوائي"),
            value: same(own(&json!(format!("{} ({})", field(case, "id"), case["format"])))),
            note: Some(t(
                "Only so that nothing is counted twice. It's new for each case.",
                "فقط كي لا يُحسب شيء مرتين. وهو جديد لكل حالة.",
            )),
        },
    ]
}

/// A case as rows for a person, field by field: [{"label":{},"value":{},"note":{}|null}]. A
/// value can have several lines.
pub fn describe_case(case: &Value) -> Vec<Value> {
    let row = |row: &Row| json!({"label": row.label, "value": row.value, "note": row.note});
    case_rows(case).iter().map(row).collect()
}

/// The fields of a case that `describe_case` puts into words, for the test that none is
/// missing.
pub fn described_fields() -> Vec<&'static str> {
    case_rows(&Value::Null).iter().flat_map(|row| row.fields).copied().collect()
}

/// What the app asks about a case, "what_helped" or "is_it_back":
/// {"text":{},"answers":[{"id":"company","text":{}}]}. `answers` are A7's words for it.
pub fn describe_case_question(kind: &str, answers: &[&str]) -> Value {
    let text = match kind {
        "is_it_back" => t(
            "Something was wrong with your internet. Is it back? What helped?",
            "كان في الإنترنت عندك مشكلة. هل عاد؟ وما الذي أفاد؟",
        ),
        "what_helped" => t("It works again. What helped?", "عاد الإنترنت. ما الذي أفاد؟"),
        _ => return Value::Null,
    };
    let answer = |id: &&str| json!({"id": id, "text": describe_solution(id)});
    json!({"text": text, "answers": answers.iter().map(answer).collect::<Vec<_>>()})
}

// ---- What to try next (AI1) ----

/// What AI1 suggests, in all its words for the page: {"kind":"ask"|"do"|"card"|"check"|"end",
/// "head":{},"title":{},"text":{}|null,"steps":[..],"question":{}|null,"button":{}|null,
/// "message":{}|null}. Null if there's no such suggestion.
///
/// `advice` is as A6 has it, with `restarted` if that was just done, and `known` if what the
/// card says was really seen. `card` is
/// `a2_rules::card_text` of the card that it picked, or null. `verdict` is A2's, `rule` the
/// problem that a repair is for, `at` the time of the check, and `company` the internet
/// company's name, if it's known. The words never say who is
/// to blame: above a card stands "Perhaps".
pub fn describe_advice(
    advice: &Value,
    card: &Value,
    verdict: &Value,
    rule: &str,
    at: &str,
    company: Option<&Text>,
) -> Value {
    let next = t("What to try next", "الخطوة التالية");
    let (kind, id) = field(advice, "pick").split_once(':').unwrap_or(("end", ""));
    let tell = field(advice, "tell");
    let mut said = match kind {
        "ask" => {
            let question = describe_question(id, &verdict["wifi"]);
            json!({"head": next, "title": question["text"], "question": question})
        }
        "do" if is_in_router(id) => {
            let restart = describe_in_router(id);
            json!({"head": next, "title": restart.button, "text": restart.about, "button": restart.button})
        }
        "do" => {
            let visit = describe_visit(rule);
            json!({"head": next, "title": visit.what, "button": visit.button})
        }
        "card" if card.is_object() => {
            let mut steps = with_pictures(&card["steps"]);
            if advice["restarted"] == true {
                steps = without_unplugging(&steps);
            }
            let guess = t("This is only a guess, so it may not be the cause.", "هذا مجرد احتمال، وقد لا يكون هو السبب.");
            json!({"head": t("What to try next. Perhaps:", "الخطوة التالية. ربما:"), "title": card["title"],
                   "text": if advice["known"] == true { card["meaning"].clone() } else { json!(guess) }, "steps": steps})
        }
        "check" => json!({
            "head": next, "title": t("Check everything once more", "افحص كل شيء مرة أخرى"),
            "text": t("The last check was only a short one. A whole one sees more.",
                      "كان الفحص الأخير قصيراً. الفحص الكامل يرى أكثر."),
        }),
        "end" => {
            let text = match tell {
                "owner" if field(verdict, "card") == "hotspot" => t(
                    "Ask whoever owns the other phone whether it still has data, or join another Wi-Fi.",
                    "اسأل صاحب الهاتف الآخر إن بقي عنده رصيد إنترنت، أو اتصل بشبكة أخرى.",
                ),
                "company" => t(
                    "Call your internet company now, or send them the ready message.",
                    "اتصل الآن بشركة الإنترنت، أو أرسل إليها الرسالة الجاهزة.",
                ),
                "mobile" => t(
                    "Call your mobile company now, or send them the ready message.",
                    "اتصل الآن بشركة الاتصالات، أو أرسل إليها الرسالة الجاهزة.",
                ),
                // It may be the person's own Wi-Fi or a café's.
                "owner" => t(
                    "If this Wi-Fi is yours, call your internet company. If not, ask the people it belongs to.",
                    "إذا كانت هذه الشبكة لك، فاتصل بشركة الإنترنت. وإلا فاسأل أصحابها.",
                ),
                _ => {
                    t("Show the report to somebody who can look at it.", "أرِ التقرير لشخص يستطيع أن يفحص المشكلة عندك.")
                }
            };
            json!({"head": null, "title": t("There's nothing left to try here", "لم يبقَ شيء نجربه هنا"), "text": text})
        }
        _ => return Value::Null,
    };
    let signs: Vec<Text> = list(&verdict["signs"]).iter().filter_map(|s| describe_sign(s.as_str()?)).collect();
    let card = field(verdict, "card");
    let message = message_for(field(verdict, "tell"), card, &signs, at, company)
        .or_else(|| message_for(tell, card, &signs, at, company));
    (said["kind"], said["message"]) = (json!(kind), json!(message));
    for (key, nothing) in
        [("steps", json!([])), ("text", Value::Null), ("question", Value::Null), ("button", Value::Null)]
    {
        if said[key].is_null() {
            said[key] = nothing;
        }
    }
    said
}

// ---- The auto fix run ----
// The manager works through the steps and keeps only fixed words. These are the sentences for them.
// None of them claims more than the app did: a line that came back by itself was repaired by nobody.

/// One step of a run: what it is, what that means, and what is going on while it's done. `step` is a
/// step of AI1's `ALONE`, or "ai" for the row that holds the picked ones.
pub fn describe_run_step(step: &str, by_model: bool) -> Value {
    let (text, about, now) = match step {
        "ai" => (
            if by_model {
                t("AI fix", "إصلاح بالذكاء الاصطناعي")
            } else {
                t("Smart fix", "إصلاح ذكي")
            },
            t(
                "The app picks what it can still do by itself, one step after the other.",
                "يختار التطبيق ما يستطيع فعله بنفسه، خطوة بعد خطوة.",
            ),
            t("Choosing the next step...", "جارٍ اختيار الخطوة التالية..."),
        ),
        "do:restart_router" => (
            describe_restart().button,
            t(
                "Everyone on this Wi-Fi is offline for about 3 minutes.",
                "ينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق.",
            ),
            t("Restarting the router...", "جارٍ إعادة تشغيل الراوتر..."),
        ),
        "look:router" => (
            t("Look inside the router", "انظر داخل الراوتر"),
            t(
                "The app signs in and reads how the line is. It changes nothing.",
                "يدخل التطبيق إلى الراوتر ويقرأ حالة الخط، ولا يغيّر شيئاً.",
            ),
            t("Looking inside the router...", "جارٍ النظر داخل الراوتر..."),
        ),
        "do:reconnect_line" => (
            t("Connect the router to the internet again", "أعد اتصال الراوتر بالإنترنت"),
            t(
                "The router ends its internet connection and starts a new one. No setting is changed.",
                "ينهي الراوتر اتصاله بالإنترنت ثم يبدأ اتصالاً جديداً. لا يتغير أي إعداد.",
            ),
            t("The router is connecting again...", "الراوتر يعيد الاتصال..."),
        ),
        "do:router_dns" => (
            t("Give the router other name servers (DNS)", "ضع في الراوتر خوادم أسماء أخرى (DNS)"),
            t(
                "This changes one setting in the router. If it doesn't help, the app puts it back.",
                "يغيّر هذا إعداداً واحداً في الراوتر. إذا لم يفد، يعيده التطبيق كما كان.",
            ),
            t("Changing the router's name servers...", "جارٍ تغيير خوادم الأسماء في الراوتر..."),
        ),
        "do:wifi_channel" => (
            t("Move the Wi-Fi to a quieter channel", "انقل الواي فاي إلى قناة أهدأ"),
            t(
                "This changes one setting in the router. If it doesn't help, the app puts it back.",
                "يغيّر هذا إعداداً واحداً في الراوتر. إذا لم يفد، يعيده التطبيق كما كان.",
            ),
            t("Changing the Wi-Fi channel...", "جارٍ تغيير قناة الواي فاي..."),
        ),
        "do:router_dhcp" => (
            t("Let the router give out addresses again", "اجعل الراوتر يوزع العناوين من جديد"),
            t(
                "This switches on one setting in the router, so that new devices can join.",
                "يفعّل هذا إعداداً واحداً في الراوتر حتى تتمكن أجهزة جديدة من الاتصال.",
            ),
            t("Changing the router's setting...", "جارٍ تغيير إعداد الراوتر..."),
        ),
        "do:retest" => (
            t("Let Android test this Wi-Fi again", "اجعل أندرويد يفحص هذه الشبكة من جديد"),
            t("So that the phone uses the Wi-Fi again if it works.", "ليعود الهاتف إلى استخدام الواي فاي إن كان يعمل."),
            t("Android is testing the Wi-Fi...", "يفحص أندرويد الشبكة..."),
        ),
        "check:full" => (
            t("Check everything", "افحص كل شيء"),
            t("The app looks at the whole way to the internet.", "ينظر التطبيق إلى الطريق كله حتى الإنترنت."),
            t("Checking everything...", "جارٍ فحص كل شيء..."),
        ),
        "wait:router" => (
            t("Wait until the router has started", "انتظر حتى يكتمل تشغيل الراوتر"),
            t(
                "The app looks every few seconds, for 4 minutes at most.",
                "ينظر التطبيق كل بضع ثوانٍ، لمدة 4 دقائق على الأكثر.",
            ),
            t("Waiting for the router...", "بانتظار الراوتر..."),
        ),
        "wait:line" => (
            t("Watch whether the internet comes back", "راقب إن كان الإنترنت سيعود"),
            t("The app looks every 10 seconds, for 2 minutes.", "ينظر التطبيق كل 10 ثوانٍ، لمدة دقيقتين."),
            t("Waiting for the internet...", "بانتظار الإنترنت..."),
        ),
        _ => return Value::Null,
    };
    json!({"text": text, "about": about, "now": now})
}

/// How a step ended. `state` is "yes", "no" or "skipped", and `reason` a word of the manager, or of
/// `describe_restart_end` for a restart.
pub fn describe_run_said(step: &str, state: &str, reason: &str) -> Option<Text> {
    let action = step.strip_prefix("do:").unwrap_or_default();
    Some(match (state, reason) {
        ("skipped", "without") => t("Left out, as you wanted.", "تُركت كما أردت."),
        ("skipped", "not_sent") => t("The app was closed before this.", "أُغلق التطبيق قبل هذه الخطوة."),
        ("skipped", "cut_off") => t("It was interrupted.", "انقطعت."),
        ("skipped", "stopped") => t("You stopped it.", "أوقفتها أنت."),
        ("skipped", _) => t("This wasn't needed.", "لم تكن هناك حاجة إليها."),
        ("no", "still_restarting") => t(
            "You stopped it. The router may still be restarting.",
            "أوقفتها أنت. قد يكون الراوتر ما زال يعيد التشغيل.",
        ),
        ("yes", found) if step == "look:router" => describe_look(found),
        ("no", reason) if step == "look:router" => describe_router_end("look_router", reason),
        ("no" | "yes", reason) if is_in_router(action) && !reason.is_empty() => describe_router_end(action, reason),
        ("yes", _) => match step {
            "wait:line" => t("The internet came back by itself.", "عاد الإنترنت من نفسه."),
            "wait:router" => t("The router has started, and it works again.", "اكتمل تشغيل الراوتر وعاد كل شيء للعمل."),
            "check:full" => t("It works now.", "كل شيء يعمل الآن."),
            _ => t("That solved it.", "هذا حل المشكلة."),
        },
        ("no", "back") => {
            t("The router answers now, but the problem is still there.", "الراوتر يرد الآن، لكن المشكلة ما زالت موجودة.")
        }
        ("no", _) => match step {
            "wait:line" => t("It didn't come back.", "لم يعد الإنترنت."),
            "wait:router" => t("The router doesn't answer yet.", "الراوتر لا يرد بعد."),
            "check:full" => t("The problem is still there.", "المشكلة ما زالت موجودة."),
            _ => t("It didn't help.", "لم يفد ذلك."),
        },
        _ => return None,
    })
}

/// What the app saw inside the router: one of the words that A2's `seen_inside` has for it.
pub fn describe_look(found: &str) -> Text {
    let sign = match found {
        "router_bad" => "router_dns_bad",
        "company_bad" => "company_dns_bad",
        "cable_out" => "line_cable_out",
        "login_refused" => "line_login_refused",
        "no_answer" => "line_no_answer",
        "up" => "wan_up",
        "down" => "wan_down",
        "up_private" => {
            return t(
                "The router says: I'm connected to the box before me.",
                "يقول الراوتر: أنا متصل بالجهاز الذي قبلي.",
            );
        }
        _ => "",
    };
    let silent = || t("The router didn't say how its line is.", "لم يقل الراوتر كيف حال الخط.");
    describe_sign(sign).unwrap_or_else(silent)
}

/// How a run ended. `kind`: "solved", "only_you", "company", "stopped" or "cut_off". `word`: for
/// "solved" the step that did it, for "company" whom to tell, otherwise why.
pub fn describe_run_end(kind: &str, word: &str) -> Text {
    match (kind, word) {
        ("solved", "do:restart_router") => describe_restart_end("solved"),
        ("solved", "do:reconnect_line") => describe_router_end("reconnect_line", "line_back"),
        ("solved", "do:router_dns") => describe_router_end("router_dns", "solved"),
        ("solved", "do:wifi_channel") => describe_router_end("wifi_channel", "channel_better"),
        ("solved", "wait:line") => {
            t("The internet came back by itself. The app only watched.", "عاد الإنترنت من نفسه. التطبيق راقب فقط.")
        }
        ("solved", _) => t("The internet works again.", "عاد الإنترنت للعمل."),
        ("only_you", _) => t(
            "The app did everything it can by itself. The next step is yours.",
            "فعل التطبيق كل ما يستطيع فعله بنفسه. الخطوة التالية عليك.",
        ),
        ("company", "mobile") => t(
            "The app did everything it can by itself. Now only the mobile company can help.",
            "فعل التطبيق كل ما يستطيع فعله بنفسه. الآن لا يساعدك إلا شركة الاتصالات.",
        ),
        ("company", _) => t(
            "The app did everything it can by itself. Now only the internet company can help.",
            "فعل التطبيق كل ما يستطيع فعله بنفسه. الآن لا يساعدك إلا شركة الإنترنت.",
        ),
        ("stopped", "still_restarting") => t(
            "You stopped the auto fix. The router may still be restarting, so wait 3 minutes and check again.",
            "أوقفت الإصلاح التلقائي. قد يكون الراوتر ما زال يعيد التشغيل، لذلك انتظر 3 دقائق ثم افحص مرة أخرى.",
        ),
        ("stopped", _) => t("You stopped the auto fix.", "أوقفت الإصلاح التلقائي."),
        (_, "other_network") => t(
            "It looks like the phone isn't on that router's Wi-Fi any more, so the app stopped. Join it and check again.",
            "يبدو أن الهاتف لم يعد على شبكة ذلك الراوتر، لذلك توقف التطبيق. اتصل بها ثم افحص مرة أخرى.",
        ),
        (_, "vpn_on") => t(
            "A VPN is on now, so the app can't see your router and stopped. Turn the VPN off and check again.",
            "يوجد VPN يعمل الآن، لذلك لا يرى التطبيق الراوتر وتوقف. أطفئ الـ VPN ثم افحص مرة أخرى.",
        ),
        _ => t(
            "The auto fix was interrupted. Check again to see how things are.",
            "انقطع الإصلاح التلقائي. افحص مرة أخرى لترى النتيجة.",
        ),
    }
}

/// Why no run is offered: "wifi", "company", "done", or "you".
pub fn describe_no_run(why: &str) -> Text {
    match why {
        "wifi" => t("The phone isn't on your Wi-Fi.", "الهاتف ليس على شبكتك."),
        "company" => t("Only the internet company can repair this.", "لا يستطيع إصلاح هذا إلا شركة الإنترنت."),
        "done" => t("There's nothing left that the app can do by itself.", "لم يبقَ شيء يستطيع التطبيق فعله بنفسه."),
        _ => t("Only you can solve this one. Follow the steps.", "لا يقدر على حل هذه المشكلة غيرك. اتبع الخطوات."),
    }
}

/// The question before a run. `restarts`: the app signs in to the router and may restart it, and that can be
/// left out. `channel`: it may also change the Wi-Fi's channel, because the neighbours crowd the present one.
pub fn describe_run_question(restarts: bool, channel: bool) -> Value {
    let about = if restarts {
        t(
            "The app signs in to your router and reads how the internet line is, which DNS it uses, how many devices it has \
             and whether its Wi-Fi has a timer or a filter. Names and passwords that stand there aren't kept. So it sees whether the fault is in the router or after \
             it. Then it may let the router connect again or restart it: everyone on this Wi-Fi is offline for about 3 \
             minutes. If only the names of websites aren't found, it may change one setting, the router's DNS, and puts it \
             back if that doesn't help. You can stop it at any time.",
            "يدخل التطبيق إلى الراوتر ويقرأ حالة خط الإنترنت، وأي DNS يستخدم، وكم جهازاً متصلاً به، وهل للواي فاي مؤقت أو قائمة منع. لا يحتفظ بالأسماء وكلمات \
             المرور الموجودة هناك. هكذا يرى إن كان العطل في الراوتر أو بعده. ثم قد يجعل الراوتر يتصل من جديد أو يعيد تشغيله: \
             ينقطع الإنترنت عن كل من يستخدم هذه الشبكة لحوالي 3 دقائق. إذا كانت أسماء المواقع وحدها لا تعمل، فقد يغيّر إعداداً \
             واحداً هو DNS في الراوتر، ويعيده كما كان إذا لم يفد ذلك. يمكنك إيقافه في أي وقت.",
        )
    } else {
        t(
            "The app checks everything and watches whether the internet comes back. This takes a few minutes, and nothing is \
             changed. You can stop it at any time.",
            "يفحص التطبيق كل شيء ويراقب إن كان الإنترنت سيعود. يستغرق ذلك بضع دقائق ولا يتغير أي شيء. يمكنك إيقافه في أي وقت.",
        )
    };
    let also = t(
        " Many networks near you use the same Wi-Fi channel as yours. So the app may also change the channel of your Wi-Fi \
         in the router, and puts it back if the Wi-Fi isn't better then. Its name and password stay the same.",
        " شبكات كثيرة قربك تستخدم قناة الواي فاي نفسها. لذلك قد يغيّر التطبيق أيضاً قناة شبكتك في الراوتر، ويعيدها كما كانت إذا \
         لم تتحسن الشبكة. اسمها وكلمة مرورها لا يتغيران.",
    );
    let about = if restarts && channel { t(about.en + &also.en, about.ar + &also.ar) } else { about };
    let without = restarts.then(|| t("Start without the router", "ابدأ دون الراوتر"));
    json!({"text": t("Start the auto fix?", "هل تريد بدء الإصلاح التلقائي؟"), "about": about,
           "yes": t("Start", "ابدأ"), "without": without})
}

// ---- The report ----

/// Everything a report is made of.
pub struct Input<'a> {
    pub scan_id: i64,
    pub scanned_at: &'a str,
    pub scan: &'a Value,
    /// A2's findings for this scan, newest first, as A6 returns them.
    pub findings: Vec<Value>,
    /// What was done after this scan and before the next one, newest first.
    pub fixes: Vec<Fix>,
    pub rollbacks: Vec<Snapshot>,
    /// A2's verdict, if there is one. Only a phone has it.
    pub verdict: Option<Value>,
    /// What the person wants to fix while the phone isn't on a Wi-Fi: "home" or "mobile".
    pub goal: Option<String>,
    /// The name of the internet company, if it's known.
    pub company: Option<Text>,
}

const SEVERITIES: [&str; 3] = ["critical", "warning", "info"];

/// Builds the report. Uses nothing but its input, so the same input always
/// gives the same report.
pub fn build(mut input: Input) -> Value {
    // Oldest first is A2's order. The same problem is reported once.
    input.findings.reverse();
    let mut seen = std::collections::HashSet::new();
    input.findings.retain(|f| seen.insert(field(f, "finding_id").to_string()));
    input.findings.sort_by_key(|f| SEVERITIES.iter().position(|s| f["severity"] == *s));

    let problems: Vec<Value> = input.findings.iter().map(|f| problem(f, &input.fixes, &input.rollbacks)).collect();
    let scan = input.scan;
    let wifi = scan["wifi_connection"]["ssid"].as_str().filter(|s| !s.is_empty());
    let mut report = json!({
        "report_version": VERSION,
        "scan_id": input.scan_id,
        "scanned_at": input.scanned_at,
        "status": null,
        "headline": null,
        "summary": null,
        "problems": problems,
        "changes": changes(&input.fixes, &input.rollbacks),
        "facts": {
            "local_ip": scan["local_ip"],
            "router": scan["gateway"],
            "internet": scan["internet"]["reachable"],
            "dns_working": scan["dns_resolution"]["any_working"],
            "devices": list(&scan["devices"]).len(),
            "wifi": wifi,
            "download_mbps": scan["throughput"]["mbps"],
        },
    });
    if scan["throughput"]["plan_mbps"].is_number() {
        report["facts"]["plan_mbps"] = scan["throughput"]["plan_mbps"].clone();
    }
    if scan["phone"].is_object() {
        let wifi = &scan["wifi_connection"];
        for (key, value) in [
            ("connection", scan["phone"]["checked"].clone()),
            ("signal", json!(signal_bars(wifi["signal_dbm"].as_i64()))),
            ("wifi_band", wifi["band"].clone()),
            ("link_mbps", wifi["tx_rate_mbps"].clone()),
            ("path", way(scan)),
            ("goal", json!(input.goal)),
        ] {
            report["facts"][key] = value;
        }
    }
    if let Some(verdict) = &input.verdict {
        apply_verdict(&mut report, verdict, input.company.as_ref());
        let first = &mut report["problems"][0];
        let crowded = input.findings.iter().find(|f| f["rule_id"] == "wifi_crowded");
        if let ("crowded", Some(finding)) = (field(verdict, "card"), crowded) {
            let (meaning, best) = (&first["meaning"], best_channel(finding));
            let more = |lang: &str, best: &str| format!("{} {best}", field(meaning, lang));
            first["meaning"] = json!(t(more("en", &best.en), more("ar", &best.ar)));
        }
        // With an address typed in by hand the phone also asks a DNS that somebody typed in.
        if verdict["card"] == "names" && scan["phone"]["link"]["fixed_address"] == true {
            let forget = draw(
                "forget",
                "Tap your network, choose Forget, then join it again with its password.",
                "اضغط على شبكتك واختر «نسيان الشبكة»، ثم اتصل بها من جديد بكلمة المرور.",
            );
            let steps = std::iter::once(json!(forget)).chain(list(&first["steps"]).iter().cloned());
            first["steps"] = steps.collect();
        }
    }
    // Nothing was found that stops the phone, but the person may know better.
    let works = scan["internet"]["reachable"] == true && input.verdict.is_none();
    if scan["phone"].is_object() && works {
        report["trouble"] = describe_question("trouble", &Value::Null);
    }
    judge(&mut report);
    report
}

/// Says how things are, from the problems in the report.
fn judge(report: &mut Value) {
    let count = |test: &dyn Fn(&Value) -> bool| list(&report["problems"]).iter().filter(|p| test(p)).count();
    let open = |severity: &str| count(&|p| p["severity"] == severity && p["solved"] == false);
    let (critical, warning) = (open("critical"), open("warning"));
    let solved = count(&|p| p["solved"] == true && p["severity"] != "info");
    let status = match (critical, warning) {
        (0, 0) => "good",
        (0, _) => "attention",
        _ => "problem",
    };
    let summary = summary(report["facts"]["internet"].as_bool(), critical + warning, solved);
    report["status"] = json!(status);
    report["headline"] = json!(headline(status));
    report["summary"] = json!(summary);
}

fn changes(fixes: &[Fix], rollbacks: &[Snapshot]) -> Vec<Value> {
    let mut all: Vec<Value> = fixes.iter().filter(|f| f.status != "reset").map(change).collect();
    all.extend(rollbacks.iter().filter(|r| r.state["dry_run"] != true).map(rollback));
    all.sort_by(|a, b| field(b, "when").cmp(field(a, "when")));
    all
}

fn headline(status: &str) -> Text {
    match status {
        "good" => t("Your network looks good", "شبكتك تعمل بشكل جيد"),
        "attention" => t("Your network needs some attention", "شبكتك تحتاج إلى بعض الانتباه"),
        _ => t("Your network has a problem", "توجد مشكلة في شبكتك"),
    }
}

fn summary(internet: Option<bool>, open: usize, solved: usize) -> Text {
    let mut text = match internet {
        Some(true) => t("The internet works.", "الإنترنت يعمل."),
        Some(false) => t("There was no internet during this check.", "لم يكن هناك إنترنت أثناء هذا الفحص."),
        None => t("The internet wasn't checked.", "لم يتم فحص الإنترنت."),
    };
    let mut add = |en: String, ar: String| {
        text.en += &format!(" {en}");
        text.ar += &format!(" {ar}");
    };
    match open {
        0 => add("No open problems.".into(), "لا توجد مشاكل حالياً.".into()),
        1 => add("1 problem is open.".into(), "توجد مشكلة واحدة.".into()),
        2 => add("2 problems are open.".into(), "توجد مشكلتان.".into()),
        n @ 3..=10 => add(format!("{n} problems are open."), format!("توجد {n} مشاكل.")),
        n => add(format!("{n} problems are open."), format!("توجد {n} مشكلة.")),
    }
    match solved {
        0 => {}
        1 => add("1 was solved.".into(), "تم حل مشكلة واحدة.".into()),
        2 => add("2 were solved.".into(), "تم حل مشكلتين.".into()),
        n @ 3..=10 => add(format!("{n} were solved."), format!("تم حل {n} مشاكل.")),
        n => add(format!("{n} were solved."), format!("تم حل {n} مشكلة.")),
    }
    text
}

/// Whether going back to an earlier check changed a repaired setting again.
fn taken_back(fix: &Fix, fixes: &[Fix], rollbacks: &[Snapshot]) -> bool {
    // Rollbacks from before A3 made them were events of their own.
    let events = rollbacks.iter().filter(|r| r.created_at > fix.started_at);
    let events = events.flat_map(|r| list(&r.state["differences"])).filter(|d| d["action"] == "reverted");
    let in_place =
        |f: &&Fix| f.id > fix.id && f.action == "restore" && !["undone", "failed", "rolled-back"].contains(&&*f.status);
    let later: Vec<&Value> =
        events.chain(fixes.iter().filter(in_place).flat_map(|f| list(&f.details["changes"]))).collect();
    list(&fix.details["changes"]).iter().any(|c| {
        later.iter().any(|d| ["category", "target"].iter().all(|k| d[k] == c[k]) && d["baseline"] != c["baseline"])
    })
}

/// The steps of a card, each with its drawing. Cards of format 4 say which one; for older
/// ones the words decide, and the button below them says "Check again" already.
fn with_pictures(steps: &Value) -> Value {
    let drawn = |step: &Value| {
        let mut step = step.clone();
        if step.get("picture").is_none() {
            step["picture"] = json!(picture(field(&step, "en")));
        }
        step
    };
    list(steps).iter().filter(|step| step["en"] != "Check again.").map(drawn).collect()
}

/// The steps without those that turn the router off and on: that was just done.
fn without_unplugging(steps: &Value) -> Value {
    let all = list(steps);
    let plugs = |step: &Value| step["picture"] == "plug_out" || step["picture"] == "plug_in";
    let after = |n: usize| n > 0 && all[n].get("picture") == Some(&json!("wait")) && all[n - 1]["picture"] == "plug_in";
    all.iter().enumerate().filter(|(n, step)| !plugs(step) && !after(*n)).map(|(_, step)| step.clone()).collect()
}

fn problem(finding: &Value, fixes: &[Fix], rollbacks: &[Snapshot]) -> Value {
    let Explained { title, meaning, steps } = explain(finding);
    let last = fixes.iter().find(|f| f.finding_id == field(finding, "finding_id") && f.status != "reset");
    let back = last.is_some_and(|f| f.status == "fixed" && taken_back(f, fixes, rollbacks));
    json!({
        "finding_id": finding["finding_id"],
        "rule_id": finding["rule_id"],
        "severity": finding["severity"],
        "fix_classification": finding["fix_classification"],
        "title": title,
        "meaning": meaning,
        "steps": steps,
        "solved": last.is_some_and(|f| f.status == "fixed") && !back,
        "last_result": if back {
            Some(t("It was repaired, but then the earlier setting was put back.", "تم إصلاحها، ثم أُعيد الإعداد السابق."))
        } else {
            last.map(describe_end)
        },
        // For a technician. In English only, as the engines write it.
        "technical": finding["summary"],
    })
}

fn change(fix: &Fix) -> Value {
    let undoable = ["fixed", "unconfirmed", "undo-failed", "started"].contains(&fix.status.as_str());
    let result = match (fix.action.as_str(), fix.status.as_str()) {
        ("restore", "fixed") => put_back(list(&fix.details["changes"]).len(), &fix.details["failed"]),
        _ => describe_end(fix),
    };
    let what = match fix.action.as_str() {
        action if is_in_router(action) => describe_router_done(action, field(&fix.details, "reason")),
        action => describe_action(action, field(&fix.details, "what"), &fix.details["changes"]),
    };
    json!({
        "kind": "fix",
        "id": fix.id,
        "when": fix.started_at,
        "what": what,
        "result": result,
        "status": fix.status,
        // As in A3: a repair that changed no setting leaves nothing to undo.
        "can_undo": undoable && !list(&fix.details["changes"]).is_empty(),
        "technical": fix.details["message"],
    })
}

fn put_back(back: usize, failed: &Value) -> Text {
    let failed = failed.as_u64().unwrap_or(0);
    t(format!("Put back: {back}. Failed: {failed}."), format!("تمت إعادة: {back}. فشل: {failed}."))
}

fn rollback(event: &Snapshot) -> Value {
    let differences = list(&event.state["differences"]);
    let count = |action: &str| differences.iter().filter(|d| d["action"] == action).count();
    let (back, failed) = (count("reverted"), count("failed"));
    let settings: Vec<Text> = differences
        .iter()
        .filter(|d| d["action"] == "reverted")
        .map(|d| describe_setting(field(d, "category"), field(d, "target")))
        .collect();
    json!({
        "kind": "rollback",
        "id": event.id,
        "when": event.created_at,
        "what": t("Settings put back to an earlier check", "إعادة الإعدادات إلى فحص سابق"),
        "result": put_back(back, &json!(failed)),
        "status": if failed > 0 { "failed" } else { "done" },
        "settings": settings,
        "can_undo": false,
        "technical": event.reason,
    })
}

/// The internet company's name for the message about this check. The manager writes it
/// down in A6 as "isp_name": from the home's address, or as the person said it.
pub fn company_of(kept: Option<Value>, scan_id: i64) -> Option<Text> {
    let kept = kept.filter(|kept| kept["scan_id"] == scan_id)?;
    serde_json::from_value(kept["name"].clone()).ok()
}

/// Makes the report on a scan, or on the latest one, and saves it in A6.
/// Returns it with the scan's number. `gone` are the findings that weren't there
/// any more when somebody wanted to repair them: nothing in A6 says so.
pub fn make(db: &Path, key: &Path, scan_id: Option<i64>, gone: &[String]) -> Result<(i64, Value), String> {
    let cache = Cache::open(db, key)?;
    let scan = match scan_id {
        Some(id) => cache.scan(id)?.ok_or_else(|| format!("There is no scan number {id}."))?,
        None => cache.scans(1)?.pop().ok_or("There is no saved scan yet. Run A1 and then A2 with --cache first.")?,
    };
    // Older versions didn't write down which check something belongs to. Then
    // it's the last one before it. Not simply the next in the list: the clock is
    // one of the things this app sets, so it jumps.
    let scans = cache.scan_times(u32::MAX)?;
    let by_time = |at: &str| {
        let before = scans.iter().filter(|(_, scanned)| scanned.as_str() <= at);
        before.max_by(|a, b| (&a.1, a.0).cmp(&(&b.1, b.0))).map(|(id, _)| *id)
    };
    let mut fixes = cache.fixes(None, u32::MAX)?;
    fixes.retain(|f| f.details["scan_id"].as_i64().or_else(|| by_time(&f.started_at)) == Some(scan.id));
    let mut rollbacks = cache.snapshots(None, Some("rollback_event"), 1000)?;
    rollbacks.retain(|r| by_time(&r.created_at) == Some(scan.id));
    let findings = cache.findings(&FindingFilter { scan_id: Some(scan.id), ..Default::default() })?;
    // A repair found out that the problem is gone, so the verdict on it is too.
    let is_gone = |v: &Value| gone.iter().any(|id| v["finding_id"] == **id);
    let verdict = cache.verdict(scan.id)?.filter(|v| !is_gone(v));
    let off_wifi = ["mobile", "none"].iter().any(|c| scan.discovery["phone"]["checked"] == **c);
    let goal = match verdict.as_ref().and_then(|v| v["goal"].as_str()) {
        Some(goal) => Some(goal.to_string()),
        None => cache.answers(scan.id)?["goal"].as_str().filter(|_| off_wifi).map(str::to_string),
    };
    let company = company_of(cache.kept("isp_name")?, scan.id);
    let mut report = build(Input {
        scan_id: scan.id,
        scanned_at: &scan.scanned_at,
        scan: &scan.discovery,
        findings,
        fixes,
        rollbacks,
        verdict,
        goal,
        company,
    });
    for p in report["problems"].as_array_mut().into_iter().flatten() {
        if gone.iter().any(|id| p["finding_id"] == **id) {
            p["solved"] = json!(true);
            p["last_result"] = json!(describe_status("already-gone"));
        }
    }
    judge(&mut report);
    cache.write_report(scan.id, &format!("a5_report v{VERSION}"), &report)?;
    Ok((scan.id, report))
}

/// What the app did so far, newest first, from all checks: the latest ones, and
/// everything that can still be undone. A3 says what that is.
pub fn history(db: &Path, key: &Path, limit: usize, undoable: &[i64]) -> Result<Vec<Value>, String> {
    let cache = Cache::open(db, key)?;
    let mut n = 0;
    let mut fixes = cache.fixes(None, u32::MAX)?;
    fixes.retain(|f| {
        n += usize::from(f.status != "reset");
        n <= limit || undoable.contains(&f.id)
    });
    let rollbacks = cache.snapshots(None, Some("rollback_event"), 50)?;
    let mut all = changes(&fixes, &rollbacks);
    for c in &mut all {
        c["can_undo"] = json!(c["kind"] == "fix" && c["id"].as_i64().is_some_and(|id| undoable.contains(&id)));
    }
    Ok(all)
}

// ---- To send or print ----

fn say(text: &Value, lang: Lang) -> &str {
    field(text, if lang == Lang::Ar { "ar" } else { "en" })
}

/// A stored time in this computer's own time zone.
fn local_time(at: &str) -> String {
    match chrono::DateTime::parse_from_rfc3339(at) {
        Ok(time) => time.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string(),
        Err(_) => at.into(),
    }
}

/// The parts of a report in reading order, as (heading, lines).
fn sections(report: &Value, lang: Lang) -> Vec<(String, Vec<String>)> {
    let pick = |en: &'static str, ar: &'static str| if lang == Lang::Ar { ar } else { en };
    let mut out = Vec::new();
    let mut group = |heading: &str, solved: bool, info: bool| {
        for p in list(&report["problems"]) {
            if (p["severity"] == "info") != info || (p["solved"] == true) != solved {
                continue;
            }
            let mut lines = vec![say(&p["meaning"], lang).to_string()];
            // The question isn't for whom the report is sent to, and it can hold a
            // network's name.
            if p["verdict"].is_object() {
                lines.push(say(&p["verdict"]["blame"], lang).to_string());
                lines.extend(list(&p["verdict"]["signs"]).iter().map(|s| format!("- {}", say(s, lang))));
            }
            lines.extend((!p["last_result"].is_null()).then(|| say(&p["last_result"], lang).to_string()));
            if !solved {
                lines.extend(list(&p["steps"]).iter().enumerate().map(|(i, s)| format!("{}. {}", i + 1, say(s, lang))));
            }
            out.push((format!("{heading}: {}", say(&p["title"], lang)), lines));
        }
    };
    group(pick("Problem", "مشكلة"), false, false);
    group(pick("Solved", "تم الحل"), true, false);
    group(pick("Solved", "تم الحل"), true, true);
    group(pick("Good to know", "للعلم"), false, true);

    let changes: Vec<String> = list(&report["changes"])
        .iter()
        .map(|c| format!("{}  {}: {}", local_time(field(c, "when")), say(&c["what"], lang), say(&c["result"], lang)))
        .collect();
    if !changes.is_empty() {
        let on_phone = report["facts"]["connection"].is_string();
        let did = if on_phone { "ما قام به التطبيق" } else { "ما قام به البرنامج" };
        out.push((pick("What this app did", did).into(), changes));
    }
    let facts = &report["facts"];
    let yes_no = |v: &Value| match v.as_bool() {
        Some(true) => pick("yes", "نعم").to_string(),
        Some(false) => pick("no", "لا").to_string(),
        None => pick("not checked", "لم يُفحص").to_string(),
    };
    let mut lines = vec![
        format!("{}: {}", pick("Internet works", "الإنترنت يعمل"), yes_no(&facts["internet"])),
        format!(
            "{}: {}",
            pick("Router", "الراوتر"),
            match facts["router"].as_str() {
                Some(router) => router,
                // Mobile data has none, and a VPN hides it.
                None if facts["path"]["router"] == "unknown" => pick("not checked", "لم يُفحص"),
                None => pick("not found", "غير موجود"),
            }
        ),
        format!("{}: {}", pick("Devices found", "الأجهزة الموجودة"), facts["devices"]),
    ];
    if let Some(speed) = facts["download_mbps"].as_f64() {
        lines.push(format!("{}: {speed} Mbps", pick("Download speed", "سرعة التحميل")));
    }
    out.push((pick("This network", "هذه الشبكة").into(), lines));
    out
}

/// The report as plain text, for a message.
pub fn to_text(report: &Value, lang: Lang) -> String {
    let mut out = format!(
        "{}\n{}\n{}\n",
        say(&report["headline"], lang),
        say(&report["summary"], lang),
        local_time(field(report, "scanned_at"))
    );
    for (heading, lines) in sections(report, lang) {
        out += &format!("\n{heading}\n");
        for line in lines {
            out += &format!("  {line}\n");
        }
    }
    out
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The report as one web page that opens anywhere and prints well.
pub fn to_html(report: &Value, lang: Lang) -> String {
    let (code, direction) = if lang == Lang::Ar { ("ar", "rtl") } else { ("en", "ltr") };
    let headline = escape(say(&report["headline"], lang));
    let mut body = String::new();
    for (heading, lines) in sections(report, lang) {
        body += &format!("<h2>{}</h2>\n", escape(&heading));
        for line in lines {
            body += &format!("<p>{}</p>\n", escape(&line));
        }
    }
    let color = match field(report, "status") {
        "good" => "#1a7f4b",
        "attention" => "#a35c00",
        _ => "#b3261e",
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"{code}\" dir=\"{direction}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width\">\n<title>{headline}</title>\n<style>\n\
         body {{ font: 16px/1.6 \"Segoe UI\", Tahoma, \"Noto Sans Arabic\", sans-serif; max-width: 44em; margin: 2em auto; \
         padding: 0 1em; color: #1c2024; }}\n\
         h1 {{ color: {color}; margin-bottom: 0; }}\nh2 {{ font-size: 1.1em; margin: 1.6em 0 .2em; }}\n\
         p {{ margin: .2em 0; }}\nh2, p {{ break-inside: avoid; }}\n</style>\n</head>\n<body>\n<h1>{headline}</h1>\n\
         <p>{}</p>\n<p>{}</p>\n{body}</body>\n</html>\n",
        escape(say(&report["summary"], lang)),
        escape(&local_time(field(report, "scanned_at")))
    )
}

// ---- The program: options and printing ----

/// Offline Report Generator (Module A5): explains the latest check in plain words, in English or Arabic
#[derive(Parser)]
#[command(name = "a5_report", version = VERSION)]
struct Args {
    /// The report's language
    #[arg(long, value_enum, default_value = "en")]
    lang: Lang,
    /// Report on this scan instead of the latest
    #[arg(long, value_name = "ID")]
    scan_id: Option<i64>,
    /// Also save it as a web page
    #[arg(long, value_name = "PATH")]
    html: Option<PathBuf>,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
}

fn run(args: &Args) -> Result<(), String> {
    let (_, report) = make(&args.cache_db, &args.cache_key, args.scan_id, &[])?;
    print!("{}", to_text(&report, args.lang));
    if let Some(path) = &args.html {
        std::fs::write(path, to_html(&report, args.lang))
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        println!("\nSaved as {}", path.display());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn finding(rule: &str, severity: &str) -> Value {
        json!({"finding_id": rule, "rule_id": rule, "target": "Wi-Fi", "severity": severity, "summary": "A2's words",
               "fix_classification": "guided-fix", "evidence": {}})
    }

    fn fix(id: i64, finding: &str, status: &str) -> Fix {
        Fix {
            id,
            started_at: format!("2026-12-30T10:0{id}:00+00:00"),
            finished_at: None,
            finding_id: finding.into(),
            rule_id: finding.into(),
            action: "enable_adapter".into(),
            status: status.into(),
            details: json!({"what": "Turn on the network adapter 'Wi-Fi'",
                            "changes": [{"target": "Wi-Fi", "baseline": true, "current": false}]}),
        }
    }

    fn report(findings: Vec<Value>, fixes: Vec<Fix>) -> Value {
        let scan = json!({"internet": {"reachable": true}, "devices": [{}, {}], "gateway": "192.168.1.1"});
        let at = "2026-12-30T10:00:00+00:00";
        build(Input {
            scan_id: 1,
            scanned_at: at,
            scan: &scan,
            findings,
            fixes,
            rollbacks: vec![],
            verdict: None,
            goal: None,
            company: None,
        })
    }

    /// The names of A2's rules, read from its code.
    fn rules() -> Vec<String> {
        let source = include_str!("a2_rules.rs");
        let source = &source[..source.find("// ---- The program").unwrap()];
        let mut rules = vec!["wifi_radio_software_off".to_string(), "wifi_radio_hardware_off".to_string()];
        let name = regex::Regex::new(r#"(?:finding\(\s*|add\(|\(|=> \{?\s*\()"([a-z]+(?:_[a-z]+)+)","#).unwrap();
        rules.extend(name.captures_iter(source).map(|c| c[1].to_string()));
        rules.sort();
        rules.dedup();
        rules
    }

    #[test]
    fn every_rule_is_explained_in_both_languages() {
        let rules = rules();
        assert!(rules.len() >= 37, "{rules:?}");
        let drawings: BTreeSet<&str> = include_str!("data/drawings.svg")
            .split("<symbol id=\"do-")
            .skip(1)
            .filter_map(|rest| rest.split_once('"'))
            .map(|(id, _)| id)
            .collect();
        // Only the question about the light shows this one.
        let mut used = BTreeSet::from(["los_light"]);
        let explained = |rule: &str, e: &Explained| {
            assert_ne!(e.title.en, "A2's words", "{rule} has no explanation");
            for text in [&e.title, &e.meaning].into_iter().chain(e.steps.iter().map(|step| &step.text)) {
                assert!(!text.en.is_empty(), "{rule}");
                assert!(text.ar.chars().any(|c| ('\u{600}'..'\u{700}').contains(&c)), "{rule}: {}", text.ar);
            }
        };
        for rule in rules {
            // Only a phone has these.
            if !rule.starts_with("phone_") && rule != "wifi_crowded" {
                explained(&rule, &explain(&finding(&rule, "warning")));
            }
            // What a phone never has: other places for settings, cables, keys.
            let never = [
                "interface_disabled",
                "interface_not_connected",
                "interface_dns_missing",
                "wifi_radio_hardware_off",
                "wifi_power_saving_enabled",
                "firewall_blocking_connectivity",
                "rogue_dhcp_servers",
                "duplicate_ip",
                "multiple_default_routes",
                "hosts_file_hijack",
            ];
            if never.contains(&rule.as_str()) {
                continue;
            }
            for (connection, severity) in [("wifi", "critical"), ("wifi", "info"), ("mobile", "critical")] {
                let mut f = finding(&rule, severity);
                f["evidence"]["device"] = json!("phone");
                f["evidence"]["connection"] = json!(connection);
                let e = explain(&f);
                explained(&rule, &e);
                for step in &e.steps {
                    let picture = step.picture.filter(|name| drawings.contains(name));
                    used.insert(picture.unwrap_or_else(|| panic!("{rule}: no drawing for {:?}", step.text.en)));
                }
                for text in [&e.title, &e.meaning].into_iter().chain(e.steps.iter().map(|step| &step.text)) {
                    let odd = |words: &[&str], text: &str| words.iter().any(|w| text.to_lowercase().contains(w));
                    assert!(!odd(&["computer", "cable", "keyboard", "fn "], &text.en), "{rule}: {}", text.en);
                    assert!(!odd(&["كمبيوتر", "كيبل", "لوحة المفاتيح"], &text.ar), "{rule}: {}", text.ar);
                }
            }
        }
        let library: Value = serde_json::from_str(include_str!("data/cards.json")).unwrap();
        for step in list(&library["cards"]).iter().flat_map(|card| list(&card["text"]["steps"])) {
            used.insert(drawings.get(field(step, "picture")).unwrap());
        }
        assert_eq!(used, drawings, "no drawing is for nothing");
    }

    #[test]
    fn a_step_gets_the_drawing_that_the_page_has() {
        let step = |rule: &str, n: usize| {
            let mut f = finding(rule, "critical");
            f["evidence"] = json!({"device": "phone", "connection": "wifi"});
            problem(&f, &[], &[])["steps"][n]["picture"].clone()
        };
        assert_eq!(step("internet_unreachable", 0), "lights");
        assert_eq!(step("internet_unreachable", 1), "plug_out");
        assert_eq!(step("internet_unreachable", 2), "plug_in");
        assert_eq!(step("internet_unreachable", 3), "wait");
        assert_eq!(step("internet_unreachable", 4), "call");
        assert_eq!(step("wifi_weak_signal", 0), "closer");
        assert_eq!(step("phone_airplane_mode", 0), "airplane");
        assert!(problem(&finding("internet_unreachable", "critical"), &[], &[])["steps"][0].get("picture").is_none());
    }

    #[test]
    fn what_was_just_done_isnt_done_again() {
        let steps =
            |names: &[&str]| -> Value { names.iter().map(|name| json!({"en": "x", "picture": name})).collect() };
        for (before, after) in [
            (&["wait", "plug_out", "plug_in", "wait"][..], &["wait"][..]),
            (&["lights", "plug_out", "plug_in", "wait", "wifi_button"], &["lights", "wifi_button"]),
            (&["browser", "wait"], &["browser", "wait"]),
        ] {
            assert_eq!(without_unplugging(&steps(before)), steps(after));
        }
        // Cards of format 3 say it in one step.
        let old = json!([{"en": "Unplug the router for 30 seconds, plug it back in, and wait 2 minutes."}, {"en": "Check again."}]);
        assert_eq!(with_pictures(&old)[0]["picture"], "plug_out");
        assert_eq!(without_unplugging(&with_pictures(&old)), json!([]));
    }

    /// "Hello EarthLink, .." in the message to the company, and never in the one to a mobile company.
    #[test]
    fn the_message_has_the_companys_name() {
        let company = t("EarthLink", "ايرثلنك");
        let say = |tell, company| message_for(tell, "", &[], "2026-12-30T10:00:00+00:00", company).unwrap();
        let named = say("company", Some(&company));
        assert!(named.en.starts_with("Hello \u{2068}EarthLink\u{2069}, my home internet"), "{}", named.en);
        assert!(named.ar.starts_with("مرحباً \u{2068}ايرثلنك\u{2069}، الإنترنت"), "{}", named.ar);
        assert!(say("company", None).en.starts_with("Hello, my home internet"));
        assert_eq!(say("mobile", Some(&company)), say("mobile", None));
        let kept = Some(json!({"scan_id": 7, "name": company}));
        assert_eq!(company_of(kept.clone(), 7), Some(company));
        assert_eq!(
            (company_of(kept, 8), company_of(None, 7), company_of(Some(json!({"scan_id": 7, "name": null})), 7)),
            (None, None, None)
        );
    }

    #[test]
    fn a_clock_that_is_set_automatically_needs_another_step() {
        let first = |auto: Value| {
            let mut f = finding("clock_not_synced", "warning");
            f["evidence"] = json!({"device": "phone", "connection": "wifi", "auto_time": auto});
            explain(&f).steps[0].text.en.clone()
        };
        assert_eq!(first(json!(false)), "Turn on setting the time automatically.");
        assert_eq!(first(json!(null)), first(json!(false)));
        assert!(first(json!(true)).contains("off and on again"));
    }

    #[test]
    fn bars_of_a_signal() {
        let bars = [-40, -55, -56, -67, -75, -76, -85, -86].map(|dbm| signal_bars(Some(dbm)).unwrap());
        assert_eq!(bars, [4, 4, 3, 3, 2, 1, 1, 0]);
        assert_eq!(signal_bars(None), None);
    }

    #[test]
    fn every_repair_and_result_of_a3_has_a_text() {
        let source = include_str!("a3_fix.rs");
        let action = regex::Regex::new(r#"(?:one_off\(|step\(|action: )"([a-z_]+)""#).unwrap();
        let mut n = 0;
        for c in action.captures_iter(&source[..source.find("mod tests").unwrap()]) {
            n += 1;
            assert_ne!(describe_action(&c[1], "x", &json!([])).ar, "x", "{}", &c[1]);
        }
        assert!(n >= 11, "{n}");
        assert_eq!(describe_action("restart_router", "x", &json!([])).en, "Restarted the router");
        let status = regex::Regex::new(r#"Status::\w+ => "([a-z-]+)""#).unwrap();
        for c in status.captures_iter(source) {
            assert_ne!(describe_status(&c[1]).en, &c[1]);
        }
    }

    /// Every word that A3 and the router's driver have for a restart.
    #[test]
    fn a_restart_has_words_for_everything() {
        let (a3, router) = (include_str!("a3_fix.rs"), include_str!("router.rs"));
        let find = |source: &str, pattern: &str| -> Vec<String> {
            let found = regex::Regex::new(pattern).unwrap();
            found.captures_iter(source).map(|c| c[1].to_string()).collect()
        };
        let mut ends = find(
            a3,
            r#"(?m)^(?:pub )?const (?:SOLVED|WORKS|NO_INTERNET|STILL_SLOW|NOT_BACK|OTHER_NETWORK|VPN_ON|STILL_ON|CUT_OFF): &str = "([a-z_]+)";"#,
        );
        let mut troubles = find(router, r#"Trouble::\w+ => "([a-z_]+)","#);
        // A restart needs nothing that could be impossible, and ends no line.
        troubles.retain(|word| !["not_possible", "line_off"].contains(&word.as_str()));
        assert_eq!((ends.len(), troubles.len()), (9, 8));
        ends.extend(troubles);
        let mut seen = std::collections::HashSet::new();
        for reason in &ends {
            let text = describe_restart_end(reason);
            for_a_phone(&json!(text), reason);
            assert!(!text.ar.contains("البرنامج"), "{reason}");
            seen.insert(text.en);
        }
        // Not understood and refused are the same to a person.
        assert_eq!(seen.len(), ends.len() - 1);
        for step in find(a3, r#"RestartStep::\w+ => "([a-z_]+)","#) {
            for join in [false, true] {
                for_a_phone(&json!(describe_restart_step(&step, join)), &step);
            }
        }
        let blocked: Vec<Text> = ["twice", "tries", "locked", "not_back"].map(describe_blocked).into();
        assert!(a3.contains(r#"BLOCKED: [&str; 4] = ["twice", "tries", "locked", NOT_BACK];"#));
        blocked.iter().for_each(|text| for_a_phone(&json!(text), "blocked"));
        assert!(blocked.iter().all(|text| text.en != describe_restart_end("cut_off").en));
        for text in [describe_restart().button, describe_restart().what, describe_restart().about] {
            for_a_phone(&json!(text), "question");
        }
    }

    /// The same for a look, for the line and for the DNS.
    #[test]
    fn everything_in_the_router_has_words() {
        let (a3, router) = (include_str!("a3_fix.rs"), include_str!("router.rs"));
        let find = |source: &str, pattern: &str| -> Vec<String> {
            let found = regex::Regex::new(pattern).unwrap();
            found.captures_iter(source).map(|c| c[1].to_string()).collect()
        };
        let actions = find(
            a3,
            r#"(?m)^pub const (?:RESTART_ROUTER|LOOK_ROUTER|RECONNECT_LINE|ROUTER_DNS|ROUTER_DNS_BACK|WIFI_CHANNEL|WIFI_CHANNEL_BACK|WPS_OFF|WPS_OFF_BACK|ROUTER_DHCP|ROUTER_DHCP_BACK): &str = "([a-z_]+)";"#,
        );
        let ends = find(
            a3,
            r#"(?m)^pub const (?:LOOKED|LINE_BACK|LINE_STILL_DOWN|DNS_BACK|DNS_LEFT|DNS_UNKNOWN|DNS_OTHER|CHANNEL_BETTER|CHANNEL_BACK|CHANNEL_LEFT|CHANNEL_UNKNOWN|CHANNEL_OTHER|CHANNEL_QUIETER|SWITCHED|SWITCH_BACK|SWITCH_UNKNOWN|SWITCH_OTHER): &str = "([a-z_]+)";"#,
        );
        let troubles = find(router, r#"Trouble::\w+ => "([a-z_]+)","#);
        assert_eq!((actions.len(), ends.len(), troubles.len()), (11, 17, 10));
        let cut_off = describe_restart_end("cut_off");
        for action in &actions {
            assert!(is_in_router(action));
            for_a_phone(&json!(describe_action(action, "", &json!([]))), action);
            let question = describe_in_router(action);
            for text in [question.button, question.what, question.about] {
                for_a_phone(&json!(text), action);
            }
            for reason in ends.iter().chain(&troubles).filter(|_| action != "restart_router") {
                let text = describe_router_end(action, reason);
                for_a_phone(&json!(text), reason);
                assert_ne!(text, cut_off, "{action} {reason}");
                for_a_phone(&json!(describe_router_done(action, reason)), action);
            }
            // Nothing is claimed that wasn't done.
            assert!(describe_router_done(action, "wrong_password").en.starts_with("Tried to "), "{action}");
        }
        // Nobody saw the end, so the way back is named.
        for (action, reason) in [("router_dns", "cut_off"), ("router_dns", "not_back"), ("wifi_channel", "vpn_on")] {
            let text = describe_router_end(action, reason);
            assert!(text.en.ends_with("in History.") && text.ar.ends_with("من السجل."), "{action} {reason}: {text:?}");
        }
        for word in a2_words_of_a_look() {
            let text = describe_look(word);
            for_a_phone(&json!(text), word);
            assert_eq!(text == describe_look(""), word == "off", "{word}");
        }
        // Only what the person put back themselves isn't told as a repair that failed.
        let back = Fix { action: "router_dns".into(), details: json!({"reason": "dns_back"}), ..fix(1, "x", "undone") };
        assert_eq!(describe_end(&back), describe_status("undone"));
    }

    /// The words of A2's answers from inside the router.
    fn a2_words_of_a_look() -> Vec<&'static str> {
        ["LINE_INSIDE => &[", "NAMES_INSIDE => &[", "DHCP_INSIDE => &["]
            .iter()
            .flat_map(|one| words(one, "]"))
            .collect()
    }

    /// A router that comes back with another address looks like another network. One that
    /// ignored the app twice wasn't restarted twice.
    #[test]
    fn a_restart_claims_no_more_than_was_seen() {
        for text in [describe_restart_end("other_network"), describe_restart_step("restarting", true)] {
            assert!(text.en.starts_with("It looks like") && text.ar.starts_with("يبدو أن"), "{}", text.en);
        }
        let twice = describe_blocked("twice");
        assert!(twice.en.contains("told this router to restart") && twice.ar.contains("طلب التطبيق"), "{}", twice.en);
        assert!(!describe_restart_end("works").en.contains("restarted"), "nobody saw that");
    }

    /// In the history, and without a way to undo it.
    #[test]
    fn a_restart_in_the_history() {
        let entry = |status: &str, reason: Value| {
            let details = json!({"what": "Restart the router", "changes": [], "reason": reason});
            change(&Fix { action: "restart_router".into(), details, ..fix(1, "internet_unreachable", status) })
        };
        let solved = entry("fixed", json!("solved"));
        assert_eq!((&solved["what"]["en"], &solved["can_undo"]), (&json!("Restarted the router"), &json!(false)));
        assert_eq!(solved["result"]["en"], "The router was restarted, and the internet works again.");
        assert_eq!(entry("failed", json!("busy"))["result"], json!(describe_restart_end("busy")));
        // It says that it was restarted only if it was.
        for (reason, done) in [
            ("no_internet", true),
            ("not_back", true),
            ("wrong_password", false),
            ("no_answer", false),
            ("stopped", false),
            ("refused", false),
            ("still_on", false),
            ("cut_off", false),
            ("other_network", false),
            ("vpn_on", false),
            ("works", false),
        ] {
            let what = entry("failed", json!(reason))["what"].clone();
            let (en, ar) = (what["en"].as_str().unwrap(), what["ar"].as_str().unwrap());
            assert_eq!(
                (en, ar.starts_with("محاولة")),
                (if done { "Restarted the router" } else { "Tried to restart the router" }, !done)
            );
        }
        for odd in [json!(null), json!(5), json!("x")] {
            assert_eq!(entry("started", odd)["result"], json!(describe_restart_end("cut_off")));
        }
    }

    #[test]
    fn says_how_things_are() {
        let r = report(vec![finding("vpn_active", "info")], vec![]);
        assert_eq!((r["status"].as_str(), r["facts"]["devices"].as_u64()), (Some("good"), Some(2)));
        let r = report(vec![finding("vpn_active", "info"), finding("interface_disabled", "warning")], vec![]);
        assert_eq!(r["status"], "attention");
        assert_eq!(r["problems"][0]["rule_id"], "interface_disabled", "the most urgent comes first");
        assert!(field(&r["summary"], "en").contains("1 problem is open"));
        assert_eq!(report(vec![finding("internet_unreachable", "critical")], vec![])["status"], "problem");
    }

    #[test]
    fn the_last_thing_done_counts() {
        let broken = || vec![finding("interface_disabled", "warning"), finding("interface_disabled", "warning")];
        let r = report(broken(), vec![fix(1, "interface_disabled", "fixed")]);
        assert_eq!(r["problems"].as_array().unwrap().len(), 1, "the same problem only once");
        assert_eq!((r["status"].as_str(), &r["problems"][0]["solved"]), (Some("good"), &json!(true)));
        assert_eq!(r["changes"][0]["can_undo"], true);
        let undone = vec![fix(2, "interface_disabled", "undone"), fix(1, "interface_disabled", "fixed")];
        let r = report(broken(), undone);
        assert_eq!(r["status"], "attention", "an undone fix leaves the problem open");
        assert_eq!(r["changes"][0]["can_undo"], false);
        assert_eq!(r["changes"][0]["id"], 2, "newest first");
    }

    #[test]
    fn names_from_the_network_cannot_break_the_page() {
        let mut f = finding("telnet_open", "warning");
        f["target"] = json!("<script>\u{202E}x</script>");
        let r = report(vec![f], vec![]);
        for lang in [Lang::En, Lang::Ar] {
            let page = to_html(&r, lang);
            assert!(!page.contains("<script>") && page.contains("&lt;script&gt;x"), "{page}");
            assert!(!page.contains('\u{202E}'));
            assert!(to_text(&r, lang).lines().count() > 5);
        }
        assert!(to_html(&r, Lang::Ar).contains("dir=\"rtl\""));
    }

    #[test]
    fn reads_and_saves_in_the_cache() {
        let dir = std::env::temp_dir().join(format!("a5-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, key) = (dir.join("c.db"), dir.join("c.key"));
        assert!(make(&db, &key, None, &[]).unwrap_err().contains("no saved scan"));
        let mut cache = Cache::open(&db, &key).unwrap();
        let scan = json!({"internet": {"reachable": false}});
        let mut f = finding("internet_unreachable", "critical");
        f["category"] = json!("wan");
        f["detected_at"] = json!("2026-12-30T10:00:00+00:00");
        let first = cache.write_scan(&scan, None).unwrap();
        cache.write_findings(&[f], Some(first)).unwrap();
        let id = cache.start_fix("internet_unreachable", "internet_unreachable", "x", "started", &json!({})).unwrap();
        cache.finish_fix(id, "failed", &json!({"what": "x"})).unwrap();
        let second = cache.write_scan(&scan, None).unwrap();
        // The fix came after the first scan and before the second.
        let (_, r) = make(&db, &key, Some(first), &[]).unwrap();
        assert_eq!((r["status"].as_str(), list(&r["changes"]).len()), (Some("problem"), 1));
        assert_eq!(cache.report(first).unwrap().unwrap(), r);
        let (latest, r) = make(&db, &key, None, &[]).unwrap();
        assert_eq!((latest, list(&r["changes"]).len()), (second, 0));
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Direction marks and line breaks in a name could make a question or report
    /// say something else than what's done.
    #[test]
    fn a_repair_is_described_with_clean_names() {
        let odd = "Wi\u{202E}-F\u{2066}i\n\u{0}<b>";
        let mut f = fix(1, "interface_disabled", "fixed");
        f.details = json!({"what": format!("Turn on the network adapter '{odd}'"),
                           "changes": [{"target": odd, "baseline": [odd], "current": {"line_raw": odd}}]});
        let r = report(vec![], vec![f]);
        for lang in [Lang::En, Lang::Ar] {
            let page = to_html(&r, lang);
            assert!(!page.contains("<b>"));
            assert!(!page.contains(['\u{202E}', '\u{2066}', '\u{0}']), "{lang:?}: {page:?}");
        }
        for action in ["switch_dns", "remove_hosts_line", "firewall_rule_off", "lower_mtu", "enable_adapter"] {
            let ar = describe_action(
                action,
                odd,
                &json!([{"target": odd, "baseline": [odd], "current": {"line_raw": odd}}]),
            )
            .ar;
            assert!(
                !ar.contains(['\u{202E}', '\n']) && ar.matches('\u{2068}').count() == ar.matches('\u{2069}').count()
            );
        }
    }

    /// The clock is one of the things this app sets, so it jumps.
    #[test]
    fn a_clock_that_was_set_back_does_not_mix_up_checks() {
        let dir = std::env::temp_dir().join(format!("a5-clock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, key) = (dir.join("c.db"), dir.join("c.key"));
        let mut cache = Cache::open(&db, &key).unwrap();
        let mut f = finding("interface_disabled", "warning");
        f["category"] = json!("interface");
        f["detected_at"] = json!("x");
        let scan = json!({"internet": {"reachable": true}});
        let old = cache.write_scan(&scan, None).unwrap();
        cache.write_findings(std::slice::from_ref(&f), Some(old)).unwrap();
        cache.start_fix("interface_disabled", "interface_disabled", "enable_adapter", "fixed", &json!({})).unwrap();
        let sql = "UPDATE scans SET scanned_at = '2031-01-01T10:00:00.000000+00:00';
                   UPDATE fixes SET started_at = '2031-01-01T10:01:00.000000+00:00';";
        super::a6_cache::connect(&db).unwrap().execute_batch(sql).unwrap();
        // The clock is right again, and a new check finds the same problem.
        let new = cache.write_scan(&scan, None).unwrap();
        cache.write_findings(&[f], Some(new)).unwrap();
        let solved = |scan| make(&db, &key, Some(scan), &[]).unwrap().1["problems"][0]["solved"].clone();
        let (old, new) = (solved(old), solved(new));
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
        // The repair belongs to the first check. In the second one the problem
        // is back, and nothing was done about it yet.
        assert_eq!((old, new), (json!(true), json!(false)), "solved in the (first, second) check");
    }

    /// "Go back to an earlier check" can bring a repaired problem back.
    #[test]
    fn a_repair_that_was_rolled_back_is_not_solved() {
        let scan = json!({"internet": {"reachable": false}});
        let event = Snapshot {
            id: 1,
            created_at: "2026-12-30T10:05:00+00:00".into(),
            target: "rollback".into(),
            snapshot_type: "rollback_event".into(),
            restored_at: None,
            source_scan_id: Some(1),
            state: json!({"dry_run": false, "differences": [{"category": "interface_admin_state", "target": "Wi-Fi",
                          "baseline": false, "current": true, "action": "reverted"}]}),
            reason: None,
        };
        let mut f = fix(1, "interface_disabled", "fixed");
        f.details["changes"][0]["category"] = json!("interface_admin_state");
        let r = build(Input {
            scan_id: 1,
            scanned_at: "2026-12-30T10:00:00+00:00",
            scan: &scan,
            findings: vec![finding("interface_disabled", "warning")],
            fixes: vec![f],
            rollbacks: vec![event],
            verdict: None,
            goal: None,
            company: None,
        });
        assert_eq!(r["changes"][0]["kind"], "rollback", "the newest comes first");
        assert_eq!(r["problems"][0]["solved"], false, "the adapter is off again");
    }

    /// The same through A3, which is how it's done now.
    #[test]
    fn a_repair_is_solved_again_when_going_back_is_undone() {
        let change = |baseline: bool| json!([{"category": "interface_admin_state", "target": "Wi-Fi", "baseline": baseline, "current": !baseline}]);
        for (status, solved) in [("fixed", false), ("started", false), ("undone", true), ("rolled-back", true)] {
            let (mut first, mut back) = (fix(1, "interface_disabled", "fixed"), fix(2, "restore-1", status));
            first.details["changes"] = change(true);
            back.action = "restore".into();
            back.details = json!({"changes": change(false), "failed": 1});
            let r = report(vec![finding("interface_disabled", "warning")], vec![back, first]);
            assert_eq!(r["problems"][0]["solved"], solved, "{status}");
            assert!(field(&r["changes"][0]["what"], "en").ends_with("\u{2068}Wi-Fi\u{2069} on or off: off"));
            if status == "fixed" {
                assert_eq!(field(&r["changes"][0]["result"], "en"), "Put back: 1. Failed: 1.");
            }
        }
    }

    #[test]
    fn says_which_value_a_setting_gets() {
        let address = json!({"mode": "static", "ip_address": "10.0.0.5"});
        for (category, value, en) in [
            ("interface_dns", json!(["6.6.6.6", "1.1.1.1"]), "6.6.6.6, 1.1.1.1"),
            ("interface_dns", json!([]), "automatic, from the router"),
            ("interface_ip_mode", address, "10.0.0.5"),
            ("interface_ip_mode", json!({"mode": "dhcp"}), "automatic, from the router"),
            ("interface_mtu", json!(1400), "1400"),
            ("hosts_file_entries", Value::Null, "remove 1.2.3.4 x"),
            ("hosts_file_entries", json!({"line_raw": "1.2.3.4 y"}), "1.2.3.4 y"),
            ("system_proxy_config", json!({"proxy_enabled": true, "proxy_server": "a:1"}), "a:1"),
            ("system_proxy_config", json!({"proxy_enabled": false, "proxy_server": "a:1"}), "off"),
            ("firewall_rule", json!({"enabled": true}), "on"),
            ("wifi_radio", json!("off"), "off"),
        ] {
            let d = json!([{"category": category, "target": "x", "baseline": value,
                            "current": {"line_raw": "1.2.3.4 x"}}]);
            let text = describe_changes(&d);
            let plain = text.en.replace(['\u{2068}', '\u{2069}'], "");
            assert!(plain.ends_with(&format!(": {en}")), "{category}: {plain}");
            assert!(text.ar.chars().any(|c| ('\u{600}'..'\u{700}').contains(&c)));
        }
    }

    #[test]
    fn the_history_keeps_what_can_be_undone() {
        let dir = std::env::temp_dir().join(format!("a5-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, key) = (dir.join("c.db"), dir.join("c.key"));
        let cache = Cache::open(&db, &key).unwrap();
        for _ in 0..60 {
            cache.start_fix("x", "x", "flush_dns_cache", "fixed", &json!({})).unwrap();
        }
        let all = history(&db, &key, 50, &[3]).unwrap();
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!((all.len(), &all[50]["id"], &all[50]["can_undo"]), (51, &json!(3), &json!(true)));
        assert_eq!((&all[0]["id"], &all[0]["can_undo"]), (&json!(60), &json!(false)));
    }

    #[test]
    fn a_damaged_time_cannot_break_the_page() {
        let mut r = report(vec![], vec![]);
        r["scanned_at"] = json!("<script>");
        assert!(!to_html(&r, Lang::En).contains("<script>"));
    }

    /// Both languages, and nothing that a phone doesn't have.
    fn for_a_phone(text: &Value, what: &str) {
        let (en, ar) = (field(text, "en").to_lowercase(), field(text, "ar"));
        assert!(!en.trim().is_empty() && ar.chars().any(|c| ('\u{600}'..'\u{700}').contains(&c)), "{what}");
        assert!(!["computer", "cable", "keyboard", "fn "].iter().any(|w| en.contains(w)), "{what}: {en}");
        assert!(!["كمبيوتر", "كيبل", "لوحة المفاتيح"].iter().any(|w| ar.contains(w)), "{what}: {ar}");
    }

    #[test]
    fn every_word_of_a_run_has_a_sentence() {
        let steps = ["restart_router", "reconnect_line", "router_dns", "wifi_channel", "retest"]
            .map(|step| format!("do:{step}"));
        let others = ["ai", "look:router", "check:full", "wait:router", "wait:line"].map(String::from);
        for step in steps.iter().chain(&others) {
            for by_model in [false, true] {
                let its = describe_run_step(step, by_model);
                for part in ["text", "about", "now"] {
                    for_a_phone(&its[part], step);
                }
                let named = its["text"]["en"].as_str().unwrap().contains("AI");
                assert_eq!(named, by_model && step == "ai", "only a model is called AI");
            }
            for state in ["yes", "no", "skipped"] {
                for reason in
                    ["", "without", "not_sent", "stopped", "cut_off", "still_restarting", "back", "no_internet"]
                {
                    for_a_phone(&json!(describe_run_said(step, state, reason)), step);
                }
            }
            assert!(describe_run_said(step, "now", "").is_none() && describe_run_said(step, "waiting", "").is_none());
        }
        assert!(describe_run_step("do:explode", false).is_null());
        for kind in ["solved", "only_you", "company", "stopped", "cut_off"] {
            for word in [
                "",
                "do:restart_router",
                "do:reconnect_line",
                "do:router_dns",
                "do:wifi_channel",
                "wait:line",
                "mobile",
                "still_restarting",
                "other_network",
                "vpn_on",
            ] {
                for_a_phone(&json!(describe_run_end(kind, word)), kind);
            }
        }
        for why in ["wifi", "company", "you", "done"] {
            for_a_phone(&json!(describe_no_run(why)), why);
        }
        for (restarts, channel) in [(true, false), (true, true), (false, true)] {
            let question = describe_run_question(restarts, channel);
            let named = question["about"]["en"].as_str().unwrap().contains("change the channel of your Wi-Fi");
            assert_eq!(named, restarts && channel, "it names what it may change");
            for part in ["text", "about", "yes"] {
                for_a_phone(&question[part], part);
            }
            assert_eq!(question["without"].is_null(), !restarts);
        }
        // Nobody repaired what came back by itself.
        for text in [describe_run_end("solved", "wait:line"), describe_run_said("wait:line", "yes", "").unwrap()] {
            assert!(text.en.contains("by itself") && text.ar.contains("من نفسه"));
        }
    }

    /// The words in quotes in one part of A2's code.
    fn words(start: &str, end: &str) -> Vec<&'static str> {
        let source = include_str!("a2_rules.rs");
        let part = &source[source.find(start).unwrap() + start.len()..];
        part[..part.find(end).unwrap()].split('"').skip(1).step_by(2).collect()
    }

    #[test]
    fn everything_in_a_verdict_has_words() {
        for sign in words("const SIGNS", "];") {
            match describe_sign(sign) {
                Some(text) => for_a_phone(&json!(text), sign),
                None => assert!(sign.starts_with("goal_"), "{sign}"),
            }
        }
        assert!(describe_sign("moon").is_none());
        for who in words("const WHO", "];") {
            for sure in words("const SURE", "];") {
                let blame = describe_blame(who, sure);
                for_a_phone(&json!(blame), who);
                assert_eq!(blame == describe_blame("", "unsure"), sure == "unsure", "{who} {sure}: names somebody");
            }
        }
        for tell in words("const TELL", "];") {
            let message = message_for(tell, "", &[t("Sign.", "علامة.")], "2026-12-30T10:00:00+00:00", None).unwrap();
            for_a_phone(&json!(message), tell);
            assert!(message.en.contains("\n- Sign.\nPlease ") && message.ar.contains("\n- علامة.\nأرجو "));
        }
        let library: Value = serde_json::from_str(include_str!("data/cards.json")).unwrap();
        for card in list(&library["cards"]) {
            let (id, text) = (field(card, "id"), &card["text"]);
            if text.is_object() {
                [&text["title"], &text["meaning"]]
                    .into_iter()
                    .chain(list(&text["steps"]))
                    .for_each(|t| for_a_phone(t, id));
            }
            assert!(list(&card["show"]).iter().all(|s| describe_sign(s.as_str().unwrap()).is_some()), "{id}");
        }
    }

    /// Every suggestion that AI1 can make, in words for a customer, and the ready message for
    /// whoever has to be called.
    #[test]
    fn every_suggestion_has_words() {
        let at = "2026-12-30T10:00:00+00:00";
        let verdict = json!({"card": "router_frozen", "tell": null, "signs": ["router_silent"], "wifi": null});
        let say = |advice: Value, card: &Value, rule: &str| describe_advice(&advice, card, &verdict, rule, at, None);
        let check = |said: &Value, what: &str| {
            for key in ["head", "title", "text", "button"] {
                if !said[key].is_null() {
                    for_a_phone(&said[key], what);
                }
            }
            assert!(!said["title"].is_null() && said["steps"].is_array(), "{what}");
            let all = said.to_string().to_lowercase();
            let blames = ["certain:", "probably:", "المؤكد:", "على الأغلب:", "smart", "الذكي"];
            assert!(!blames.iter().any(|word| all.contains(word)), "{what}: {all}");
        };
        for question in ["light", "at_home", "home_seen"] {
            let said = say(json!({"pick": format!("ask:{question}")}), &Value::Null, "");
            assert_eq!((&said["kind"], &said["question"]["id"]), (&json!("ask"), &json!(question)));
            check(&said, question);
        }
        for (action, rule) in [("restart_router", "internet_unreachable"), ("visit_vpn", "vpn_active")] {
            let said = say(json!({"pick": format!("do:{action}")}), &Value::Null, rule);
            assert!(said["button"].is_object());
            check(&said, action);
        }
        check(&say(json!({"pick": "check:full"}), &Value::Null, ""), "check");

        let library: Value = serde_json::from_str(include_str!("data/cards.json")).unwrap();
        for card in list(&library["cards"]).iter().filter(|card| card["text"].is_object()) {
            let id = field(card, "id");
            for (known, restarted) in [(true, false), (false, true)] {
                let advice = json!({"pick": format!("card:{id}"), "known": known, "restarted": restarted});
                let said = say(advice, &card["text"], "");
                assert!(field(&said["head"], "en").contains("Perhaps") && field(&said["head"], "ar").contains("ربما"));
                assert_eq!(said["text"] == card["text"]["meaning"], known, "{id}: only what was seen");
                assert!(!list(&said["steps"]).iter().any(|step| step["en"] == "Check again."), "the button says that");
                assert!(
                    !restarted || !list(&said["steps"]).iter().any(|step| field(step, "picture").starts_with("plug")),
                    "{id}"
                );
                check(&said, id);
            }
        }

        for (tell, message) in
            [("company", Some("home internet")), ("mobile", Some("mobile data")), ("owner", None), ("", None)]
        {
            let said = say(json!({"pick": "none", "tell": tell}), &Value::Null, "");
            assert_eq!((&said["kind"], &said["head"]), (&json!("end"), &Value::Null));
            check(&said, tell);
            match message {
                Some(words) => assert!(field(&said["message"], "en").contains(words)),
                None => assert!(said["message"].is_null(), "{tell}"),
            }
        }
        let hotspot = json!({"card": "hotspot", "signs": []});
        let said = describe_advice(&json!({"pick": "none", "tell": "owner"}), &Value::Null, &hotspot, "", at, None);
        assert!(field(&said["text"], "en").contains("other phone"));
        for odd in [Value::Null, json!({"pick": "card:gone"}), json!({"pick": "dance:now"})] {
            let said = say(odd.clone(), &Value::Null, "");
            assert!(said.is_null() || odd.is_null(), "{odd}");
        }
    }

    /// The answers on the buttons are the ones that A2 allows.
    #[test]
    fn every_question_has_words_and_a2s_answers() {
        for (question, answers) in [
            ("goal", vec!["home", "mobile"]),
            ("at_home", vec!["yes", "no", "other"]),
            ("home_seen", vec!["yes", "no"]),
            ("light", vec!["red", "fine", "none", "dark", "dish"]),
            ("trouble", vec!["slow", "drops", "some", "phone", "place", "join"]),
            ("join", vec!["password", "no_ip", "other"]),
            ("others", vec!["no", "yes", "unknown"]),
            ("paid", vec!["ended", "yes", "unknown"]),
        ] {
            let arm = format!("\"{question}\" => &[");
            assert_eq!(words(&arm, "],"), answers, "A2 has other answers");
            let q = describe_question(question, &json!("Home <b>\u{202E}"));
            for_a_phone(&q["text"], question);
            assert!(q["about"].is_null() == ["goal", "trouble", "join", "paid"].contains(&question), "{question}");
            let ids: Vec<&str> = list(&q["answers"]).iter().map(|a| field(a, "id")).collect();
            assert_eq!(ids, answers);
            list(&q["answers"]).iter().for_each(|a| for_a_phone(&a["text"], question));
        }
        let (named, unnamed) = (json!("My\u{202E}Home"), Value::Null);
        assert!(field(&describe_question("at_home", &named)["about"], "ar").contains("\u{2068}MyHome\u{2069}"));
        let q = describe_question("at_home", &unnamed);
        assert!(q["about"].is_null() && list(&q["answers"]).len() == 2, "no name to say \"that isn't mine\" about");
        assert!(describe_question("restarted", &unnamed).is_null(), "only the app answers this");
        assert!(describe_question("", &unnamed).is_null());
    }

    #[test]
    fn a_verdict_comes_first_and_stands_for_what_it_explains() {
        let scan = json!({
            "internet": {"reachable": false}, "gateway": "192.168.1.1", "wifi_connection": {"ssid": "Secret"},
            "gateway_latency": {"received": 0, "answers_tcp": false}, "phone": {"checked": "wifi", "validated": false},
        });
        let at = "2026-12-30T10:00:00+00:00";
        let make = |verdict: Option<Value>, fixes: Vec<Fix>| {
            let on_phone = |rule: &str, severity: &str| {
                let mut f = finding(rule, severity);
                f["evidence"] = json!({"device": "phone", "connection": "wifi"});
                f
            };
            let findings = vec![
                on_phone("wps_enabled", "info"),
                on_phone("telnet_open", "warning"),
                on_phone("gateway_unreachable", "critical"),
            ];
            build(Input {
                scan_id: 1,
                scanned_at: at,
                scan: &scan,
                findings,
                fixes,
                rollbacks: vec![],
                verdict,
                goal: None,
                company: None,
            })
        };
        let rules =
            |r: &Value| list(&r["problems"]).iter().map(|p| field(p, "rule_id").to_string()).collect::<Vec<_>>();
        let text = json!({"title": {"en": "T", "ar": "ت"}, "meaning": {"en": "M", "ar": "م"},
                          "steps": [{"en": "Unplug the router.", "ar": "خ"}]});
        let verdict = |finding: Value, place: Value, text: &Value| {
            json!({"library": 1, "card": "test_card", "who": "line", "sure": "certain", "place": place, "severity": "critical",
                   "signs": ["told_red", "internet_down"], "finding_id": finding, "button": false, "question": "at_home",
                   "answered": "light", "wifi": "Secret", "tell": "company", "covers": ["gateway_unreachable"], "goal": null,
                   "text": text})
        };
        let before = make(None, vec![]);
        assert_eq!(rules(&before), ["gateway_unreachable", "telnet_open", "wps_enabled"]);
        assert_eq!(before["facts"]["path"]["router"], "bad");
        assert!(before["problems"][0].get("verdict").is_none());

        let r = make(Some(verdict(json!("gateway_unreachable"), json!("internet"), &text)), vec![]);
        assert_eq!(rules(&r), ["gateway_unreachable", "telnet_open", "wps_enabled"]);
        let p = &r["problems"][0];
        assert_eq!((&p["title"]["en"], &p["steps"][0]["picture"]), (&json!("T"), &json!("plug_out")));
        assert_eq!(p["technical"], "A2's words (card test_card, library 1: told_red, internet_down)");
        assert_eq!(p["verdict"]["blame"]["en"], "Certain: the line or the fibre box");
        assert_eq!(p["verdict"]["signs"][0]["en"], "The LOS light is red.");
        assert_eq!((&p["verdict"]["answered"], &p["verdict"]["question"]["id"]), (&json!("light"), &json!("at_home")));
        let path = json!({"phone": "good", "link": "good", "router": "good", "internet": "bad", "websites": "unknown"});
        assert_eq!(r["facts"]["path"], path);
        // The name is for the phone's owner only.
        assert!(p["verdict"]["question"]["about"].to_string().contains("Secret"));
        for lang in [Lang::En, Lang::Ar] {
            let sent = to_text(&r, lang) + &to_html(&r, lang) + say(&p["verdict"]["message"], lang);
            assert!(!sent.contains("Secret"));
            assert!(
                sent.contains(say(&p["verdict"]["blame"], lang)) && sent.contains(say(&p["verdict"]["signs"][0], lang))
            );
        }
        assert!(!p["verdict"]["message"].to_string().contains("192.168"));

        // It was just restarted, so nobody is told to do it again.
        let mut after = verdict(json!("gateway_unreachable"), json!("internet"), &text);
        after["signs"] = json!(["told_restarted", "internet_down"]);
        let p = &make(Some(after), vec![])["problems"][0];
        assert!(p["steps"] == json!([]) && p["verdict"]["message"]["en"].as_str().unwrap().contains("was restarted"));

        // One without a finding and without a place.
        let r = make(Some(verdict(json!(null), json!(null), &text)), vec![]);
        assert_eq!(rules(&r), ["verdict", "telnet_open", "wps_enabled"]);
        assert_eq!((&r["problems"][0]["finding_id"], &r["problems"][0]["solved"]), (&json!("verdict"), &json!(false)));
        assert_eq!(r["facts"]["path"], before["facts"]["path"]);
        assert_eq!(r["status"], "problem");

        // The finding's own words.
        let r = make(Some(verdict(json!("gateway_unreachable"), json!(null), &json!(null))), vec![]);
        assert_eq!(r["problems"][0]["title"], before["problems"][0]["title"]);

        // Solved since then.
        let solved = make(
            Some(verdict(json!("gateway_unreachable"), json!("internet"), &text)),
            vec![fix(1, "gateway_unreachable", "fixed")],
        );
        assert!(solved["problems"][0].get("verdict").is_none() && solved["problems"][0]["solved"] == true);
        assert_eq!(solved["facts"]["path"], before["facts"]["path"]);
    }

    #[test]
    fn the_verdict_and_the_goal_come_from_the_cache() {
        let dir = std::env::temp_dir().join(format!("a5-verdict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, key) = (dir.join("c.db"), dir.join("c.key"));
        let mut cache = Cache::open(&db, &key).unwrap();
        let id = cache.write_scan(&json!({"phone": {"checked": "mobile"}}), None).unwrap();
        let mut f = finding("phone_on_mobile_data", "info");
        f["category"] = json!("wifi");
        f["detected_at"] = json!("2026-12-30T10:00:00+00:00");
        cache.write_findings(&[f], Some(id)).unwrap();
        let r = |verdict: Value, gone: &[String]| {
            cache.write_verdict(id, "x", &verdict).unwrap();
            make(&db, &key, None, gone).unwrap().1
        };
        assert_eq!(r(json!(null), &[])["facts"]["goal"], json!(null));
        let verdict = json!({"library": 1, "card": "x", "severity": "warning", "sure": "unsure", "signs": [], "covers": [],
                             "finding_id": "phone_on_mobile_data", "goal": "home", "text": null});
        let with = r(verdict.clone(), &[]);
        assert_eq!((&with["facts"]["goal"], &with["problems"][0]["verdict"]["card"]), (&json!("home"), &json!("x")));
        assert_eq!(with["status"], "attention");
        let gone = r(verdict, &["phone_on_mobile_data".to_string()]);
        assert!(gone["problems"][0]["solved"] == true && gone["problems"][0].get("verdict").is_none());
        cache.write_answer(id, "goal", Some("mobile")).unwrap();
        cache.write_verdict(id, "x", &Value::Null).unwrap();
        assert_eq!(make(&db, &key, None, &[]).unwrap().1["facts"]["goal"], "mobile");
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Nothing is sent that the person can't read before.
    #[test]
    fn a_case_in_words() {
        let case = json!({
            "format": 1, "id": "5f0c6a1e9b7d4c02a3e8f1d6b94c7720", "app": "0.4.0", "day": "2027-01-10", "library": 4,
            "router": {"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"},
            "signs": ["goal_home", "internet_down", "note:wps_enabled", "problem:internet_unreachable", "told_no_red"],
            "card": "company_light", "who": "company", "sure": "probably",
            "tried": [{"what": "restart_router", "end": "no-help"}, {"what": "visit_wifi", "end": "not-yet"}],
            "ai": {"model": "gemma-4-e2b-1", "pick": "card:company_up", "sure": "medium"},
            "result": "solved", "solved_by": "paid"
        });
        let bare = |text: &Value| text.as_str().unwrap().replace(['\u{2068}', '\u{2069}'], "");
        let rows = describe_case(&case);
        let values: Vec<String> = rows.iter().map(|row| bare(&row["value"]["en"])).collect();
        assert_eq!(values[0], "2027-01-10");
        assert_eq!(values[1], "TP-Link TL-WR840N (tplink_gdpr)");
        assert_eq!(values[2].lines().count(), 5);
        assert!(
            values[2].starts_with("You wanted to fix the home internet.\nNothing from the internet arrives.\nNote: ")
        );
        assert_eq!(values[3], "Probably: the internet company (card company_light)");
        assert_eq!(values[4], "Restarted the router: it didn't help\nOpened the Wi-Fi settings: not solved yet");
        assert_eq!(values[5], "The card company_up (gemma-4-e2b-1, medium)");
        assert_eq!(values[6..9], ["Solved. I paid or renewed", "0.4.0", "4"]);
        assert_eq!(values[9], "5f0c6a1e9b7d4c02a3e8f1d6b94c7720 (1)");
        let arabic = |text: &str| text.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c));
        assert!(rows.iter().all(|row| arabic(row["label"]["ar"].as_str().unwrap())));

        // Whatever is in it stands on the screen: the least, and words that nobody knows.
        let little = json!({
            "format": 1, "id": "0", "app": "0.4.0", "day": "2027-01-10", "library": 4,
            "router": {"brand": null, "family": null, "model": null}, "signs": [], "card": "ask_light",
            "who": "router", "sure": "unsure", "tried": [], "ai": null, "result": "unknown", "solved_by": null
        });
        let words = serde_json::to_string(&describe_case(&little)).unwrap();
        for word in ["Not known", "Perhaps: the router", "ربما: الراوتر", "Nobody said", "Nothing"] {
            assert!(words.contains(word), "{word}: {words}");
        }
        let odd = json!({"signs": ["brand:x_y"], "tried": [{"what": "new_step", "end": "odd_end"}], "solved_by": "magic", "result": "solved"});
        let words = serde_json::to_string(&describe_case(&odd)).unwrap();
        for word in ["brand:x_y", "odd_end", "magic"] {
            assert!(words.contains(word), "{word}: {words}");
        }
    }

    #[test]
    fn questions_about_a_case() {
        let question = describe_case_question("is_it_back", &["not_yet", "cable"]);
        assert_eq!(
            question["answers"][1],
            json!({"id": "cable", "text": {"en": "A wire was loose", "ar": "كان أحد الأسلاك مرتخياً"}})
        );
        assert_ne!(question["text"], describe_case_question("what_helped", &[])["text"]);
        assert_eq!(describe_case_question("age", &["paid"]), Value::Null);
    }
}
