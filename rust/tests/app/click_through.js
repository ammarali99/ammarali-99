// Runs inside the app's window (only in a build with the self-test feature) and
// uses it like a person: click_through.py starts it and explains more.
(async () => {
  const [RULE, TARGET] = ["RULE_TO_FIX", "TARGET_TO_FIX"];
  const log = [];
  let ok = true;
  const check = (what, good, detail = "") => {
    log.push(`${good ? "ok    " : "FAILED"} ${what}${good ? "" : ` -- ${detail}`}`);
    ok &&= Boolean(good);
    if (!good) {
      throw new Error("stopped");
    }
  };
  const until = async (what, test, seconds) => {
    const end = Date.now() + seconds * 1000;
    while (!test()) {
      if (Date.now() > end) {
        check(what, false, `not within ${seconds} s. ${errors.map((e) => e.technical).join("; ")} | ${$("status").innerText}`);
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    check(what, true);
  };
  const arabic = (text) => /[\u0600-\u06ff]/.test(text);
  try {
    addEventListener("error", (e) => { log.push(`script error: ${e.message}`); ok = false; });
    await until("the first screen is shown", () => state && $("status").innerText.includes("check your network"), 30);
    $("language").click();
    await until("Arabic, from right to left", () => document.documentElement.dir === "rtl" && arabic($("check").textContent), 10);
    $("language").click();
    await until("back to English", () => document.documentElement.dir === "ltr", 10);

    $("quick").click();
    await until("a check starts and shows its stages", () => !$("stages").hidden && $("check").disabled, 20);
    await until("the check finishes", () => !isBusy() && state.report, 280);
    check("no errors", !errors.length, errors.map((e) => e.technical).join("; "));
    log.push(`  ${say(state.report.headline)}. ${say(state.report.summary)}`);
    log.push(...state.report.problems.map((p) => `  [${p.severity}] ${p.title.en}${p.solved ? " (solved)" : ""}: ${p.technical}`));
    const cards = document.querySelectorAll(".problem");
    check("every problem has a card", cards.length === state.report.problems.length, cards.length);
    check("the map is drawn", document.querySelectorAll("#map .node").length >= 3 && !$("map").hidden);
    check("the report can be copied", state.report_text.en.length > 100 && arabic(state.report_text.ar));

    const problem = () => state.report.problems.find((p) => p.rule_id === RULE && p.technical.includes(TARGET));
    const card = () => document.querySelector(`[data-problem="${problem() && problem().finding_id}"]`);
    if (RULE !== "none") {
      $("info").open = true;
      check(`${RULE} is reported with a Fix button`, card() && card().querySelector("button"), card() && card().innerText);
      card().querySelector("button").click();
      await until("it asks first", () => $("question").open, 60);
      log.push(`  asked: ${$("question").querySelector("p").textContent}`);
      $("question").querySelector("[value=no]").click();
      await until("after a no nothing is changed", () => !isBusy() && problem().result.status === "needs-yes", 60);
      check("nothing in the history", !state.history.some((c) => c.can_undo));
      card().querySelector("button").click();
      await until("it asks again", () => $("question").open, 60);
      $("question").querySelector("[value=yes]").click();
      await until("after a yes the problem is solved", () => !isBusy() && problem().solved, 150);
      check("it says so", card().classList.contains("solved"), card().innerText);
      document.querySelector("[data-tab=history]").click();
      const undo = document.querySelector("#changes button");
      check("the history has it, with Undo", undo && !$("history").hidden);
      undo.click();
      await until("Undo asks first", () => $("question").open && $("why").hidden, 60);
      log.push(`  asked: ${$("question").querySelector("p").textContent}`);
      $("question").querySelector("[value=yes]").click();
      await until("undone", () => !isBusy() && state.history.some((c) => c.status === "undone") && !problem().solved, 150);
      check("no errors", !errors.length, errors.map((e) => e.technical).join("; "));
    }
    document.querySelector("[data-tab=history]").click();
    $("compare").click();
    await until("compares with an earlier check", () => !isBusy() && restored && $("differences").children.length, 90);
    log.push(`  ${$("differences").innerText.replace(/\s+/g, " ")}`);

    document.querySelector("[data-tab=settings]").click();
    const form = $("login").elements;
    [form.device.value, form.password.value] = ["192.168.77.1", "canary-password"];
    $("login").querySelector("button").click();
    await until("a router login is saved", () => $("logins").innerText.includes("192.168.77.1"), 15);
    check("its password never comes back", !JSON.stringify(state).includes("canary-password") && !form.password.value);
    $("logins").querySelector("button").click();
    await until("and removed", () => state.logins.length === 0, 15);
    check("no errors at the end", !errors.length, errors.map((e) => e.technical).join("; "));
  } catch (e) {
    if (e.message !== "stopped") {
      log.push(`FAILED ${e.message} ${e.stack || ""}`);
    }
    ok = false;
  }
  send({ do: "test_done", ok, log: log.join("\n") });
})();
