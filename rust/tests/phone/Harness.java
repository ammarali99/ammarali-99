package io.github.ammarali99.networkapp;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Loads the engines the way the phone does, in an ordinary Java program, and treats them badly. Android's own part is
 * played by `Pretend`. Run by engine.sh. With facts as a second argument it does one real check instead, and with the
 * router's log after them it restarts the pretend router that wrote it.
 */
final class Harness {
    /** What the phone looks like in airplane mode. The name is full of characters that are hard to pass on. */
    static final String ODD_NAME = "\uD83D\uDCF6 \u0634\u0628\u0643\u0629 \\u0000 \u2028 \u202E \\\" </script>";
    static final String AIRPLANE = """
            {"api": 36, "lang": "ar", "airplane": true, "wifi_on": false, "checked": "none", "default": "none", "network": null,
             "vpn": false, "metered": false, "data_saver": false, "validated": false, "captive": false, "link": null,
             "wifi": {"ssid": "%s"}, "networks": [], "location": "ask"}""".formatted(ODD_NAME);

    static final class Pretend implements Engine.Shell {
        final LinkedBlockingQueue<String> events = new LinkedBlockingQueue<>();
        final AtomicInteger bound = new AtomicInteger();
        final List<String> calls = new ArrayList<>();
        /** The number of the network that "begin" lets through, if it's asked for one. */
        volatile String network = "";
        volatile String facts;
        /** The calls that fail with an exception. */
        volatile String throwing = "";

        Pretend(String facts) {
            this.facts = facts;
        }

        @Override
        public String call(String what, String argument) {
            if (throwing.contains(what)) {
                throw new IllegalStateException("a pretend failure of " + what);
            }
            switch (what) {
                case "emit":
                    events.add(argument);
                    return null;
                case "facts":
                    return facts;
                case "begin":
                    bound.incrementAndGet();
                    return argument.isEmpty() || argument.equals(network) ? "ok" : null;
                case "seal":
                    note(what);
                    return Base64.getEncoder().encodeToString(turned(Base64.getDecoder().decode(argument)));
                case "unseal":
                    note(what);
                    return Base64.getEncoder().encodeToString(turned(Base64.getDecoder().decode(argument)));
                case "end":
                    bound.decrementAndGet();
                    return "ok";
                default:
                    note(what + " " + argument);
                    return "ok";
            }
        }

        private void note(String call) {
            synchronized (calls) {
                calls.add(call);
            }
        }

        /** Stands for a lock: nothing of what went in can be read in what comes out. */
        private static byte[] turned(byte[] bytes) {
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] ^= 0x5a;
            }
            return bytes;
        }

        String next(String type) throws InterruptedException {
            for (;;) {
                String event = events.poll(120, TimeUnit.SECONDS);
                check(event != null, "no " + type + " came");
                if (event.contains("\"type\":\"" + type + "\"")) {
                    return event;
                }
            }
        }
    }

    static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
    }

    static void passed(String what) {
        System.out.println("ok    " + what);
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 2) {
            oneRestart(args[0], Files.readString(Path.of(args[1])), Path.of(args[2]));
            // The rest of it only waits for an internet that this network doesn't have.
            System.exit(0);
        }
        if (args.length > 1) {
            oneCheck(args[0], Files.readString(Path.of(args[1])));
            return;
        }
        String page = Engine.page("abc+/123==");
        check(page.contains("nonce=\"abc+/123==\"") && !page.contains("NONCE") && page.contains("\u0627"), "the page");
        passed("the page has its one-time word, before the engines run");

        // As in the process of AiService, which never calls start().
        check(Engine.think("{}").contains("\"error\"") && Engine.think("\u0634 no JSON").contains("\"error\""), "a model that can't be asked");
        String library = System.getenv("LITERT"), model = System.getenv("MODEL");
        if (library != null && model != null) {
            String job = "{\"library\":\"" + library + "\",\"model\":\"" + model + "\",\"cache\":\"" + Path.of(args[0]).getParent() + "\",\"text\":\"TASK alone\"}";
            for (int i = 0; i < 3; i++) {
                String said = Engine.think(job);
                check(said.contains("\"answer\":\"B\""), said);
            }
            passed("a real model file answers through Java");
        }

        Engine.handle("{\"do\":\"show\"}");
        Engine.signal("resumed");
        passed("commands before the start do nothing");

        Pretend first = new Pretend(AIRPLANE);
        String why = Engine.start("/proc/nowhere/data", first);
        check(why != null && !why.isEmpty(), "a folder that can't be used");
        passed("says why it can't start: " + why);
        check(Engine.start(args[0], first) == null, "start");
        Engine.handle("{\"do\":\"show\"}");
        check(first.next("state").contains("\"platform\":\"android\""), "a state");
        Pretend second = new Pretend(AIRPLANE);
        check(Engine.start(args[0], second) == null, "start again");
        first.events.clear();
        Engine.handle("{\"do\":\"show\"}");
        second.next("state");
        check(first.events.isEmpty(), "the old Java part still gets events");
        passed("a second start only replaces the Java part");

        Engine.handle("{\"do\":\"show\"}");
        String line = second.next("phone");
        for (String part : new String[] {"\uD83D\uDCF6", "\u0634\u0628\u0643\u0629", "\\u0000", "\u2028", "\u202E", "</script>"}) {
            check(line.contains(part), "lost in the name: " + part + " in " + line);
        }
        passed("names keep every character");

        for (String junk : new String[] {null, "", "x", "[]", "null", "{\"do\":", "{\"do\":\"show\",\"x\":\"" + "a".repeat(65536) + "\"}",
                "\uD800", "\u0000", "{\"do\":5}", "{\"do\":\"" + "\uDC00" + "\"}"}) {
            Engine.handle(junk);
            Engine.signal(junk);
        }
        Engine.page(null);
        Engine.start(null, second);
        passed("junk doesn't end the program");

        second.events.clear();
        Engine.handle("{\"do\":\"check\"}");
        // The states after the junk come first.
        while (!second.next("state").contains("phone_airplane_mode")) {}
        check(second.bound.get() == 0, "still on one network");
        passed("a whole check");

        for (String what : new String[] {"facts", "begin", "end", "emit", "facts begin end emit"}) {
            second.throwing = what;
            Engine.handle("{\"do\":\"check\",\"quick\":true}");
            Engine.signal("changed");
            Thread.sleep(1500);
        }
        second.throwing = "";
        second.events.clear();
        Engine.handle("{\"do\":\"show\"}");
        check(second.next("state").contains("\"busy\":false"), "free again");
        second.throwing = "share";
        Engine.handle("{\"do\":\"share_report\"}");
        second.next("error");
        second.throwing = "";
        passed("exceptions in the Java part don't stop the engines");

        second.events.clear();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            Thread thread = new Thread(() -> {
                for (int n = 0; n < 50; n++) {
                    Engine.handle("{\"do\":\"show\"}");
                    Engine.signal("changed");
                }
            });
            threads.add(thread);
            thread.start();
        }
        for (Thread thread : threads) {
            thread.join();
        }
        for (int i = 0; i < 1000; i++) {
            second.next("state");
        }
        passed("1000 commands from 20 threads get 1000 answers");
    }

    /** The real library signs in to a router over a real connection, and restarts it once. */
    static void oneRestart(String folder, String facts, Path log) throws Exception {
        String password = "Zq7!geheim";
        Pretend shell = new Pretend(facts);
        shell.network = "7";
        check(Engine.start(folder, shell) == null, "start");
        Engine.handle("{\"do\":\"check\",\"quick\":true}");
        String state = shell.next("state");
        check(state.contains("\"kind\":\"restart\""), "no button: " + state);
        String id = state.replaceFirst("(?s).*?\"problems\":\\[\\{.*?\"finding_id\":\"([^\"]+)\".*", "$1");
        List<String> said = new ArrayList<>();
        for (String word : new String[] {"wrong", password}) {
            Engine.handle("{\"do\":\"fix\",\"finding_id\":\"" + id + "\"}");
            said.add(shell.next("question"));
            Engine.handle("{\"do\":\"answer\",\"yes\":true,\"name\":\"admin\",\"remember\":true,\"password\":\"" + word + "\"}");
            if (word.equals("wrong")) {
                String end = shell.next("visited");
                check(end.contains("didn't accept the password"), end);
                shell.next("state");
                check(!Files.exists(Path.of(folder, "credentials.vault")), "a wrong password is kept");
                passed("a wrong password is refused and not kept");
            }
        }
        String event;
        do {
            event = shell.next("repair");
            said.add(event);
        } while (!event.contains("\"step\":\"back\""));
        List<String> router = Files.readAllLines(log);
        check(count(router, "login wrong") == 1 && count(router, "login ok") == 1 && count(router, "restart") == 1
                && count(router, "away") == 1, "the router says " + router);
        passed("one login with the right password, one restart, and it's seen coming back");
        synchronized (shell.calls) {
            check(shell.calls.contains("awake on") && shell.calls.contains("seal"), "called: " + shell.calls);
            said.addAll(shell.calls);
        }
        check(Files.exists(Path.of(folder, "credentials.vault")), "the password isn't kept");
        said.addAll(router);
        try (var files = Files.walk(Path.of(folder))) {
            for (Path file : files.filter(Files::isRegularFile).toList()) {
                said.add(new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1));
            }
        }
        for (String text : said) {
            check(!text.contains(password) && !text.contains(Base64.getEncoder().encodeToString(password.getBytes(StandardCharsets.UTF_8))),
                    "the password is somewhere");
        }
        passed("the password is in no event, call or file");
    }

    static long count(List<String> lines, String line) {
        return lines.stream().filter(line::equals).count();
    }

    /** What the engines find in the network of this computer, for looking at. */
    static void oneCheck(String folder, String facts) throws Exception {
        Pretend shell = new Pretend(facts);
        check(Engine.start(folder, shell) == null, "start");
        long start = System.nanoTime();
        Engine.handle("{\"do\":\"check\"}");
        for (;;) {
            String event = shell.events.poll(120, TimeUnit.SECONDS);
            check(event != null, "nothing came");
            System.out.printf("%5.1f s  %s%n", (System.nanoTime() - start) / 1e9, event);
            if (event.contains("\"type\":\"state\"")) {
                return;
            }
        }
    }
}
