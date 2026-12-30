package io.github.ammarali99.networkapp;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Loads the engines the way the phone does, in an ordinary Java program, and treats them badly. Android's own part is
 * played by `Pretend`. Run by engine.sh. With facts as a second argument it does one real check instead.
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
                    return "ok";
                case "end":
                    bound.decrementAndGet();
                    return "ok";
                default:
                    synchronized (calls) {
                        calls.add(what + " " + argument);
                    }
                    return "ok";
            }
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
        if (args.length > 1) {
            oneCheck(args[0], Files.readString(Path.of(args[1])));
            return;
        }
        String page = Engine.page("abc+/123==");
        check(page.contains("nonce=\"abc+/123==\"") && !page.contains("NONCE") && page.contains("\u0627"), "the page");
        passed("the page has its one-time word, before the engines run");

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
