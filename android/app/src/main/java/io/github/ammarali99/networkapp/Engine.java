package io.github.ammarali99.networkapp;

/**
 * The door to the engines, which are written in Rust (rust/phone.rs, built as libphone.so).
 * No Android in this file, so that a test can load it in an ordinary Java program.
 */
final class Engine {
    static {
        System.loadLibrary("phone");
    }

    private Engine() {}

    /** Starts the engines, which keep their data in this folder. Returns null, or why they can't start. */
    static native String start(String folder, Shell shell);

    /** A command from the page, as JSON. Does not wait for the work to be done. */
    static native void handle(String json);

    /**
     * Tells what happened to the app: "started", "resumed", "paused", "stopped", or "changed" (the network or a permission).
     * Called on the main thread, so it must return at once: never wait here, not even for Shell.call.
     */
    static native void signal(String what);

    /** The page, with this random word in the places that say NONCE. */
    static native String page(String nonce);

    /**
     * Asks the model that the person has loaded: see ai1_advisor.rs. Only called in the process of AiService, and takes
     * seconds. It needs no start() there.
     */
    static native String think(String job);

    /**
     * What the engines ask of Android. Called from any thread. Never throws: null means "couldn't".
     *
     * <pre>
     * what            argument          answer
     * emit            an event (JSON)   null; the page gets it
     * facts           "" or "networks"  JSON, see Phone.facts(); "networks" can take 6 seconds
     * begin           "" or a number    "ok": sockets now use the network that is checked, broadcasts arrive, the screen stays on.
     *                                   With a number (facts: "network") only if that is the one, without a VPN; else null
     * end             ""                "ok": undoes "begin"
     * retest          ""                "ok": Android tests the checked network again
     * awake           "on" or "off"     "ok": the screen stays on, also between "begin" and "end"
     * seal            bytes (base64)    a text that only "unseal" on this phone can read
     * unseal          that text         the bytes (base64), or null when Android has lost its key
     * open            a screen          "ok" if a settings screen opened. The names are in Phone.SCREENS:
     *                                   wifi_panel wifi airplane network mobile vpn date data_usage app
     * router          http://address    "ok" if a browser opened. Only for an address in a private network
     * ask_permission  "wifi_name"       "ok"; when the person has answered, signal("changed") follows
     * share           text              "ok" if Android's share sheet opened
     * save            HTML              "ok" if the "Save as" screen opened. The result comes back as a command:
     *                                   handle({"do":"saved","path":"name.html"}) or handle({"do":"save_failed","why":"..."}).
     *                                   Nothing comes back when the person cancels
     * strength        ""                JSON: {"library","ram_mb","free_ram_mb","low_ram","api","free_mb"}. "library" is the path of
     *                                   liblitert-lm.so, or null if this app has none for this phone's processor
     * think           a job (JSON)      the answer of Engine.think from the other process. Takes seconds; null if that ended
     * think_stop      ""                "ok": the other process ends, also in the middle of a question
     * load            a notice (JSON)   "ok": the app may go on when it's left, and the notice is shown: {"title","text","percent"},
     *                                   with "over" only to say that it's done. "": no more work. null: it can't go on then
     * </pre>
     */
    interface Shell {
        String call(String what, String argument);
    }
}
