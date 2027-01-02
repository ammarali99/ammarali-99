package io.github.ammarali99.networkapp;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Toast;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Taps for the person in Android's own settings, because Android lets no app change the address of a saved Wi-Fi.
 *
 * It knows one job: the Wi-Fi that the phone is on, "IP settings", DHCP, save. The job is always these same taps, and it
 * begins only after the person tapped "Fix" and said yes ({@link #begin}). Without a job it gets no events and looks at
 * nothing. With one it looks only at windows of Android's settings, and stops as soon as another app is in front. What it
 * reads there isn't kept, logged or handed on; only how the job ended is ({@link #end}).
 */
public final class Hand extends AccessibilityService {
    private static final String TAG = "NetworkApp";
    private static final String SETTINGS = "com.android.settings";
    /** How long a job may take, and how long the page may need after a tap. */
    private static final long LIMIT = 40_000;
    private static final long AFTER_TAP = 900;
    private static final long TICK = 400;
    /** How long the person may need to switch this service on. */
    private static final long SWITCH_ON = 5 * 60_000;

    /** The running service, or null while the person hasn't switched it on. Main thread, like all here. */
    private static volatile Hand running;
    /** Until when a job waits for the service, or 0. */
    private static long wantedUntil;
    /** How the last job ended: "done", "already", "not_found", "left", "off", or "" while it isn't over. */
    private static volatile String end = "";

    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable look = this::look;
    private Job job;

    /* ---- What the app asks for ---- */

    static boolean isOn() {
        return running != null;
    }

    static String end() {
        return end;
    }

    /** Does the job, or opens the place where the person switches this on and does it then. */
    static boolean begin(MainActivity from) {
        end = "";
        if (running != null) {
            running.start();
            return true;
        }
        end = "off";
        wantedUntil = SystemClock.elapsedRealtime() + SWITCH_ON;
        // Some phones then show our line in the list at once.
        String us = new ComponentName(from, Hand.class).flattenToString();
        Bundle there = new Bundle();
        there.putString(":settings:fragment_args_key", us);
        return Phone.openFirst(from,
                new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).putExtra(":settings:fragment_args_key", us)
                        .putExtra(":settings:show_fragment_args", there),
                new Intent(Settings.ACTION_SETTINGS));
    }

    /** The person is back in the app, so nothing may be tapped any more. */
    static void personIsBack() {
        wantedUntil = 0;
        if (running != null && running.job != null) {
            running.finish("left", false);
        }
    }

    /* ---- The service ---- */

    @Override
    protected void onServiceConnected() {
        running = this;
        rest();
        if (SystemClock.elapsedRealtime() < wantedUntil) {
            start();
        }
    }

    @Override
    public boolean onUnbind(Intent intent) {
        main.removeCallbacks(look);
        if (job != null) {
            end = "off";
        }
        job = null;
        running = null;
        return super.onUnbind(intent);
    }

    /** Only keeps Android's picture of the page fresh. {@link #look} does the looking. */
    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {}

    @Override
    public void onInterrupt() {}

    private void rest() {
        listen(0);
    }

    private void listen(int events) {
        AccessibilityServiceInfo info = getServiceInfo();
        if (info != null) {
            info.eventTypes = events;
            info.packageNames = new String[] {SETTINGS};
            setServiceInfo(info);
        }
    }

    private void start() {
        wantedUntil = 0;
        end = "";
        job = new Job(new Words(this));
        listen(AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED | AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
                | AccessibilityEvent.TYPE_VIEW_SCROLLED);
        try {
            startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS).setPackage(SETTINGS)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        } catch (RuntimeException e) {
            finish("not_found", true);
            return;
        }
        Toast.makeText(this, R.string.hand_works, Toast.LENGTH_LONG).show();
        main.removeCallbacks(look);
        main.postDelayed(look, 2 * AFTER_TAP);
    }

    private void finish(String how, boolean goBack) {
        main.removeCallbacks(look);
        job = null;
        end = how;
        rest();
        Log.i(TAG, "The hand: " + how);
        if (goBack) {
            startActivity(new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
    }

    private void look() {
        if (job == null) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        if (now - job.began > LIMIT) {
            finish("not_found", true);
            return;
        }
        boolean tapped = false;
        AccessibilityNodeInfo page = getRootInActiveWindow();
        if (page != null && SETTINGS.contentEquals(page.getPackageName() == null ? "" : page.getPackageName())) {
            job.seen = true;
            job.away = 0;
            tapped = job.next(page);
            if (job.over != null) {
                // Android writes it down and joins the Wi-Fi again.
                String how = job.over;
                main.postDelayed(() -> {
                    if (job != null) {
                        finish(how, true);
                    }
                }, how.equals("done") ? 3 * AFTER_TAP : 0);
                return;
            }
        } else if (page != null && job.seen && ++job.away > 4) {
            finish("left", false); // The person went somewhere else.
            return;
        }
        main.postDelayed(look, tapped ? AFTER_TAP : TICK);
    }

    /** The taps of one job. Each call does at most one. */
    private static final class Job {
        final long began = SystemClock.elapsedRealtime();
        private final Words words;
        boolean seen;
        int away;
        String over;
        /** What was tapped already. */
        private boolean entered;
        private boolean edits;
        private boolean unfolded;
        private boolean opened;
        private boolean picked;
        private int scrolled;
        private int idle;

        Job(Words words) {
            this.words = words;
        }

        /** True: it tapped or scrolled, so the page needs a moment. */
        @SuppressWarnings("deprecation") // isChecked: only Android 16 has the newer one.
        boolean next(AccessibilityNodeInfo page) {
            List<AccessibilityNodeInfo> all = everything(page);
            if (!entered) {
                // The list of networks: only the one with "Connected" under its name.
                // The line of the SIM card can say "Connected" too, but a Wi-Fi in trouble names the internet.
                AccessibilityNodeInfo state = first(all, n -> words.isConnected(text(n)) && text(n).matches(".*(internet|نترنت).*"));
                AccessibilityNodeInfo row = clickable(state != null ? state : first(all, n -> words.isConnected(text(n))));
                if (row == null) {
                    return patience(all);
                }
                // The small wheel leads to the details on every phone, the line itself not on all.
                AccessibilityNodeInfo wheel = null;
                for (AccessibilityNodeInfo n : everything(row)) {
                    wheel = n.isClickable() && !n.equals(row) ? n : wheel;
                }
                entered = tap(wheel != null ? wheel : row);
                return entered;
            }
            AccessibilityNodeInfo name = first(all, n -> words.ip.contains(text(n)));
            AccessibilityNodeInfo dhcp = first(all, n -> text(n).equals("dhcp"));
            if (opened && !picked) {
                // The choice lies over the page, or under the name of the setting.
                picked = dhcp != null && tap(clickable(dhcp));
                return picked || patience(all);
            }
            if (picked) {
                AccessibilityNodeInfo save = first(all, n -> words.save.contains(text(n)) && clickable(n) != null);
                if (save != null && save.isEnabled() && tap(clickable(save))) {
                    over = "done";
                    return true;
                }
                return patience(all);
            }
            if (name != null) {
                AccessibilityNodeInfo value = byId(page, SETTINGS + ":id/ip_settings");
                AccessibilityNodeInfo box = value != null ? value : beside(name);
                if (box == null) {
                    return patience(all);
                }
                if (first(everything(box), n -> text(n).equals("dhcp")) != null) {
                    over = "already";
                    return false;
                }
                opened = tap(clickable(box));
                return opened || patience(all);
            }
            AccessibilityNodeInfo more = first(all, n -> words.more.contains(text(n)) && !n.isChecked() && clickable(n) != null);
            if (!unfolded && more != null) {
                unfolded = tap(clickable(more));
                return unfolded;
            }
            AccessibilityNodeInfo edit = first(all, n -> words.edit.contains(text(n)) && clickable(n) != null);
            if (!edits && edit != null) {
                edits = tap(clickable(edit));
                return edits;
            }
            return patience(all);
        }

        /** Waits for a page that is still coming, and then looks further down. */
        private boolean patience(List<AccessibilityNodeInfo> all) {
            if (++idle % 4 != 0 || scrolled >= 10) {
                return false;
            }
            AccessibilityNodeInfo list = first(all, AccessibilityNodeInfo::isScrollable);
            if (list != null && list.performAction(AccessibilityNodeInfo.ACTION_SCROLL_FORWARD)) {
                scrolled++;
                return true;
            }
            return false;
        }

        private static boolean tap(AccessibilityNodeInfo n) {
            return n != null && n.isEnabled() && n.performAction(AccessibilityNodeInfo.ACTION_CLICK);
        }

        /** What the setting's name belongs to: the line with both, or the box next to the name. */
        private static AccessibilityNodeInfo beside(AccessibilityNodeInfo name) {
            AccessibilityNodeInfo line = clickable(name);
            if (line != null) {
                return line;
            }
            AccessibilityNodeInfo around = name.getParent();
            for (int up = 0; around != null && up < 2; up++, around = around.getParent()) {
                boolean after = false;
                for (AccessibilityNodeInfo n : everything(around)) {
                    if (after && n.isClickable()) {
                        return n;
                    }
                    after |= n.equals(name);
                }
            }
            return null;
        }

        /** This, or the nearest thing around it that can be tapped. Never a whole page. */
        private static AccessibilityNodeInfo clickable(AccessibilityNodeInfo n) {
            for (int up = 0; n != null && up < 5; up++, n = n.getParent()) {
                if (n.isClickable()) {
                    return n;
                }
            }
            return null;
        }

        private static AccessibilityNodeInfo byId(AccessibilityNodeInfo page, String id) {
            List<AccessibilityNodeInfo> found = page.findAccessibilityNodeInfosByViewId(id);
            return found == null || found.isEmpty() ? null : found.get(0);
        }

        private static AccessibilityNodeInfo first(Collection<AccessibilityNodeInfo> all, Predicate<AccessibilityNodeInfo> is) {
            for (AccessibilityNodeInfo n : all) {
                if (is.test(n)) {
                    return n;
                }
            }
            return null;
        }

        /** Everything on the page, from the top to the bottom. */
        private static List<AccessibilityNodeInfo> everything(AccessibilityNodeInfo from) {
            List<AccessibilityNodeInfo> all = new ArrayList<>();
            ArrayDeque<AccessibilityNodeInfo> open = new ArrayDeque<>();
            open.push(from);
            while (!open.isEmpty() && all.size() < 1500) {
                AccessibilityNodeInfo n = open.pop();
                all.add(n);
                for (int i = n.getChildCount() - 1; i >= 0; i--) {
                    AccessibilityNodeInfo child = n.getChild(i);
                    if (child != null) {
                        open.push(child);
                    }
                }
            }
            return all;
        }

        private static String text(AccessibilityNodeInfo n) {
            CharSequence text = n.getText() != null ? n.getText() : n.getContentDescription();
            return text == null ? "" : Words.plain(text.toString());
        }
    }

    /** What the settings call these things: from Android's own settings app in the phone's language, and as Samsung says it. */
    private static final class Words {
        final Set<String> ip = new HashSet<>();
        final Set<String> more = new HashSet<>();
        final Set<String> edit = new HashSet<>();
        final Set<String> save = new HashSet<>();

        Words(Context context) {
            Resources its = null;
            try {
                its = context.createPackageContext(SETTINGS, 0).getResources();
            } catch (PackageManager.NameNotFoundException e) {
                Log.i(TAG, "No words from the settings");
            }
            fill(ip, its, "wifi_ip_settings", "IP settings", "إعدادات IP", "اعدادات IP", "إعدادات بروتوكول الإنترنت",
                    "إعدادات عنوان IP");
            fill(more, its, "wifi_show_advanced", "Advanced options", "Advanced", "View more", "Show advanced options",
                    "خيارات متقدمة", "الخيارات المتقدمة", "متقدم", "إعدادات متقدمة", "عرض المزيد", "إظهار المزيد");
            fill(edit, its, "wifi_modify", "Modify", "Edit", "Modify network", "تعديل", "تعديل الشبكة");
            fill(save, its, "wifi_save", "Save", "حفظ");
        }

        private static void fill(Set<String> all, Resources its, String name, String... others) {
            int id = its == null ? 0 : its.getIdentifier(name, "string", SETTINGS);
            if (id != 0) {
                all.add(plain(its.getString(id)));
            }
            for (String other : others) {
                all.add(plain(other));
            }
        }

        /** "Connected", "Connected without internet", "متصل بدون إنترنت". Not "Connected devices", and not "Not connected". */
        boolean isConnected(String text) {
            return (text.matches("connected\\b.*") && !text.startsWith("connected device"))
                    || text.matches("(متصل|متصلة|تم الاتصال)([\\s،,/].*)?");
        }

        static String plain(String text) {
            return text.replaceAll("[\\u200e\\u200f\\u202a-\\u202e\\u2066-\\u2069]", "").replace('\u00a0', ' ').trim()
                    .replaceAll("[:：]$", "").trim().toLowerCase(Locale.ROOT);
        }
    }
}
