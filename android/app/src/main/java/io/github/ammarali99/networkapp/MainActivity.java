package io.github.ammarali99.networkapp;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.graphics.Color;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Map;
import java.util.TreeMap;

/**
 * The app's only window: the page (rust/phone.html) in a WebView, clear of the bars at the edges. When the page can't be
 * shown, a plain screen says why.
 */
public final class MainActivity extends Activity {
    /** An address that Google keeps free for pages inside apps. Nothing is ever fetched from it. */
    private static final String HOME = "https://appassets.androidplatform.net/";
    /** Chromium of July 2023. The page needs it. */
    private static final int OLDEST_WEBVIEW = 113;

    private Phone phone;
    private LinearLayout root;
    /** Colours the strip behind the clock. */
    private View strip;
    private WebView web;
    private long lastCrash = Long.MIN_VALUE / 2;
    private boolean visible;
    private boolean inFront;
    private boolean canGoBack;
    private Object backCallback;

    /* ---- The life of the window ---- */

    @Override
    protected void onCreate(Bundle state) {
        // The page draws itself anew, so nothing is restored.
        super.onCreate(null);
        phone = Phone.get(this);
        strip = new View(this);
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.addView(strip, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0));
        root.setOnApplyWindowInsetsListener(this::keepClear);
        setContentView(root);
        drawUnderBars();
        paint(getColor(R.color.sky), getColor(R.color.paper));
        phone.opened(this);
        open();
    }

    @Override
    protected void onStart() {
        super.onStart();
        visible = true;
        phone.signal("started");
    }

    @Override
    protected void onResume() {
        super.onResume();
        inFront = true;
        Hand.personIsBack();
        phone.signal("resumed");
        // A permission can have changed in Settings, and Android doesn't tell.
        phone.changedSoon();
    }

    @Override
    protected void onPause() {
        inFront = false;
        phone.signal("paused");
        super.onPause();
    }

    @Override
    protected void onStop() {
        visible = false;
        phone.signal("stopped");
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        phone.closed(this);
        removePage();
        super.onDestroy();
    }

    /** Starts the engines, which open their files, and then shows the page. */
    private void open() {
        PackageInfo browser = WebView.getCurrentWebViewPackage();
        if (browser == null || major(browser.versionName) < OLDEST_WEBVIEW) {
            oldWebView(browser == null ? "com.google.android.webview" : browser.packageName);
            return;
        }
        new Thread(() -> {
            String problem = phone.start();
            runOnUiThread(() -> {
                if (isDestroyed()) {
                    return;
                }
                if (problem != null) {
                    plainScreen("The app can't start.\n\nلا يمكن تشغيل التطبيق.\n\n" + problem, R.string.open_again, v -> open());
                    return;
                }
                // What happened while the engines were starting.
                phone.signal(visible ? "started" : "stopped");
                phone.signal(inFront ? "resumed" : "paused");
                showPage();
            });
        }, "start").start();
    }

    private static int major(String version) {
        String number = version == null ? "" : version.split("\\.")[0];
        return number.matches("\\d{1,6}") ? Integer.parseInt(number) : 0;
    }

    /* ---- The page ---- */

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"}) // The page is our own, and nothing else can load.
    private void showPage() {
        root.removeViews(1, root.getChildCount() - 1);
        removePage();
        try {
            web = new WebView(this);
        } catch (RuntimeException e) {
            // It is being updated at this moment, or missing.
            plainScreen("Android's web part can't be used right now. Try again in a minute.\n\n"
                    + "لا يمكن استخدام مكوّن الويب في أندرويد الآن. حاول مرة أخرى بعد دقيقة.", R.string.open_again, v -> open());
            return;
        }
        WebView.setWebContentsDebuggingEnabled((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
        CookieManager.getInstance().setAcceptCookie(false);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setGeolocationEnabled(false);
        settings.setSafeBrowsingEnabled(false);
        // The phone's letter size, as the size that the page measures everything by.
        settings.setTextZoom(100);
        settings.setDefaultFontSize(Math.round(16 * getResources().getConfiguration().fontScale));
        // A password manager would keep the router's password, and offer others for it.
        web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        web.setBackgroundColor(getColor(R.color.paper));
        web.setWebViewClient(new Guard());
        web.addJavascriptInterface(new Bridge(), "ipc");
        root.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        web.loadUrl(HOME);
    }

    private void removePage() {
        if (web != null) {
            root.removeView(web);
            web.destroy();
            web = null;
            hidePicture(false);
        }
    }

    /** An event from the engines, for the page. It is JSON, which is also JavaScript. */
    void receive(String event) {
        if (web != null) {
            web.evaluateJavascript("window.receive&&receive(" + event + ")", null);
        }
    }

    /** What the page can call, as window.ipc. These run on a thread of the WebView. */
    private final class Bridge {
        @JavascriptInterface
        public void postMessage(String command) {
            if (command != null) {
                Engine.handle(command);
            }
        }

        /**
         * After drawing: the colours at the page's top and bottom, whether it has something that Back can close, and whether a
         * password can be typed there.
         */
        @JavascriptInterface
        public void drawn(String top, String bottom, boolean back, boolean secret) {
            runOnUiThread(() -> hidePicture(secret));
            int above;
            int below;
            try {
                above = Color.parseColor(top);
                below = Color.parseColor(bottom);
            } catch (RuntimeException e) {
                return;
            }
            runOnUiThread(() -> {
                paint(above, below);
                listenForBack(back);
            });
        }
    }

    /** Lets the WebView load our page and nothing else, whatever it asks for. */
    private final class Guard extends WebViewClient {
        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            Map<String, String> headers = new TreeMap<>();
            headers.put("Cache-Control", "no-store");
            headers.put("X-Content-Type-Options", "nosniff");
            if (!request.isForMainFrame() || !HOME.equals(request.getUrl().toString())) {
                headers.put("Content-Security-Policy", "default-src 'none'");
                return answer(403, "Forbidden", headers, "");
            }
            byte[] random = new byte[18];
            new SecureRandom().nextBytes(random);
            String nonce = Base64.encodeToString(random, Base64.NO_WRAP | Base64.URL_SAFE);
            headers.put("Content-Security-Policy", "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; "
                    + "img-src data:; font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
            return answer(200, "OK", headers, Engine.page(nonce));
        }

        private WebResourceResponse answer(int status, String words, Map<String, String> headers, String body) {
            return new WebResourceResponse("text/html", "utf-8", status, words, headers,
                    new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        }

        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return true;
        }

        /** The part that draws the page crashed, or Android needed its memory. The engines are not affected. */
        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            if (view != web) {
                return true;
            }
            listenForBack(false);
            removePage();
            long now = SystemClock.elapsedRealtime();
            if (now - lastCrash > 60_000) {
                showPage();
            } else {
                plainScreen("The screen stopped working.\n\nتوقفت الشاشة عن العمل.", R.string.open_again, v -> open());
            }
            lastCrash = now;
            return true;
        }
    }

    /* ---- Back ---- */

    /** Android is told in advance whether Back stays in the app, so that it can show the right animation. */
    private void listenForBack(boolean on) {
        if (on == canGoBack) {
            return;
        }
        canGoBack = on;
        if (Build.VERSION.SDK_INT >= 33) {
            if (backCallback == null) {
                backCallback = (OnBackInvokedCallback) this::goBack;
            }
            OnBackInvokedCallback callback = (OnBackInvokedCallback) backCallback;
            if (on) {
                getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            } else {
                getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(callback);
            }
        }
    }

    /** Closes the top thing in the page. When there was none after all, leaves the app. */
    private void goBack() {
        if (web != null) {
            web.evaluateJavascript("window.goBack()", closed -> {
                if (!"true".equals(closed)) {
                    moveTaskToBack(true);
                }
            });
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    @SuppressLint("GestureBackNavigation") // For Android 12 and older. Newer ones use listenForBack.
    public void onBackPressed() {
        if (canGoBack) {
            goBack();
        } else {
            super.onBackPressed();
        }
    }

    /* ---- The edges of the screen ---- */

    @SuppressWarnings("deprecation")
    private void drawUnderBars() {
        if (Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
        } else {
            root.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                    | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        }
    }

    /** Keeps the page away from the clock, the camera hole, the navigation bar and the keyboard. */
    @SuppressWarnings("deprecation")
    private WindowInsets keepClear(View view, WindowInsets insets) {
        Insets edges = Build.VERSION.SDK_INT >= 30
                ? insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime())
                : insets.getSystemWindowInsets();
        root.setPadding(edges.left, 0, edges.right, edges.bottom);
        strip.getLayoutParams().height = edges.top;
        strip.requestLayout();
        return Build.VERSION.SDK_INT >= 30 ? WindowInsets.CONSUMED : insets.consumeSystemWindowInsets();
    }

    /** Gives the edges the page's colours, with dark or light signs on them. */
    @SuppressWarnings("deprecation")
    private void paint(int above, int below) {
        strip.setBackgroundColor(above);
        root.setBackgroundColor(below);
        boolean darkAbove = Color.luminance(above) < 0.4;
        boolean darkBelow = Color.luminance(below) < 0.4;
        if (Build.VERSION.SDK_INT >= 30) {
            int clock = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS;
            int buttons = WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
            WindowInsetsController bars = getWindow().getInsetsController();
            if (bars != null) {
                bars.setSystemBarsAppearance((darkAbove ? 0 : clock) | (darkBelow ? 0 : buttons), clock | buttons);
            }
        } else {
            int flags = root.getSystemUiVisibility()
                    & ~(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
            root.setSystemUiVisibility(flags | (darkAbove ? 0 : View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR)
                    | (darkBelow ? 0 : View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR));
        }
    }

    /** While this is on, Android shows the app neither in the list of recent apps nor in screenshots and recordings. */
    private void hidePicture(boolean on) {
        if (on == ((getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0)) {
            return; // Android lays the window out anew each time that it's told.
        }
        if (on) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    void keepScreenOn(boolean on) {
        if (on == ((getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) != 0)) {
            return;
        }
        if (on) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }

    /* ---- When there is no page ---- */

    /** Both languages, because the chosen one isn't known here. */
    private void plainScreen(String words, int button, View.OnClickListener action) {
        int space = Math.round(24 * getResources().getDisplayMetrics().density);
        paint(getColor(R.color.paper), getColor(R.color.paper));
        TextView text = new TextView(this);
        text.setText(words);
        text.setTextSize(18);
        text.setTextColor(getColor(R.color.ink));
        text.setPadding(0, 0, 0, space);
        Button push = new Button(this);
        push.setText(button);
        push.setOnClickListener(action);
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setGravity(Gravity.CENTER_VERTICAL);
        column.setPadding(space, space, space, space);
        column.addView(text);
        column.addView(push);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(column);
        root.removeViews(1, root.getChildCount() - 1);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
    }

    private void oldWebView(String app) {
        plainScreen("Android's web part on this phone is too old for this app. Update \"Android System WebView\" and open the app again."
                + "\n\nمكوّن الويب في هذا الهاتف قديم. حدّث \"Android System WebView\" ثم افتح التطبيق من جديد.",
                R.string.update, v -> Phone.openFirst(this,
                        new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + app)),
                        new Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=" + app))));
    }

    /* ---- Answers from other screens ---- */

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == Phone.SAVE) {
            phone.saveTo(result == RESULT_OK && data != null ? data.getData() : null);
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request == Phone.WIFI_NAME) {
            phone.permissionAnswered(this, results.length > 0);
        }
    }
}
