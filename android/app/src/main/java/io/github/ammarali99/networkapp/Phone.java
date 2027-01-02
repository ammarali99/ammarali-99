package io.github.ammarali99.networkapp;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.ActivityManager;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.Resources;
import android.database.Cursor;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.ProxyInfo;
import android.net.RouteInfo;
import android.net.TrafficStats;
import android.net.Uri;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.LocaleList;
import android.os.Looper;
import android.os.Parcel;
import android.os.PowerManager;
import android.os.RemoteException;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.telephony.SignalStrength;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.util.Base64;
import android.util.Log;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.time.LocalDate;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Everything the engines ask of Android: what the network looks like, opening a settings screen, sharing the report.
 * There is one, for as long as the app's process lives. Every fact comes from an official call that any app may make.
 */
final class Phone implements Engine.Shell {
    static final int SAVE = 1;
    static final int WIFI_NAME = 2;
    private static final int NOTICES = 3;
    private static final String TAG = "NetworkApp";

    @SuppressLint("StaticFieldLeak") // It holds the application, not a window.
    private static Phone phone;

    private final Context context;
    private final ConnectivityManager connectivity;
    private final WifiManager wifi;
    private final WifiManager.MulticastLock multicast;
    private final SharedPreferences memory;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable changed = () -> signal("changed");
    /** Whether Android keeps this app off a network: for each that is there, as soon as Android has said it. */
    private final Map<Network, Boolean> blocked = new ConcurrentHashMap<>();

    /** The window, while there is one. */
    private volatile MainActivity window;
    private volatile boolean started;
    private volatile boolean checking;
    /** While the router restarts: between its checks too. */
    private volatile boolean awake;
    private volatile String reportToSave;
    private boolean couldExplain;
    private long askedAt;

    static synchronized Phone get(Context any) {
        if (phone == null) {
            phone = new Phone(any.getApplicationContext());
        }
        return phone;
    }

    private Phone(Context application) {
        context = application;
        connectivity = context.getSystemService(ConnectivityManager.class);
        wifi = context.getSystemService(WifiManager.class);
        memory = context.getSharedPreferences("shell", Context.MODE_PRIVATE);
        multicast = wifi.createMulticastLock("network-app");
        multicast.setReferenceCounted(false);
    }

    /* ---- Start, and what happens to the app ---- */

    /** Starts the engines, once. Returns null, or why they can't start. Takes a moment: not for the main thread. */
    synchronized String start() {
        if (started) {
            return null;
        }
        try {
            // This folder is in no backup, and closed to other apps.
            String problem = Engine.start(context.getNoBackupFilesDir() + "/data", this);
            if (problem != null) {
                return problem;
            }
        } catch (LinkageError e) {
            return e.getClass().getSimpleName();
        }
        started = true;
        watchNetworks();
        return null;
    }

    void signal(String what) {
        Log.i(TAG, what);
        if (started) {
            Engine.signal(what);
        }
    }

    /** Changes come several at a time, so the engines hear of them after a quiet moment. */
    void changedSoon() {
        main.removeCallbacks(changed);
        main.postDelayed(changed, 400);
    }

    void opened(MainActivity activity) {
        window = activity;
        activity.keepScreenOn(checking || awake);
    }

    void closed(MainActivity activity) {
        if (window == activity) {
            window = null;
        }
    }

    private void watchNetworks() {
        class Watcher extends ConnectivityManager.NetworkCallback {
            @Override
            public void onAvailable(Network network) {
                changedSoon();
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
                changedSoon();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties link) {
                changedSoon();
            }

            @Override
            public void onBlockedStatusChanged(Network network, boolean isBlocked) {
                blocked.put(network, isBlocked);
                changedSoon();
            }

            @Override
            public void onLost(Network network) {
                changedSoon();
            }
        }
        NetworkRequest all = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        connectivity.registerNetworkCallback(all, new Watcher() {
            @Override
            public void onLost(Network network) {
                blocked.remove(network);
                super.onLost(network);
            }
        });
        connectivity.registerDefaultNetworkCallback(new Watcher());
    }

    /* ---- The engines' questions: see Engine.Shell ---- */

    @Override
    public String call(String what, String argument) {
        try {
            switch (what) {
                case "emit":
                    later(w -> w.receive(argument));
                    return null;
                case "facts":
                    return facts("networks".equals(argument)).toString();
                case "begin":
                    return begin(argument);
                case "end":
                    return end();
                case "awake":
                    awake = "on".equals(argument);
                    showScreen();
                    return "ok";
                case "seal":
                    return seal(argument);
                case "unseal":
                    return unseal(argument);
                case "retest":
                    return retest();
                case "open":
                    return open(argument);
                case "hand":
                    return new JSONObject().put("on", Hand.isOn()).put("end", Hand.end()).toString();
                case "router":
                    return openRouter(argument);
                case "ask_permission":
                    return "wifi_name".equals(argument) ? askForWifiName() : null;
                case "share":
                    return share(argument);
                case "save":
                    return save(argument);
                case "strength":
                    return strength().toString();
                case "think":
                    return think(argument);
                case "load":
                    boolean goesOn = LoadService.show(context, argument);
                    if (goesOn) {
                        askForNotices();
                    }
                    return goesOn ? "ok" : null;
                case "think_stop":
                    leave(ai);
                    return "ok";
                default:
                    return null;
            }
        } catch (Exception e) {
            // Only the kind of error: the message could hold a name or an address.
            Log.w(TAG, what + ": " + e.getClass().getSimpleName());
            return null;
        }
    }

    /** Does this on the main thread, with the window if there is one, and doesn't wait. */
    private void later(Consumer<MainActivity> work) {
        main.post(() -> {
            MainActivity activity = window;
            if (activity != null) {
                work.accept(activity);
            }
        });
    }

    /** Does this on the main thread and waits for it. "ok", or null when it failed or there is no window. */
    private String now(Predicate<MainActivity> work) throws Exception {
        FutureTask<Boolean> task = new FutureTask<>(() -> window != null && work.test(window));
        if (Looper.myLooper() == Looper.getMainLooper()) {
            task.run();
        } else {
            main.post(task);
        }
        return task.get(5, TimeUnit.SECONDS) ? "ok" : null;
    }

    /** Keeps the screen on for as long as something needs it. */
    private void showScreen() {
        later(w -> w.keepScreenOn(checking || awake));
    }

    /** `expected` is the number of the only network that will do, or "". The engines call "end" in any case. */
    private String begin(String expected) {
        checking = true;
        multicast.acquire();
        showScreen();
        // Android quietly moves to mobile data when the Wi-Fi has no internet; the check must not. A VPN is never gone around.
        Seen seen = look();
        if (!expected.isEmpty()
                && (seen.vpn || seen.checked == null || !expected.equals(Long.toString(seen.checked.getNetworkHandle())))) {
            return null;
        }
        return connectivity.bindProcessToNetwork(seen.vpn ? null : seen.checked) ? "ok" : null;
    }

    private String end() {
        checking = false;
        connectivity.bindProcessToNetwork(null);
        multicast.release();
        showScreen();
        return "ok";
    }

    private String retest() {
        Seen seen = look();
        if (seen.checked == null) {
            return null;
        }
        // Android tests a network again when an app disagrees with what it thinks.
        connectivity.reportNetworkConnectivity(seen.checked, !seen.can(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
        return "ok";
    }

    /* ---- Android's own place for keys ---- */

    private static final String KEY = "vault";
    private static final String LOCK = "AES/GCM/NoPadding";
    private static final int IV = 12;

    /** Locks a few bytes with a key that never leaves this phone, not even for this app. */
    private static String seal(String bytes) throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance(LOCK);
        cipher.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] sealed = cipher.doFinal(Base64.decode(bytes, Base64.NO_WRAP));
        // Android chooses it anew each time.
        byte[] iv = cipher.getIV();
        if (iv.length != IV) {
            return null;
        }
        byte[] both = Arrays.copyOf(iv, IV + sealed.length);
        System.arraycopy(sealed, 0, both, IV, sealed.length);
        return Base64.encodeToString(both, Base64.NO_WRAP);
    }

    private static String unseal(String sealed) throws GeneralSecurityException, IOException {
        Key key = key(false);
        byte[] both = Base64.decode(sealed, Base64.NO_WRAP);
        if (key == null || both.length <= IV) {
            return null;
        }
        Cipher cipher = Cipher.getInstance(LOCK);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, both, 0, IV));
        return Base64.encodeToString(cipher.doFinal(both, IV, both.length - IV), Base64.NO_WRAP);
    }

    private static synchronized Key key(boolean make) throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        try {
            Key key = store.getKey(KEY, null);
            if (key != null || !make) {
                return key;
            }
        } catch (UnrecoverableKeyException e) {
            // It's damaged. A new one takes its place, and the app asks for the password again.
            Log.w(TAG, "keystore: " + e.getClass().getSimpleName());
            if (!make) {
                return null;
            }
        }
        KeyGenerator maker = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        maker.init(new KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return maker.generateKey();
    }

    /* ---- Facts about the network ---- */

    /** The network that a check looks at, and what kind Android itself is using. */
    private static final class Seen {
        Network checked;
        NetworkCapabilities capabilities;
        String kind = "none";
        String used = "none";
        boolean vpn;

        boolean can(int capability) {
            return capabilities != null && capabilities.hasCapability(capability);
        }
    }

    @SuppressWarnings("deprecation") // getAllNetworks still works, and unlike a callback it never answers too late.
    private Seen look() {
        Seen seen = new Seen();
        Network active = connectivity.getActiveNetwork();
        NetworkCapabilities its = active == null ? null : connectivity.getNetworkCapabilities(active);
        if (its != null) {
            seen.checked = active;
            seen.capabilities = its;
            seen.kind = seen.used = kind(its);
            seen.vpn = its.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        }
        if (seen.vpn || seen.kind.equals("wifi")) {
            return seen;
        }
        // Wi-Fi or a cable that Android doesn't use is what the person wants to know about.
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities other = connectivity.getNetworkCapabilities(network);
            // Without INTERNET it is something else, such as a phone company's own network for calls.
            if (other == null || !other.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    || !other.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                continue;
            }
            String kind = kind(other);
            if (kind.equals("wifi") || kind.equals("cable") && !seen.kind.equals("wifi")
                    || kind.equals("mobile") && seen.kind.equals("none")) {
                seen.checked = network;
                seen.capabilities = other;
                seen.kind = kind;
            }
        }
        return seen;
    }

    private static String kind(NetworkCapabilities its) {
        // Bluetooth and the like count as a cable: something with a device at the other end.
        return its.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "wifi"
                : its.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "mobile" : "cable";
    }

    /** What the engines know a phone by. A thing that Android doesn't tell is null, never a guess. */
    private JSONObject facts(boolean withNetworks) throws JSONException {
        Seen seen = look();
        String location = wifiNamePermission();
        LinkProperties link = seen.checked == null ? null : connectivity.getLinkProperties(seen.checked);
        JSONObject facts = new JSONObject();
        put(facts, "api", Build.VERSION.SDK_INT);
        put(facts, "lang", language());
        put(facts, "airplane", setting(Settings.Global.AIRPLANE_MODE_ON));
        put(facts, "wifi_on", wifi.isWifiEnabled());
        put(facts, "auto_time", setting(Settings.Global.AUTO_TIME));
        put(facts, "checked", seen.kind);
        put(facts, "default", seen.used);
        put(facts, "network", seen.checked == null ? null : Long.toString(seen.checked.getNetworkHandle()));
        put(facts, "vpn", seen.vpn);
        put(facts, "metered", seen.checked != null && !seen.can(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
        put(facts, "data_saver", connectivity.getRestrictBackgroundStatus()
                == ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED);
        // By an always-on VPN, a saver or a firewall. Android tells it only in a callback; null until it did.
        put(facts, "blocked", seen.checked == null ? null : blocked.get(seen.checked));
        put(facts, "validated", seen.can(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
        put(facts, "captive", seen.can(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL));
        put(facts, "link", link == null ? null : link(link, seen.kind.equals("wifi") && !seen.vpn));
        put(facts, "wifi", seen.kind.equals("wifi") ? wifiLink() : null);
        put(facts, "mobile", mobile());
        put(facts, "saver", orNull(() -> context.getSystemService(PowerManager.class).isPowerSaveMode()));
        put(facts, "clock", clock());
        NetworkCapabilities data = orNull(this::mobileData);
        put(facts, "roaming", data == null ? null : !data.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING));
        // Only Android's own word, and it can be minutes old: nothing of ours is sent over mobile data.
        put(facts, "other_mobile", data == null || seen.vpn || !seen.kind.equals("wifi") ? null
                : data.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? "works" : "dead");
        put(facts, "busy_mbps", null);
        put(facts, "networks", new JSONArray());
        put(facts, "location", location);
        // How far "networks" can be trusted: a name that is missing means something only after a fresh look.
        put(facts, "look", !withNetworks ? "not_asked" : !wifi.isWifiEnabled() ? "wifi_off"
                : !allowed() ? "no_permission" : !locationIsOn() ? "location_off" : networksAround(facts));
        return facts;
    }

    /** Mobile data, if the phone is connected to it at this moment. */
    @SuppressWarnings("deprecation") // See look().
    private NetworkCapabilities mobileData() {
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities its = connectivity.getNetworkCapabilities(network);
            // Without INTERNET it's the phone company's own network, such as for calls.
            if (its != null && its.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    && its.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && its.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                return its;
            }
        }
        return null;
    }

    /** What the phone's own clock says, right or wrong. */
    private static JSONObject clock() throws JSONException {
        ZonedDateTime now = ZonedDateTime.now();
        JSONObject clock = new JSONObject();
        put(clock, "zone", now.getZone().getId());
        put(clock, "month", now.getMonthValue());
        put(clock, "day", now.getDayOfMonth());
        put(clock, "hour", now.getHour());
        put(clock, "minute", now.getMinute());
        return clock;
    }

    /** How much everything on this phone has loaded since it started, in bytes, or null. Counts only, not what or from where. */
    private static Long loaded() {
        return orNull(() -> {
            long bytes = TrafficStats.getTotalRxBytes();
            return bytes == TrafficStats.UNSUPPORTED ? null : bytes;
        });
    }

    /** What this phone was loading since `before`, in megabits each second. Null if that is too short ago to say. */
    private static Double busy(Long before, long since) {
        Long now = loaded();
        long millis = SystemClock.elapsedRealtime() - since;
        if (before == null || now == null || now < before || millis < 1000) {
            return null;
        }
        return Math.round((now - before) * 8 / (double) millis / 100) / 10.0;
    }

    /** An odd phone may lose what it says about mobile data over an exception, but never the other facts. */
    private JSONObject mobile() throws JSONException {
        try {
            return simAndSignal();
        } catch (RuntimeException e) {
            Log.i(TAG, "mobile: " + e.getClass().getSimpleName());
            return null;
        }
    }

    /** The SIM card and the signal of mobile data, or null on a device without them. Needs no permission. */
    private JSONObject simAndSignal() throws JSONException {
        if (!context.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) {
            return null;
        }
        TelephonyManager any = context.getSystemService(TelephonyManager.class);
        if (any == null) {
            return null;
        }
        // With two SIM cards: the one that is chosen for mobile data.
        int chosen = SubscriptionManager.getDefaultDataSubscriptionId();
        TelephonyManager telephony = SubscriptionManager.isValidSubscriptionId(chosen) ? any.createForSubscriptionId(chosen) : any;
        JSONObject mobile = new JSONObject();
        put(mobile, "sim", orNull(() -> sim(telephony.getSimState())));
        put(mobile, "data_on", orNull(telephony::isDataEnabled));
        put(mobile, "level", orNull(() -> {
            SignalStrength signal = telephony.getSignalStrength();
            return signal == null ? null : signal.getLevel();
        }));
        return mobile;
    }

    private static String sim(int state) {
        return switch (state) {
            case TelephonyManager.SIM_STATE_READY -> "ready";
            case TelephonyManager.SIM_STATE_ABSENT -> "absent";
            case TelephonyManager.SIM_STATE_PIN_REQUIRED, TelephonyManager.SIM_STATE_PUK_REQUIRED -> "locked";
            default -> null; // Also a phone that takes only one company's cards: no PIN helps there.
        };
    }

    /** Some makers ask for a permission where Android itself doesn't, or have no answer. Then nothing is known. */
    private static <T> T orNull(Supplier<T> question) {
        try {
            return question.get();
        } catch (RuntimeException e) { // A SecurityException is one too.
            Log.i(TAG, "a fact: " + e.getClass().getSimpleName());
            return null;
        }
    }

    private static void put(JSONObject object, String key, Object value) throws JSONException {
        object.put(key, value == null ? JSONObject.NULL : value);
    }

    private boolean setting(String name) {
        return Settings.Global.getInt(context.getContentResolver(), name, 0) != 0;
    }

    /** The first of the person's languages that the app speaks. */
    private static String language() {
        LocaleList locales = Resources.getSystem().getConfiguration().getLocales();
        for (int i = 0; i < locales.size(); i++) {
            String language = locales.get(i).getLanguage();
            if (language.equals("ar") || language.equals("en")) {
                return language;
            }
        }
        return "en";
    }

    private JSONObject link(LinkProperties from, boolean isWifi) throws JSONException {
        JSONObject link = new JSONObject();
        LinkAddress own = null;
        for (LinkAddress address : from.getLinkAddresses()) {
            if (own == null && address.getAddress() instanceof Inet4Address) {
                own = address;
            }
        }
        String gateway = null;
        for (RouteInfo route : from.getRoutes()) {
            if (gateway == null && route.isDefaultRoute() && route.hasGateway()
                    && route.getGateway() instanceof Inet4Address) {
                gateway = route.getGateway().getHostAddress();
            }
        }
        JSONArray dns = new JSONArray();
        for (InetAddress server : from.getDnsServers()) {
            dns.put(server.getHostAddress());
        }
        String dhcp = dhcpServer(from, isWifi);
        ProxyInfo proxy = from.getHttpProxy();
        boolean script = proxy != null && !Uri.EMPTY.equals(proxy.getPacFileUrl());
        put(link, "interface", from.getInterfaceName());
        put(link, "address", own == null ? null : own.getAddress().getHostAddress());
        put(link, "prefix", own == null ? null : own.getPrefixLength());
        put(link, "gateway", gateway);
        put(link, "dns", dns);
        put(link, "dhcp_server", dhcp);
        put(link, "fixed_address", isWifi && own != null ? dhcp == null : null);
        put(link, "mtu", from.getMtu() > 0 ? from.getMtu() : null);
        put(link, "private_dns_name", privateDnsName(from));
        put(link, "proxy", proxy == null ? null
                : script ? proxy.getPacFileUrl().toString() : proxy.getHost() + ":" + proxy.getPort());
        return link;
    }

    /**
     * The Private DNS server that the person typed in, or null. Android tells it with the network, but after a change in the
     * settings only when the network joins again or that server answers. A name that doesn't exist never answers.
     */
    private String privateDnsName(LinkProperties link) {
        try {
            String mode = Settings.Global.getString(context.getContentResolver(), "private_dns_mode");
            String name = Settings.Global.getString(context.getContentResolver(), "private_dns_specifier");
            if (mode != null) {
                return mode.equals("hostname") && name != null && !name.isEmpty() ? name : null;
            }
        } catch (SecurityException e) {
            Log.i(TAG, "Private DNS: this phone doesn't show the setting");
        }
        return link.getPrivateDnsServerName();
    }

    /** Who gave the phone its address. Asked in two ways, so that "nobody" is never a misunderstanding. */
    @SuppressWarnings("deprecation")
    private String dhcpServer(LinkProperties link, boolean isWifi) {
        if (Build.VERSION.SDK_INT >= 30 && link.getDhcpServerAddress() != null) {
            return link.getDhcpServerAddress().getHostAddress();
        }
        int ip = isWifi && wifi.getDhcpInfo() != null ? wifi.getDhcpInfo().serverAddress : 0;
        return ip == 0 ? null : (ip & 255) + "." + (ip >> 8 & 255) + "." + (ip >> 16 & 255) + "." + (ip >>> 24);
    }

    @SuppressWarnings("deprecation") // "Apps can continue using this API", and there is nothing newer that answers at once.
    private JSONObject wifiLink() throws JSONException {
        WifiInfo info = wifi.getConnectionInfo();
        if (info == null) {
            return null;
        }
        JSONObject link = new JSONObject();
        String name = info.getSSID();
        // Real names come in quotes. Without permission it says <unknown ssid>.
        boolean known = name != null && name.length() > 2 && name.startsWith("\"") && name.endsWith("\"");
        put(link, "ssid", known ? name.substring(1, name.length() - 1) : null);
        put(link, "rssi", info.getRssi() > -127 && info.getRssi() < 0 ? info.getRssi() : null);
        put(link, "frequency", positive(info.getFrequency()));
        put(link, "link_mbps", positive(info.getLinkSpeed()));
        put(link, "rx_mbps", positive(info.getRxLinkSpeedMbps()));
        put(link, "standard", Build.VERSION.SDK_INT >= 30 ? standard(info.getWifiStandard()) : null);
        Boolean open = null;
        if (Build.VERSION.SDK_INT >= 31 && info.getCurrentSecurityType() != WifiInfo.SECURITY_TYPE_UNKNOWN) {
            int security = info.getCurrentSecurityType();
            open = security == WifiInfo.SECURITY_TYPE_OPEN || security == WifiInfo.SECURITY_TYPE_WEP;
        }
        put(link, "open", open);
        return link;
    }

    private static Integer positive(int value) {
        return value > 0 ? value : null;
    }

    private static String standard(int number) {
        return switch (number) {
            case ScanResult.WIFI_STANDARD_LEGACY -> "802.11a/b/g";
            case ScanResult.WIFI_STANDARD_11N -> "802.11n";
            case ScanResult.WIFI_STANDARD_11AC -> "802.11ac";
            case ScanResult.WIFI_STANDARD_11AX -> "802.11ax";
            case ScanResult.WIFI_STANDARD_11BE -> "802.11be";
            default -> null;
        };
    }

    /**
     * Looks for Wi-Fi networks, waits up to 6 seconds and puts them into the facts. Android allows 4 looks in 2 minutes, then
     * gives the last result. Returns "fresh" only when Android says that it has just looked, else "old" or "failed".
     */
    @SuppressWarnings("deprecation")
    private String networksAround(JSONObject facts) throws JSONException {
        AtomicBoolean fresh = new AtomicBoolean();
        CountDownLatch done = new CountDownLatch(1);
        BroadcastReceiver ready = new BroadcastReceiver() {
            @Override
            public void onReceive(Context context, Intent intent) {
                fresh.set(intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false));
                done.countDown();
            }
        };
        JSONArray found = new JSONArray();
        Long loaded = loaded();
        long start = SystemClock.elapsedRealtime();
        context.registerReceiver(ready, new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION));
        try {
            if (wifi.startScan()) {
                done.await(6, TimeUnit.SECONDS);
                // Nothing of ours loads anything yet, so this is what the other apps do.
                put(facts, "busy_mbps", busy(loaded, start));
            }
            for (ScanResult result : wifi.getScanResults()) {
                // The time is in microseconds since the phone was started.
                if (SystemClock.elapsedRealtime() - result.timestamp / 1000 < 300_000) {
                    JSONObject network = new JSONObject();
                    put(network, "ssid", result.SSID);
                    put(network, "frequency", result.frequency);
                    put(network, "rssi", result.level);
                    put(network, "capabilities", result.capabilities);
                    found.put(network);
                }
            }
        } catch (SecurityException e) {
            Log.w(TAG, "networks: not allowed");
            fresh.set(false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            context.unregisterReceiver(ready);
        }
        put(facts, "networks", found);
        return fresh.get() ? "fresh" : found.length() > 0 ? "old" : "failed";
    }

    /* ---- The permission for the Wi-Fi's name, which Android calls "location" ---- */

    private boolean allowed() {
        return context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    private boolean locationIsOn() {
        LocationManager location = context.getSystemService(LocationManager.class);
        return location != null && location.isLocationEnabled();
    }

    /** "ask" also when the permission is there but location is off: asking then opens the switch. */
    private String wifiNamePermission() {
        return allowed() ? (locationIsOn() ? "granted" : "ask") : memory.getBoolean("blocked", false) ? "blocked" : "ask";
    }

    private String askForWifiName() throws Exception {
        if (allowed()) {
            return now(w -> openFirst(w, new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS), new Intent(Settings.ACTION_SETTINGS)));
        }
        if (memory.getBoolean("blocked", false)) {
            return open("app");
        }
        return now(w -> {
            couldExplain = w.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION);
            askedAt = SystemClock.elapsedRealtime();
            w.requestPermissions(new String[] {
                    Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION}, WIFI_NAME);
            return true;
        });
    }

    /**
     * Android doesn't say whether it will ask again. It won't if it offered to explain before the question and not after it,
     * or if the answer came faster than a person can tap.
     */
    void permissionAnswered(MainActivity activity, boolean answered) {
        boolean atOnce = SystemClock.elapsedRealtime() - askedAt < 400;
        boolean blocked = answered && !allowed() && (couldExplain || atOnce)
                && !activity.shouldShowRequestPermissionRationale(Manifest.permission.ACCESS_FINE_LOCATION);
        memory.edit().putBoolean("blocked", blocked).apply();
        if (blocked && atOnce) {
            call("open", "app");
        }
        changedSoon();
    }

    /* ---- Opening other screens ---- */

    /** Settings screens. A phone may not have each of them, so there is always a next one to try. */
    private String open(String screen) throws Exception {
        if (screen.equals("address")) {
            return now(Hand::begin);
        }
        String[] actions = switch (screen) {
            case "wifi_panel" -> new String[] {Settings.Panel.ACTION_WIFI, Settings.ACTION_WIFI_SETTINGS};
            case "wifi" -> new String[] {Settings.ACTION_WIFI_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS};
            case "airplane" -> new String[] {Settings.ACTION_AIRPLANE_MODE_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS};
            case "network" -> new String[] {Settings.ACTION_WIRELESS_SETTINGS};
            case "vpn" -> new String[] {Settings.ACTION_VPN_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS};
            // Since Android 12 that panel is a system window over our own. The app would think the person is back already.
            case "mobile" -> new String[] {Build.VERSION.SDK_INT < 31 ? Settings.Panel.ACTION_INTERNET_CONNECTIVITY
                    : Settings.ACTION_DATA_ROAMING_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS};
            case "date" -> new String[] {Settings.ACTION_DATE_SETTINGS};
            case "data_usage" -> new String[] {Settings.ACTION_DATA_USAGE_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS};
            case "app" -> new String[] {Settings.ACTION_APPLICATION_DETAILS_SETTINGS};
            default -> null;
        };
        if (actions == null) {
            return null;
        }
        Intent[] choices = new Intent[actions.length + 1];
        for (int i = 0; i < actions.length; i++) {
            choices[i] = new Intent(actions[i]);
            if (screen.equals("app")) {
                choices[i].setData(Uri.fromParts("package", context.getPackageName(), null));
            }
        }
        choices[actions.length] = new Intent(Settings.ACTION_SETTINGS);
        return now(w -> openFirst(w, choices));
    }

    static boolean openFirst(MainActivity from, Intent... choices) {
        for (Intent choice : choices) {
            try {
                from.startActivity(choice);
                return true;
            } catch (ActivityNotFoundException | SecurityException e) {
                Log.i(TAG, "This phone has no " + choice.getAction());
            }
        }
        return false;
    }

    /** The router's own page, in the browser. Nothing but the address of a device in a private network. */
    private String openRouter(String address) throws Exception {
        if (!address.matches("http://\\d{1,3}(\\.\\d{1,3}){3}/?") || !isPrivate(Uri.parse(address).getHost())) {
            return null;
        }
        return now(w -> openFirst(w, new Intent(Intent.ACTION_VIEW, Uri.parse(address)).addCategory(Intent.CATEGORY_BROWSABLE)));
    }

    private static boolean isPrivate(String ip) throws UnknownHostException {
        return InetAddress.getByName(ip).isSiteLocalAddress();
    }

    private String share(String text) throws Exception {
        Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text);
        return now(w -> openFirst(w, Intent.createChooser(send, w.getString(R.string.share_title))));
    }

    /* ---- The model that the person can load ---- */

    private JSONObject strength() throws JSONException {
        ActivityManager.MemoryInfo memory = new ActivityManager.MemoryInfo();
        ActivityManager activities = context.getSystemService(ActivityManager.class);
        activities.getMemoryInfo(memory);
        File library = new File(context.getApplicationInfo().nativeLibraryDir, "liblitert-lm.so");
        JSONObject strength = new JSONObject();
        put(strength, "library", library.isFile() ? library.getPath() : null);
        put(strength, "ram_mb", memory.totalMem / 1_000_000);
        put(strength, "free_ram_mb", memory.availMem / 1_000_000);
        put(strength, "low_ram", activities.isLowRamDevice());
        put(strength, "api", Build.VERSION.SDK_INT);
        put(strength, "free_mb", context.getNoBackupFilesDir().getUsableSpace() / 1_000_000);
        return strength;
    }

    /** Once, and only while the person sees the app: Android shows the notice of the loading only with a yes. */
    private void askForNotices() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return;
        }
        String notices = Manifest.permission.POST_NOTIFICATIONS;
        if (memory.getBoolean("asked_notices", false)
                || context.checkSelfPermission(notices) == PackageManager.PERMISSION_GRANTED) {
            return;
        }
        later(w -> {
            if (w.hasWindowFocus() && !memory.getBoolean("asked_notices", false)) {
                memory.edit().putBoolean("asked_notices", true).apply();
                w.requestPermissions(new String[] {notices}, NOTICES);
            }
        });
    }

    /** The way to AiService, from the first question until leave(). */
    private static final class Link implements ServiceConnection {
        final CountDownLatch open = new CountDownLatch(1);
        volatile IBinder door;

        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            door = binder;
            open.countDown();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            door = null;
        }
    }

    private volatile Link ai;

    private synchronized Link link() {
        if (ai == null) {
            Link fresh = new Link();
            ai = fresh;
            if (!context.bindService(new Intent(context, AiService.class), fresh, Context.BIND_AUTO_CREATE)) {
                leave(fresh);
            }
        }
        return ai;
    }

    /** The engines ask one question at a time, and give up by themselves when it takes too long. */
    private String think(String job) throws InterruptedException {
        Link link = link();
        IBinder door = link != null && link.open.await(10, TimeUnit.SECONDS) ? link.door : null;
        if (door != null) {
            Parcel question = Parcel.obtain();
            Parcel answer = Parcel.obtain();
            try {
                question.writeString(job);
                if (door.transact(AiService.THINK, question, answer, 0)) {
                    return answer.readString();
                }
            } catch (RemoteException e) {
                Log.w(TAG, "The model's process has ended");
            } finally {
                question.recycle();
                answer.recycle();
            }
        }
        // Otherwise Android would start it again by itself.
        leave(link);
        return null;
    }

    /** Android then ends the service, and that ends its process. */
    private synchronized void leave(Link link) {
        if (link == null || ai != link) {
            return;
        }
        ai = null;
        link.open.countDown();
        context.unbindService(link);
    }

    /* ---- Saving the report where the person wants it ---- */

    private String save(String html) throws Exception {
        reportToSave = html;
        Intent create = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/html")
                .putExtra(Intent.EXTRA_TITLE, "network-report-" + LocalDate.now() + ".html");
        return now(w -> {
            try {
                w.startActivityForResult(create, SAVE);
                return true;
            } catch (ActivityNotFoundException e) {
                return false;
            }
        });
    }

    /** The person chose a file, or null for none. */
    void saveTo(Uri file) {
        String html = reportToSave;
        reportToSave = null;
        if (file == null) {
            return;
        }
        // The file can be in somebody's cloud folder, which takes time.
        new Thread(() -> {
            JSONObject result = new JSONObject();
            try {
                try {
                    write(file, html);
                    result.put("do", "saved").put("path", nameOf(file));
                } catch (IOException | RuntimeException e) {
                    result.put("do", "save_failed").put("why", e.getClass().getSimpleName());
                    remove(file);
                }
            } catch (JSONException e) {
                return;
            }
            if (started) {
                Engine.handle(result.toString());
            }
        }, "save").start();
    }

    private void write(Uri file, String html) throws IOException {
        if (html == null) {
            throw new IOException("Android closed the app in between");
        }
        try (OutputStream out = context.getContentResolver().openOutputStream(file, "wt")) {
            if (out == null) {
                throw new IOException("no file");
            }
            out.write(html.getBytes(StandardCharsets.UTF_8));
        }
    }

    private void remove(Uri file) {
        try {
            DocumentsContract.deleteDocument(context.getContentResolver(), file);
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "An empty file is left");
        }
    }

    /** For the message only. The file is already saved, so nothing that goes wrong here counts. */
    private String nameOf(Uri file) {
        try (Cursor row = context.getContentResolver()
                .query(file, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (row != null && row.moveToFirst() && row.getString(0) != null) {
                return row.getString(0);
            }
        } catch (RuntimeException e) {
            Log.w(TAG, "The file's name can't be read");
        }
        return "network-report.html";
    }
}
