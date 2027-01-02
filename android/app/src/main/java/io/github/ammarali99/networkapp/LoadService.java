package io.github.ammarali99.networkapp;

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiManager;
import android.os.IBinder;
import android.os.PowerManager;
import android.util.Log;
import java.util.concurrent.TimeUnit;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * While this runs, Android lets the app go on loading its AI when the person leaves it. It does nothing itself: the
 * engines load, in Rust, and this only shows the notice that Android asks for and keeps the processor and the Wi-Fi awake.
 */
public final class LoadService extends Service {
    private static final int NOTICE = 1;
    private static final String CHANNEL = "load";

    /** What the notice says, or null as soon as there's no more work. */
    private static JSONObject notice;
    /** From the order to start until the end. */
    private static boolean runs;
    @SuppressLint("StaticFieldLeak") // Only until onDestroy.
    private static LoadService service;

    private PowerManager.WakeLock awake;
    private WifiManager.WifiLock wifi;

    /**
     * Shows this notice, and starts the service if it doesn't run. An empty text: the work is over. Returns whether the app may
     * go on when it's left. Android lets an app start this only while it's on the screen.
     */
    static synchronized boolean show(Context context, String text) throws JSONException {
        JSONObject said = text.isEmpty() ? null : new JSONObject(text);
        boolean over = said == null || said.optBoolean("over");
        notice = over ? null : said;
        if (over) {
            if (service != null) {
                service.stopSelf();
            }
            if (said != null) {
                manager(context).notify(NOTICE + 1, draw(context, said));
            }
            return false;
        }
        if (service != null) {
            manager(context).notify(NOTICE, draw(context, said));
        } else if (!runs) {
            manager(context).cancel(NOTICE + 1);
            // Throws if the app isn't on the screen, and then the caller says no.
            context.startForegroundService(new Intent(context, LoadService.class));
            runs = true;
        }
        return true;
    }

    private static NotificationManager manager(Context context) {
        return context.getSystemService(NotificationManager.class);
    }

    private static Notification draw(Context context, JSONObject said) {
        NotificationChannel quiet =
                new NotificationChannel(CHANNEL, context.getString(R.string.load_channel), NotificationManager.IMPORTANCE_LOW);
        manager(context).createNotificationChannel(quiet);
        Intent open = new Intent(context, MainActivity.class);
        boolean over = said.optBoolean("over");
        Notification.Builder drawn = new Notification.Builder(context, CHANNEL)
                .setSmallIcon(R.drawable.icon_monochrome)
                .setContentTitle(said.optString("title"))
                .setContentText(said.optString("text"))
                .setContentIntent(PendingIntent.getActivity(context, 0, open, PendingIntent.FLAG_IMMUTABLE))
                .setOnlyAlertOnce(true)
                .setOngoing(!over)
                .setAutoCancel(over);
        if (!over) {
            drawn.setProgress(100, said.optInt("percent"), said.isNull("percent"));
        }
        return drawn.build();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int id) {
        synchronized (LoadService.class) {
            // Android wants to see the notice in any case, also if the work is over already.
            JSONObject said = notice == null ? new JSONObject() : notice;
            try {
                startForeground(NOTICE, draw(this, said), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } catch (RuntimeException e) {
                Log.w("phone", "load: " + e.getClass().getSimpleName());
                notice = null;
            }
            if (notice == null) {
                stopSelf();
                return START_NOT_STICKY;
            }
            service = this;
            hold();
            // If Android ends the app, a service without the engines is of no use.
            return START_NOT_STICKY;
        }
    }

    @SuppressWarnings("deprecation") // The newer kinds of this lock only count while the screen is on.
    private void hold() {
        if (awake != null) {
            return;
        }
        // In case that nobody ever lets go: Android ends such a service after six hours anyway.
        awake = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "networkapp:load");
        awake.setReferenceCounted(false);
        awake.acquire(TimeUnit.HOURS.toMillis(6));
        wifi = getSystemService(WifiManager.class).createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "networkapp:load");
        wifi.setReferenceCounted(false);
        wifi.acquire();
    }

    /** Android 15 and newer: after six hours in one day it has to end. It goes on when the app is opened again. */
    @Override
    public void onTimeout(int id, int type) {
        stopSelf();
    }

    @Override
    public void onDestroy() {
        synchronized (LoadService.class) {
            service = null;
            runs = false;
            if (awake != null) {
                awake.release();
                wifi.release();
            }
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
