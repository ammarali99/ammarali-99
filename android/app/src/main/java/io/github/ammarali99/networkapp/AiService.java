package io.github.ammarali99.networkapp;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;

/**
 * The model that can pick the next step of an auto fix, in a process of its own (":ai"). If Google's library crashes or
 * takes too long, only this process ends, and the app goes on. Only the app itself can reach it: see Phone.think.
 */
public final class AiService extends Service {
    /** The one thing it can do: a job as JSON goes in, the answer as JSON comes out. */
    static final int THINK = IBinder.FIRST_CALL_TRANSACTION;

    @Override
    public IBinder onBind(Intent intent) {
        return new Binder() {
            @Override
            protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                if (code != THINK || reply == null) {
                    return false;
                }
                reply.writeString(Engine.think(data.readString()));
                return true;
            }
        };
    }

    /** Nobody needs it any more. Its memory is only free for certain when the process ends. */
    @Override
    public void onDestroy() {
        Process.killProcess(Process.myPid());
    }
}
