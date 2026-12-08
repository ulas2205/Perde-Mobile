package com.prt.perde;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.widget.RemoteViews;

import java.io.File;

/**
 * Ana ekran kısayolu (1x1): tek dokunma kanal aç/kapat.
 * Durum perde_prefs içindeki "widget_channel" tercihinden okunur
 * (servis ve aktivite durum değiştikçe yazar).
 */
public class PerdeWidgetProvider extends AppWidgetProvider {

    public static final String ACTION_TOGGLE = "com.prt.perde.WIDGET_TOGGLE";

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        for (int id : appWidgetIds) {
            updateWidget(context, appWidgetManager, id);
        }
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        super.onReceive(context, intent);
        if (ACTION_TOGGLE.equals(intent.getAction())) {
            toggle(context);
        }
    }

    public static void updateAll(Context context) {
        try {
            AppWidgetManager mgr = AppWidgetManager.getInstance(context);
            int[] ids = mgr.getAppWidgetIds(new ComponentName(context, PerdeWidgetProvider.class));
            for (int id : ids) {
                updateWidget(context, mgr, id);
            }
        } catch (Exception ignored) {
        }
    }

    private static void updateWidget(Context context, AppWidgetManager mgr, int appWidgetId) {
        String ch = channelOf(context);
        String label;
        switch (ch) {
            case "tor": label = "Tor açık"; break;
            case "wireguard": label = "WireGuard açık"; break;
            case "plain": label = "Tünel açık"; break;
            case "blockall": label = "Trafik durdu"; break;
            default: label = "Kapalı"; break;
        }
        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_perde);
        views.setTextViewText(R.id.widget_status, label);
        Intent toggle = new Intent(context, PerdeWidgetProvider.class);
        toggle.setAction(ACTION_TOGGLE);
        PendingIntent pi = PendingIntent.getBroadcast(
                context, 0, toggle, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        views.setOnClickPendingIntent(R.id.widget_root, pi);
        mgr.updateAppWidget(appWidgetId, views);
    }

    private static String channelOf(Context context) {
        try {
            String ch = context.getSharedPreferences("perde_prefs", Context.MODE_PRIVATE)
                    .getString("widget_channel", "none");
            return ch != null ? ch : "none";
        } catch (Exception e) {
            return "none";
        }
    }

    private static void toggle(Context context) {
        try {
            SharedPreferences prefs = context.getSharedPreferences("perde_prefs", Context.MODE_PRIVATE);
            String ch = channelOf(context);
            if (!"none".equals(ch)) {
                // Kapat: WireGuard + servisi durdur
                try {
                    WireGuardChannel.stop(context);
                } catch (Exception ignored) {
                }
                Intent stop = new Intent(context, PerdeVpnService.class);
                stop.setAction("com.prt.perde.STOP_ALL");
                context.startService(stop);
                prefs.edit().putString("widget_channel", "none").apply();
            } else {
                if (VpnService.prepare(context) != null) {
                    Intent open = new Intent(context, MainActivity.class);
                    open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    context.startActivity(open);
                    return;
                }
                String last = prefs.getString("last_channel", "tor");
                if ("wireguard".equals(last)) {
                    String path = prefs.getString("wg_profile_path", null);
                    if (path != null && new File(path).exists()) {
                        new Thread(() -> {
                            try {
                                WireGuardChannel.start(context, path, "perde_wg");
                            } catch (Exception ignored) {
                            }
                        }).start();
                    } else {
                        Intent open = new Intent(context, MainActivity.class);
                        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        context.startActivity(open);
                        return;
                    }
                } else if ("plain".equals(last)) {
                    context.startService(new Intent(context, PerdeVpnService.class));
                } else {
                    Intent torIntent = new Intent(context, PerdeVpnService.class);
                    torIntent.setAction("com.prt.perde.START_TOR");
                    context.startService(torIntent);
                }
            }
        } catch (Exception ignored) {
        }
        updateAll(context);
    }
}
