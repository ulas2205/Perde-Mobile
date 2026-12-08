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


    @Override
    public void onAppWidgetOptionsChanged(Context context, AppWidgetManager appWidgetManager,
                                          int appWidgetId, android.os.Bundle newOptions) {
        updateWidget(context, appWidgetManager, appWidgetId);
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


    /** Widget boyutuna göre yazı ölçeği: küçük 0.85 / orta 1.0 / büyük 1.3 */
    private static float widgetScale(AppWidgetManager mgr, int appWidgetId) {
        try {
            android.os.Bundle o = mgr.getAppWidgetOptions(appWidgetId);
            int w = o.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 180);
            int h = o.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 130);
            if (w >= 260 || h >= 200) return 1.3f;
            if (w >= 210 || h >= 160) return 1.15f;
            if (w < 180 || h < 110) return 0.85f;
            return 1.0f;
        } catch (Exception e) {
            return 1.0f;
        }
    }

    private static void setSp(RemoteViews views, int viewId, float sp) {
        views.setTextViewTextSize(viewId, android.util.TypedValue.COMPLEX_UNIT_SP, sp);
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
        float scale = widgetScale(mgr, appWidgetId);
        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_perde);
        views.setTextViewText(R.id.widget_status, label);
        setSp(views, R.id.widget_title, 15f * scale);
        setSp(views, R.id.widget_status, 11f * scale);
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
                                java.util.Set<String> wgExc;
                                if (prefs.getBoolean("icons_migrated_v2", false)) {
                                    wgExc = new java.util.HashSet<>();
                                    java.util.Set<String> vpnOn = prefs.getStringSet("app_vpn_on", new java.util.HashSet<>());
                                    android.content.pm.PackageManager pm = context.getPackageManager();
                                    for (android.content.pm.ApplicationInfo ai : pm.getInstalledApplications(0)) {
                                        if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                                        if (ai.packageName.equals(context.getPackageName())) continue;
                                        if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                                        if (!vpnOn.contains(ai.packageName)) wgExc.add(ai.packageName);
                                    }
                                } else {
                                    wgExc = new java.util.HashSet<>(prefs.getStringSet("app_vpn_off", new java.util.HashSet<>()));
                                    wgExc.addAll(prefs.getStringSet("excluded_apps", new java.util.HashSet<>()));
                                }
                                WireGuardChannel.start(context, path, "perde_wg", wgExc);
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
