/*
 * Perde - Android VPN / gizlilik uygulamasi
 * Copyright (c) 2026 Ulas Cavusoglu. Tum haklari saklidir.
 *
 * Lisans: GNU GPL-3.0 (bkz. LICENSE) veya ticari lisans (COMMERCIAL-LICENSE.md).
 * Kapalı kaynakli ticari kullanim, lisanssiz marka/dergi kullanimi veya bu
 * kodun ucuncu taraf model egitimi icin veri seti olarak kullanilmasi
 * telif hakki ihlalidir; hak sahibi yasal haklarini kullanir.
 */
package com.prt.perde;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.widget.RemoteViews;

import java.util.Locale;

/**
 * Durum widget'ı (2x2): anlık kanal (Tor / WireGuard / Kapalı),
 * çıkış ülkesi+şehri (bayrak emojisi ile), çıkış IP'si ve
 * DNSCrypt durumu. Veriler perde_prefs içindeki widget_* anahtarlarından
 * okunur; servis durum değiştikçe yazar.
 */
public class PerdeStatusWidgetProvider extends AppWidgetProvider {

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        for (int id : appWidgetIds) {
            updateWidget(context, appWidgetManager, id);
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
            int[] ids = mgr.getAppWidgetIds(new ComponentName(context, PerdeStatusWidgetProvider.class));
            for (int id : ids) {
                updateWidget(context, mgr, id);
            }
        } catch (Exception ignored) {
        }
    }

    private static String flagEmoji(String cc) {
        if (cc == null || cc.length() != 2) return "";
        String up = cc.toUpperCase(Locale.US);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 2; i++) {
            char c = up.charAt(i);
            if (c < 'A' || c > 'Z') return "";
            sb.appendCodePoint(0x1F1E6 + (c - 'A'));
        }
        return sb.toString();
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
        SharedPreferences p = context.getSharedPreferences("perde_prefs", Context.MODE_PRIVATE);
        String ch = p.getString("widget_channel", "none");
        if (ch == null) ch = "none";
        String channelLabel;
        switch (ch) {
            case "tor": channelLabel = "Tor"; break;
            case "wireguard": channelLabel = "WireGuard (VPN)"; break;
            case "plain": channelLabel = "Direkt (İzleme)"; break;
            case "blockall": channelLabel = "Trafik durduruldu"; break;
            default: channelLabel = "Kapalı"; break;
        }
        String country = p.getString("widget_exit_country", "");
        String city = p.getString("widget_exit_city", "");
        String cc = p.getString("widget_exit_cc", "");
        String ip = p.getString("widget_exit_ip", "");
        boolean dnsActive = p.getBoolean("widget_dns", false);

        String flag = flagEmoji(cc);
        String geo;
        if (country == null || country.isEmpty()) {
            geo = "";
        } else if (city != null && !city.isEmpty()) {
            geo = (flag.isEmpty() ? "" : flag + " ") + country + " · " + city;
        } else {
            geo = (flag.isEmpty() ? "" : flag + " ") + country;
        }

        float scale = widgetScale(mgr, appWidgetId);
        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_status);
        views.setTextViewText(R.id.widget_ch, channelLabel);
        views.setTextViewText(R.id.widget_geo, geo);
        views.setTextViewText(R.id.widget_ip, (ip == null || ip.isEmpty()) ? "IP: —" : "IP: " + ip);
        views.setTextViewText(R.id.widget_dns, dnsActive ? "DNSCrypt: Aktif ●" : "DNSCrypt: Kapalı ○");
        setSp(views, R.id.widget_title, 11f * scale);
        setSp(views, R.id.widget_ch, 16f * scale);
        setSp(views, R.id.widget_geo, 13f * scale);
        setSp(views, R.id.widget_ip, 12f * scale);
        setSp(views, R.id.widget_dns, 11f * scale);

        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(
                context, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        views.setOnClickPendingIntent(R.id.widget_status_root, pi);
        mgr.updateAppWidget(appWidgetId, views);
    }
}
