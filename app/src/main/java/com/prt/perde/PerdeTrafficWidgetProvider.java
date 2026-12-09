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

/**
 * Canlı bağlantı widget'ı (2x2): son gelen/giden bağlantıları ve
 * toplam trafiği gösterir. Veriler servis tarafından perde_prefs'e
 * yazılır (widget_lines / widget_down / widget_up), widget okur.
 * Dokununca uygulama açılır.
 */
public class PerdeTrafficWidgetProvider extends AppWidgetProvider {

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
            int[] ids = mgr.getAppWidgetIds(new ComponentName(context, PerdeTrafficWidgetProvider.class));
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
        SharedPreferences p = context.getSharedPreferences("perde_prefs", Context.MODE_PRIVATE);
        String ch = p.getString("widget_channel", "none");
        String body;
        String totals = "";
        if ("none".equals(ch)) {
            body = "Perde kapalı";
        } else {
            String lines = p.getString("widget_lines", "");
            body = (lines == null || lines.isEmpty()) ? "Bağlantı bekleniyor…" : lines;
            String down = p.getString("widget_down", "");
            String up = p.getString("widget_up", "");
            if (down != null && !down.isEmpty()) {
                totals = "↓" + down + "   ↑" + up;
            }
        }
        float scale = widgetScale(mgr, appWidgetId);
        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_traffic);
        views.setTextViewText(R.id.widget_traffic_text, body);
        views.setTextViewText(R.id.widget_traffic_totals, totals);
        setSp(views, R.id.widget_traffic_title, 12f * scale);
        setSp(views, R.id.widget_traffic_text, 11f * scale);
        setSp(views, R.id.widget_traffic_totals, 11f * scale);
        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(
                context, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        views.setOnClickPendingIntent(R.id.widget_traffic_root, pi);
        mgr.updateAppWidget(appWidgetId, views);
    }
}
