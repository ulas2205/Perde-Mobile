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
        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_traffic);
        views.setTextViewText(R.id.widget_traffic_text, body);
        views.setTextViewText(R.id.widget_traffic_totals, totals);
        Intent open = new Intent(context, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(
                context, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        views.setOnClickPendingIntent(R.id.widget_traffic_root, pi);
        mgr.updateAppWidget(appWidgetId, views);
    }
}
