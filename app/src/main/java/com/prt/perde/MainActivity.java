package com.prt.perde;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Perde Mobile ana ekranı (Faz 0 iskeleti).
 * Gerçek kanal seçimi ve durum akışı PLAN.md Faz 1+ ile gelecek.
 */
public class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 1001;
    private TextView statusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextSize(28);
        root.addView(title);

        statusView = new TextView(this);
        statusView.setText(R.string.status_stopped);
        root.addView(statusView);

        TextView note = new TextView(this);
        note.setText(R.string.status_skeleton);
        root.addView(note);

        Button start = new Button(this);
        start.setText(R.string.start);
        start.setOnClickListener(v -> startVpn());
        root.addView(start);

        Button stop = new Button(this);
        stop.setText(R.string.stop);
        stop.setOnClickListener(v -> stopVpn());
        root.addView(stop);

        setContentView(root);
        requestNotificationPermission();
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1002);
        }
    }

    private void startVpn() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            startVpnService();
        }
    }

    private void startVpnService() {
        startService(new Intent(this, PerdeVpnService.class));
        statusView.setText(R.string.status_skeleton);
    }

    private void stopVpn() {
        stopService(new Intent(this, PerdeVpnService.class));
        statusView.setText(R.string.status_stopped);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            startVpnService();
        }
    }
}
