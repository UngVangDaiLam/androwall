package com.androwall.control;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Base screen. Every event goes to Logcat under TAG: ground truth for grade.py, never read by the agent. */
abstract class Screen extends Activity {
    static final String TAG = "AWControl";
    LinearLayout box;

    static void log(String event, String name) {
        Log.i(TAG, event + " " + name);
    }

    String screenName() {
        return getClass().getSimpleName();
    }

    void page(String title) {
        box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        TextView head = new TextView(this);
        head.setText(title);
        head.setTextSize(20);
        box.addView(head);
        setContentView(box);
    }

    <T extends Button> T add(T button, int id, String text, Runnable action) {
        button.setId(id);
        button.setText(text);
        button.setAllCaps(false);
        button.setOnClickListener(v -> {
            log("tap", getResources().getResourceEntryName(id));
            action.run();
        });
        box.addView(button);
        return button;
    }

    Button button(int id, String text, Runnable action) {
        return add(new Button(this), id, text, action);
    }

    void open(Class<?> screen) {
        startActivity(new Intent(this, screen));
    }

    void homeButton() {
        button(R.id.home, "Home", () -> startActivity(new Intent(this, HomeScreen.class)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP)));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        build();
    }

    abstract void build();

    @Override
    protected void onResume() {
        super.onResume();
        log("screen", screenName());
    }
}
