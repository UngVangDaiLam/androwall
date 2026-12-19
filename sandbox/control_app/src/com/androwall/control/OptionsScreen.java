package com.androwall.control;

import android.widget.Switch;

/** Internal screen 4. */
public class OptionsScreen extends Screen {
    @Override
    void build() {
        page("Options");
        Switch night = new Switch(this);
        night.setId(R.id.night_mode);
        night.setText("Night mode");
        night.setOnClickListener(v -> log("tap", "night_mode"));
        box.addView(night);
        homeButton();
    }
}
