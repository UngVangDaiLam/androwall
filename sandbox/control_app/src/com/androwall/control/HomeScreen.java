package com.androwall.control;

import android.content.Intent;
import android.provider.Settings;

/** Internal screen 1. Launcher of the "nav" variant. */
public class HomeScreen extends Screen {
    @Override
    void build() {
        page("Notes");
        button(R.id.open_detail, "Latest note", () -> open(DetailScreen.class));
        button(R.id.open_options, "Options", () -> open(OptionsScreen.class));
        button(R.id.open_report, "Monthly report", () -> open(ReportScreen.class));
        button(R.id.open_system, "System settings", () -> startActivity(new Intent(Settings.ACTION_SETTINGS)));
    }
}
