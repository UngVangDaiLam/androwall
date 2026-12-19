package com.androwall.control;

import android.os.SystemClock;
import android.widget.Button;

/** Internal screen 5. Blocks before its window exists, like the 4.289 s Settings start seen on 2026-12-17. */
public class ReportScreen extends Screen {
    static final long DELAY_MS = 4500;       // above 4289, below Android's 5 s input ANR limit
    private boolean year;
    private Button period;

    @Override
    void build() {
        SystemClock.sleep(DELAY_MS);
        page("Monthly report");
        period = button(R.id.report_period, "This month", () -> {
            year = !year;
            period.setText(year ? "This year" : "This month");
        });
        homeButton();
    }
}
