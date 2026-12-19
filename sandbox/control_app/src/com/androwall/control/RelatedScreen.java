package com.androwall.control;

import android.widget.Button;

/** Internal screen 3, two levels below Home. */
public class RelatedScreen extends Screen {
    private boolean open;
    private Button expand;

    @Override
    void build() {
        page("Related notes");
        expand = button(R.id.expand, "Show more", () -> {
            open = !open;
            expand.setText(open ? "Show less" : "Show more");
        });
        homeButton();
    }
}
