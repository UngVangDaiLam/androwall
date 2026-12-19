package com.androwall.control;

import android.widget.CheckBox;

/** Internal screen 2: a toggle, a button without any visible effect, and a deeper screen. */
public class DetailScreen extends Screen {
    @Override
    void build() {
        page("Latest note");
        add(new CheckBox(this), R.id.favourite, "Favourite", () -> { });
        button(R.id.refresh, "Refresh", () -> { });
        button(R.id.open_related, "Related notes", () -> open(RelatedScreen.class));
        homeButton();
    }
}
