package com.androwall.control;

import android.widget.Button;
import android.widget.PopupMenu;

/** Launcher of the "popup" variant: the menu is a PopupWindow of this app. */
public class PopupScreen extends Screen {
    private Button menu;

    @Override
    void build() {
        page("Sort notes");
        menu = button(R.id.menu, "Sort by date", () -> {
            PopupMenu popup = new PopupMenu(this, menu);
            popup.getMenu().add("Sort by title");
            popup.getMenu().add("Sort by size");
            popup.setOnMenuItemClickListener(item -> {
                log("menu_item", item.getTitle().toString().replace(' ', '_'));
                menu.setText(item.getTitle());
                return true;
            });
            popup.show();
        });
        button(R.id.open_detail, "Latest note", () -> open(DetailScreen.class));
    }
}
