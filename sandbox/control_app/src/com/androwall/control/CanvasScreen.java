package com.androwall.control;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.MotionEvent;
import android.view.View;

/**
 * Launcher of the "canvas" variant: drawn by hand like a game, so the UI tree has no interactive
 * node. Any TOUCHES touches open DetailScreen, which only blind input (Monkey) can reach.
 */
public class CanvasScreen extends Screen {
    static final int TOUCHES = 3;

    @Override
    void build() {
        setContentView(new Board(this));
    }

    final class Board extends View {
        private final Paint paint = new Paint();
        private int touches;

        Board(Context context) {
            super(context);
            paint.setColor(Color.rgb(40, 90, 160));
        }

        @Override
        protected void onDraw(Canvas canvas) {
            canvas.drawCircle(getWidth() / 2f, getHeight() / 2f, 60 + 30 * touches, paint);
        }

        @Override
        public boolean onTouchEvent(MotionEvent event) {
            if (event.getAction() == MotionEvent.ACTION_DOWN) {
                touches++;
                log("touch", "canvas");
                invalidate();
                if (touches == TOUCHES) {
                    open(DetailScreen.class);
                }
            }
            return true;
        }
    }
}
