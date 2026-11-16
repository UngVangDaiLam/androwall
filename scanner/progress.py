r"""Moc tien trinh co cau truc cho giao dien "hanh trinh cua tep APK".

Worker (tien trinh con cua scanner.pipeline_runner) goi emit(); moi moc la mot dong JSON
ghi vao file ma bien moi truong DROIDGUARD_PROGRESS_FILE tro toi. Tien trinh cha doc file
do, chuyen tiep cho giao dien va gan toan bo dong thoi gian vao bao cao (result["timeline"]).

Khong co bien moi truong (chay test, chay CLI truc tiep) -> emit() khong lam gi va
KHONG BAO GIO lam hong phan tich: moi loi ghi file deu bi bo qua.

Mot moc:
    {"stage": "layer1_model", "message": "...", "ts": 1794...,   # ts = time.time()
     "node": "layer1", "step": "model", "state": "completed", "data": {"label": "Benign"}}

- stage  : ten moc (giu cac ten cu preflight_started, layer1_completed... de khong vo giao dien cu)
- node   : nut tren so do (NODES); None = moc khong gan voi nut nao
- step   : buoc con ben trong nut; None = moc cua ca nut
- state  : started | completed | failed | skipped | info
- data   : so lieu nho de hien thi (chi kieu so/chuoi/bool, toi da 16 khoa, chuoi cat 200 ky tu)
"""
import json
import os
import time

PROGRESS_ENV = "DROIDGUARD_PROGRESS_FILE"
NODES = ("file", "receive", "preflight", "layer1", "layer2", "layer3", "layer4", "layer5", "report")
STATES = ("started", "completed", "failed", "skipped", "info")
MAX_DATA_KEYS = 16
MAX_TEXT = 200
MAX_MESSAGE = 300
MAX_EVENTS = 400


def _clean_text(value, limit):
    # Bo ky tu dieu khien: chuoi co the den tu APK (ten goi, ten luat) va se vao log/giao dien.
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(value))[:limit]


def clean_data(data):
    """Chi giu so lieu vo huong, an toan de dua ra giao dien."""
    out = {}
    if not isinstance(data, dict):
        return out
    for key, value in data.items():
        if len(out) >= MAX_DATA_KEYS:
            break
        if value is None or isinstance(value, bool):
            out[_clean_text(key, 40)] = value
        elif isinstance(value, int):
            out[_clean_text(key, 40)] = value
        elif isinstance(value, float):
            if value == value and value not in (float("inf"), float("-inf")):
                out[_clean_text(key, 40)] = round(value, 4)
        elif isinstance(value, str):
            out[_clean_text(key, 40)] = _clean_text(value, MAX_TEXT)
    return out


def make_event(stage, message="", node=None, step=None, state="info", data=None, ts=None):
    """Chuan hoa mot moc. Gia tri la sai kieu duoc dua ve mac dinh thay vi nem loi."""
    return {
        "stage": _clean_text(stage, 60),
        "message": _clean_text(message, MAX_MESSAGE),
        "ts": float(ts) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else time.time(),
        "node": node if node in NODES else None,
        "step": _clean_text(step, 40) if step else None,
        "state": state if state in STATES else "info",
        "data": clean_data(data),
    }


def normalize(event):
    """Chuan hoa mot dong doc tu file tien trinh (du lieu tu tien trinh con, khong tin tuyet doi)."""
    if not isinstance(event, dict) or not event.get("stage"):
        return None
    return make_event(event.get("stage"), event.get("message", ""), event.get("node"),
                      event.get("step"), event.get("state", "info"), event.get("data"),
                      event.get("ts"))


def emit(stage, message="", node=None, step=None, state="info", **data):
    """Ghi mot moc tu tien trinh worker. Khong bao gio nem loi."""
    target = os.environ.get(PROGRESS_ENV)
    if not target:
        return
    try:
        line = json.dumps(make_event(stage, message, node, step, state, data), ensure_ascii=False)
        with open(target, "a", encoding="utf-8") as stream:
            stream.write(line + "\n")
            stream.flush()
    except (OSError, TypeError, ValueError):
        pass


class Timeline:
    """Gom cac moc cua MOT luot quet o tien trinh cha; t = giay ke tu luc bat dau luot quet."""

    def __init__(self):
        self.started = time.time()
        self.events = []
        self.dropped = 0

    def add(self, event):
        event = normalize(event)
        if event is None:
            return None
        if len(self.events) >= MAX_EVENTS:
            self.dropped += 1
            return None
        event["t"] = round(max(0.0, event["ts"] - self.started), 3)
        event["seq"] = len(self.events)
        self.events.append(event)
        return event

    def mark(self, stage, message="", node=None, step=None, state="info", **data):
        return self.add(make_event(stage, message, node, step, state, data))

    def export(self):
        return [dict(e) for e in self.events]
