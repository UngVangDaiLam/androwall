"""Bo nho ket qua phan tich TINH theo SHA256 cua APK (trong RAM, gioi han so muc, LRU).

Cung mot APK quet lai -> tra ngay ket qua cu thay vi phan tich lai.
Ket qua chi duoc dung lai khi "dau van tay" cua model / nguong / luat KHONG doi:
dau van tay tinh tu kich thuoc + thoi diem sua cua cac tep trong models/ va scanner/rules/
cung cac module quet chinh. Doi model hoac luat -> moi muc cu tu het hieu luc.

Chi luu luot thanh cong va day du (khong luu luot loi / phan tich bi cat).
Moi lan get/put deu sao chep sau (deepcopy) de nguoi goi sua ket qua khong lam hong bo nho.
"""
import copy
import glob
import hashlib
import os
import threading
from collections import OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_FINGERPRINT_GLOBS = (
    os.path.join("models", "*.pkl"),
    os.path.join("models", "*.json"),
    os.path.join("scanner", "rules", "*"),
    os.path.join("scanner", "*.py"),
)


def default_fingerprint(root=ROOT):
    """Bam (duong dan, kich thuoc, mtime) cua model, nguong, luat va code quet."""
    h = hashlib.sha256()
    for pattern in _FINGERPRINT_GLOBS:
        for p in sorted(glob.glob(os.path.join(root, pattern))):
            try:
                st = os.stat(p)
            except OSError:
                continue
            h.update(("%s|%d|%d\n" % (os.path.relpath(p, root), st.st_size, st.st_mtime_ns)).encode("utf-8"))
    return h.hexdigest()


def cacheable(result):
    """Chi luu ket qua thanh cong va day du."""
    return (isinstance(result, dict) and bool(result.get("success"))
            and not result.get("analysis_incomplete"))


class ScanCache:
    def __init__(self, max_items=64, fingerprint_fn=default_fingerprint):
        self.max_items = max(0, int(max_items))
        self._fingerprint_fn = fingerprint_fn
        self._items = OrderedDict()     # sha -> (fingerprint, result)
        self._lock = threading.Lock()

    @staticmethod
    def _key(sha256):
        return str(sha256 or "").strip().lower()

    def get(self, sha256):
        key = self._key(sha256)
        if not key or self.max_items == 0:
            return None
        fp = self._fingerprint_fn()
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return None
            if item[0] != fp:            # model / luat da doi -> bo muc cu
                del self._items[key]
                return None
            self._items.move_to_end(key)
            return copy.deepcopy(item[1])

    def put(self, sha256, result):
        key = self._key(sha256)
        if not key or self.max_items == 0 or not cacheable(result):
            return False
        fp = self._fingerprint_fn()
        stored = copy.deepcopy(result)
        with self._lock:
            self._items[key] = (fp, stored)
            self._items.move_to_end(key)
            while len(self._items) > self.max_items:
                self._items.popitem(last=False)
        return True

    def __len__(self):
        with self._lock:
            return len(self._items)
