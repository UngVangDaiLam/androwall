r"""YARA dong: tim tep ma app ghi ra trong luc chay, keo ve VM 101 va quet bang bo luat Tang 2.

Mau doc hay tai/giai ma payload (DEX, APK, JAR, .so) roi nap bang DexClassLoader: luc phan tich
tinh payload chua ton tai hoac bi ma hoa, nen Tang 2 khong thay. Day la cho Tang 4 bo sung.

Quy trinh: snapshot() truoc khi chay -> chay mau -> snapshot() sau -> candidates() (tep moi/doi
+ duong dan ma hook DexClassLoader bao) -> collect() keo ve thu muc rieng, kiem magic, SHA256,
quet YARA (ca cac DEX ben trong ZIP/APK/JAR). KHONG bao gio thuc thi tep.
Can adb root (VM 113 da co).
"""
import hashlib
import io
import os
import re
import tempfile
import time
import zipfile
from pathlib import Path

WATCH_DIRS = ("/data/data/{pkg}", "/sdcard/Android/data/{pkg}", "/sdcard/Download", "/data/local/tmp")
# Tep cua chinh cong cu phan tich (frida-server tha helper .so vao day moi lan chay): khong phai tep cua app.
IGNORE_PREFIXES = ("/data/local/tmp/re.frida.server/", "/data/local/tmp/frida-server")
MAX_FILE = 20 * 1024 * 1024
MAX_FILES = 30
MAX_INNER = 64 * 1024 * 1024
LINE_RE = re.compile(r"^(\d+) (\d+) (/.+)$")
# ':' bi loai khoi ten tep, nen dexPath dang "a.dex:b.jar" (DexClassLoader/PathClassLoader) tach thanh 2 duong dan.
PATH_RE = re.compile(r"(/(?:data|sdcard|storage|mnt)/[^\s'\"<>|;:,]{1,300})")


def ignored(path):
    return path.startswith(IGNORE_PREFIXES)


def snapshot(driver, package):
    files = {}
    for d in WATCH_DIRS:
        d = d.format(pkg=package)
        # "|| true": thu muc chua ton tai -> find thoat ma 1 -> adb shell bao loi; o day chi la "khong co tep".
        out = driver.shell("sh", "-c", 'find "$1" -type f -exec stat -c "%s %Y %n" {} + 2>/dev/null || true', "sh", d)
        for line in out.splitlines():
            m = LINE_RE.match(line.strip())
            if m:
                files[m.group(3)] = (int(m.group(1)), int(m.group(2)))
    return files


def candidates(before, after, events=()):
    out = {}
    for path, meta in after.items():
        if before.get(path) != meta and not ignored(path):
            out[path] = {"path": path, "size": meta[0], "source": "new_or_changed"}
    for e in events or ():
        if not isinstance(e, dict) or e.get("capability") not in ("dynamic_code_loading", "dropped_code_payload"):
            continue
        for path in PATH_RE.findall(str(e.get("detail", ""))):
            if not ignored(path):
                out.setdefault(path, {"path": path, "size": after.get(path, (None,))[0], "source": "hook"})
    # uu tien tep tu hook, roi tep nho truoc
    return sorted(out.values(), key=lambda c: (c["source"] != "hook", c["size"] or 0))[:MAX_FILES]


def kind_of(head):
    if head.startswith(b"dex\n"):
        return "dex"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x7fELF"):
        return "elf"
    return None


def compile_rules(rule_file):
    import yara
    return yara.compile(source=Path(rule_file).read_text(encoding="utf-8"), includes=False)


def scan_bytes(rules, data):
    hits, kind = set(), kind_of(data[:4])
    if kind in ("dex", "elf"):
        hits |= {m.rule for m in rules.match(data=data, timeout=10)}
    elif kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for info in z.infolist()[:2000]:
                    if info.filename.endswith((".dex", ".so")) and info.file_size <= MAX_INNER:
                        hits |= {m.rule for m in rules.match(data=z.read(info), timeout=10)}
        except (zipfile.BadZipFile, RuntimeError, OSError):
            pass
    return kind, sorted(hits)


def collect(driver, cands, rule_file, workdir=None, budget_s=None, clock=time.monotonic):
    """budget_s: tong thoi gian cho phep; het gio thi cac tep con lai ghi status="time_budget"."""
    try:
        rules, yara_status = compile_rules(rule_file), "completed"
    except Exception as exc:
        rules, yara_status = None, "unavailable: %s" % type(exc).__name__
    results = []
    start = clock()
    with tempfile.TemporaryDirectory(dir=workdir) as tmp:
        for i, c in enumerate(cands):
            item = dict(c)
            if budget_s is not None and clock() - start >= budget_s:
                item.update(status="time_budget")
                results.append(item)
                continue
            if c.get("size") and c["size"] > MAX_FILE:
                item.update(status="too_large")
                results.append(item)
                continue
            local = os.path.join(tmp, "f%03d.bin" % i)   # ten do minh dat, khong dung ten tu app
            try:
                driver.pull(c["path"], local)
                data = Path(local).read_bytes()[:MAX_FILE + 1]
                if len(data) > MAX_FILE:
                    item.update(status="too_large")
                else:
                    kind, hits = scan_bytes(rules, data) if rules else (kind_of(data[:4]), [])
                    item.update(status="scanned", kind=kind, sha256=hashlib.sha256(data).hexdigest(),
                                size=len(data), yara=hits)
            except Exception as exc:
                item.update(status="error", error=type(exc).__name__)
            finally:
                if os.path.exists(local):
                    os.remove(local)
            results.append(item)
    executable = [r for r in results if r.get("kind")]
    return {"yara_status": yara_status, "dropped_files": executable,
            "files_checked": len(results), "skipped": [r for r in results if r.get("status") != "scanned"][:10]}
