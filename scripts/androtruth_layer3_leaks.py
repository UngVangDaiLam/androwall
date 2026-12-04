r"""Nhan DUONG cho Tang 3 tu bao cao DroidBox (Koodous) trong AndroTruth: ro ri QUAN SAT DUOC luc chay.

Tang 3 tim "nguon nhay cam + dich mang trong cung ham" (tinh). Bo nay cho nhan doc lap: khi
DroidBox chay app, goi tin gui ra mang (sendnet, luu dang hex) co chua du lieu thuoc nhom nguon
cua Tang 3 hay khong, va app co goi API doc nguon do (fingerprint) hay khong.

Chi xet DONG YEU CAU (URL) va THAN goi tin. Bo qua header: User-Agent ("... VirtualBox Build"),
Host, Cookie do thu vien HTTP tu them, khong phai du lieu app doc tu may.

Nhom (giong scanner/code_layers.py SOURCES; model/hang may/sdk KHONG phai nguon Tang 3):
  device_id  : imei, meid, deviceid, device_id, udid        (fingerprint: get_device_id, get_imei, get_meid)
  subscriber : imsi, iccid, simserial                        (fingerprint: get_subscriber_id, get_sim_serial_number)
  phone      : phone, phonenumber, msisdn, line1, mobile     (fingerprint: get_line_1_number)
  location   : lat, latitude, lng, lon, longitude
  account    : account(s), email
  contacts / sms
Nhan (moi app):
  strong       : gui ra mang tham so thuoc nhom X co gia tri, VA duoc xac nhan bang mot trong:
                   - fingerprint co API doc X;
                   - gia tri dung hinh dang cua nguon (device_id/subscriber: 14-20 chu so nhu
                     IMEI/IMSI/ICCID; phone: 8-15 chu so, co the co '+');
                   - nhom khong co API trong fingerprint (location/account/contacts/sms);
                 hoac gia tri 15 chu so (kieu IMEI) + fingerprint doc dinh danh may.
                 (Do tren 4.410 bao cao: fingerprint thuong RONG ca khi goi tin co imei=15 chu so,
                 nen thieu fingerprint khong duoc coi la bang chung phu dinh.)
  payload_only : goi tin co tham so nhom nguon nhung khong xac nhan duoc (vd device_id=32 ky tu
                 hex: thuong la ma bam/UUID app tu sinh, khong phai IMEI).
  weak         : co doc nguon (fingerprint) va co gui mang, nhung goi tin khong chua nguon do
                 (co the ma hoa/nen -> khong ket luan "khong ro ri").
  none         : co gui mang, khong doc nguon, khong thay nguon trong goi tin.
  no_network   : DroidBox khong thay goi tin gui ra.
Gioi han: DroidBox chi thay hanh vi DA CHAY trong lan phan tich; "khong thay" != "khong co".
Dung de do RECALL cap app cua Tang 3 (Tang 3 co danh dau app 'strong' khong), khong do bao dong gia.
Cot evidence chi ghi TEN tham so + hinh dang gia tri (do dai, so/chu), khong chep gia tri.

CHAY (tu thu muc goc du an; tai tung bao cao roi bo, khong luu 3,35 GB JSON):
  .\venv\Scripts\python.exe scripts\androtruth_layer3_leaks.py --remote --out dataset\androtruth_layer3_labels.csv
  .\venv\Scripts\python.exe scripts\androtruth_layer3_leaks.py D:\Malware\androtruth\AndroTruth_dynamic_analysis --out ...
Chay lai: cac sha256 da co trong --out duoc bo qua (tiep tuc khi bi ngat).
"""
import argparse
import csv
import json
import re
import sys
import threading
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO = "bhpiamnothing/AndroTruth-Dataset"
RAW_BASE = "https://raw.githubusercontent.com/%s/main/" % REPO
TREE_URL = "https://api.github.com/repos/%s/git/trees/main" % REPO
DYN_DIR = "AndroTruth_dynamic_analysis"
MAX_REPORT_BYTES = 40 * 1024 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024
FIELDS = ["sha256", "ho", "nhom_androtruth", "lop", "label", "sent_categories", "fingerprint_l3",
          "fingerprint_all", "sendnet_count", "destinations", "evidence", "apk_in_repo", "status"]

KEY_CATEGORY = {
    "imei": "device_id", "meid": "device_id", "deviceid": "device_id", "device_id": "device_id",
    "udid": "device_id",
    "imsi": "subscriber", "iccid": "subscriber", "simserial": "subscriber", "sim_serial": "subscriber",
    "simserialnumber": "subscriber",
    "phone": "phone", "phonenumber": "phone", "phone_number": "phone", "msisdn": "phone",
    "line1": "phone", "line1number": "phone", "mobile": "phone",
    "lat": "location", "latitude": "location", "lng": "location", "lon": "location", "longitude": "location",
    "account": "account", "accounts": "account", "email": "account",
    "contact": "contacts", "contacts": "contacts",
    "sms": "sms", "sms_body": "sms", "smsbody": "sms",
}
# Nhom DroidBox co ghi API doc (fingerprint); cac nhom khac chi dua vao goi tin.
FINGERPRINT_CATEGORY = (("device_id", "device_id"), ("imei", "device_id"), ("meid", "device_id"),
                        ("subscriber_id", "subscriber"), ("sim_serial", "subscriber"),
                        ("line_1_number", "phone"), ("line1_number", "phone"))
NEEDS_FINGERPRINT = {"device_id", "subscriber", "phone"}
EMPTY_VALUES = {"", "null", "none", "nil", "unknown", "undefined", "0", "-1", "false", "true", "n/a", "na"}

_KEYS = "|".join(sorted((re.escape(k) for k in KEY_CATEGORY), key=len, reverse=True))
PARAM_RE = re.compile(r'(?:^|[?&;,{\s"\'])["\']?(%s)["\']?\s*[=:]\s*["\']?([^&\s"\',}\]]{1,200})' % _KEYS,
                      re.IGNORECASE)
IMEI_RE = re.compile(r"(?<!\d)\d{15}(?!\d)")
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ")


def decode_payload(data):
    """sendnet.data (hex) -> bytes; khong phai hex thi dung nguyen chuoi. Gioi han 64 KB."""
    text = str(data or "")[:2 * MAX_PAYLOAD_BYTES]
    try:
        return bytes.fromhex(text)
    except ValueError:
        return text.encode("latin-1", "replace")[:MAX_PAYLOAD_BYTES]


def visible_parts(raw):
    """Phan do app quyet dinh: URL cua dong yeu cau + than. HTTP -> bo header; khong HTTP -> ca goi."""
    if raw.startswith(HTTP_METHODS):
        head, _, body = raw.partition(b"\r\n\r\n")
        request_line = head.split(b"\r\n", 1)[0]
        parts = request_line.split(b" ")
        url = parts[1] if len(parts) >= 2 else b""
        texts = [url.decode("latin-1"), body.decode("latin-1")]
    else:
        texts = [raw.decode("latin-1")]
    out = []
    for t in texts:
        try:
            out.append(urllib.parse.unquote_plus(t))
        except Exception:
            out.append(t)
    return out


ID_SHAPE = {"device_id": re.compile(r"\d{14,20}"), "subscriber": re.compile(r"\d{14,20}"),
            "phone": re.compile(r"\+?\d{8,15}")}


def id_shaped(category, value):
    pattern = ID_SHAPE.get(category)
    return bool(pattern and pattern.fullmatch(value.strip()))


def shape(value):
    kind = "so" if value.isdigit() else "chu_so" if any(c.isdigit() for c in value) else "chu"
    return "%s(%d)" % (kind, len(value))


def payload_categories(sendnet, shaped=None):
    """{category: [evidence]} tu cac goi gui ra; ca bang chung gia tri 15 chu so (kieu IMEI).
    shaped (set, tuy chon) duoc them cac nhom co gia tri dung hinh dang nguon (xem ID_SHAPE)."""
    found, imei_like = {}, []
    shaped = set() if shaped is None else shaped
    for item in sendnet or []:
        if not isinstance(item, dict):
            continue
        dest = "%s:%s" % (item.get("desthost", "?"), item.get("destport", "?"))
        for text in visible_parts(decode_payload(item.get("data"))):
            for m in PARAM_RE.finditer(text):
                key, value = m.group(1).lower(), m.group(2)
                if value.strip().lower() in EMPTY_VALUES:
                    continue
                cat = KEY_CATEGORY[key]
                if id_shaped(cat, value):
                    shaped.add(cat)
                ev = "%s=%s@%s" % (key, shape(value), dest)
                if ev not in found.setdefault(cat, []):
                    found[cat].append(ev)
            for m in IMEI_RE.finditer(text):
                imei_like.append("15so@%s" % dest)
    return found, sorted(set(imei_like))


def fingerprint_categories(fingerprint):
    cats = set()
    for name in fingerprint or []:
        low = str(name).lower()
        for needle, cat in FINGERPRINT_CATEGORY:
            if needle in low:
                cats.add(cat)
    return cats


def label_report(report):
    """Mot dong nhan cho mot bao cao AndroTruth (dict). None neu khong co DroidBox / sha256."""
    if not isinstance(report, dict):
        return None
    box = ((report.get("dynamic_analysis") or {}).get("droidbox"))
    sha = str(((report.get("apk_info") or {}).get("sha256")) or "").lower()
    if not isinstance(box, dict) or len(sha) != 64:
        return None
    sendnet = box.get("sendnet") if isinstance(box.get("sendnet"), list) else []
    fingerprint = [str(x)[:80] for x in (box.get("fingerprint") or []) if isinstance(x, (str, int))]
    fp_cats = fingerprint_categories(fingerprint)
    shaped = set()
    sent, imei_like = payload_categories(sendnet, shaped)
    confirmed = {c for c in sent if c not in NEEDS_FINGERPRINT or c in fp_cats or c in shaped}
    if imei_like and "device_id" in fp_cats:
        confirmed.add("device_id")
    if not sendnet:
        label = "no_network"
    elif confirmed:
        label = "strong"
    elif sent:
        label = "payload_only"
    elif fp_cats:
        label = "weak"
    else:
        label = "none"
    evidence = [ev for c in sorted(sent) for ev in sent[c][:2]]
    if imei_like and "device_id" in fp_cats:
        evidence += imei_like[:2]
    dests = Counter("%s:%s" % (i.get("desthost", "?"), i.get("destport", "?")) for i in sendnet if isinstance(i, dict))
    return {"sha256": sha, "label": label,
            "sent_categories": ";".join(sorted(confirmed if label == "strong" else sent)),
            "fingerprint_l3": ";".join(sorted(fp_cats)),
            "fingerprint_all": ";".join(sorted(set(fingerprint))[:12]),
            "sendnet_count": len(sendnet),
            "destinations": ";".join(d for d, _ in dests.most_common(3)),
            "evidence": " ".join(evidence[:6])[:500], "status": "ok"}


# ---------------------------------------------------------------- nguon bao cao
def _get(url, opener, limit, tries=3):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "AndroWall-Research/1.0",
                                               "Accept": "application/vnd.github+json"})
    for attempt in range(tries):
        try:
            with opener(req, timeout=120) as r:
                body = r.read(limit + 1)
            if len(body) > limit:
                raise ValueError("qua lon")
            return body
        except ValueError:
            raise
        except Exception:
            if attempt == tries - 1:
                raise
            time.sleep(2 * (attempt + 1))


def remote_listing(opener):
    root = json.loads(_get(TREE_URL, opener, 5 * 1024 * 1024))
    sub = {e.get("path"): e for e in root.get("tree", [])}
    out = {}
    for d in (DYN_DIR, "apks"):
        if d in sub and sub[d].get("type") == "tree":
            listing = json.loads(_get(TREE_URL.rsplit("/", 1)[0] + "/" + sub[d]["sha"], opener, 30 * 1024 * 1024))
            out[d] = [e["path"] for e in listing.get("tree", []) if e.get("type") == "blob"]
    return out


def done_hashes(out_path):
    p = Path(out_path)
    if not p.exists():
        return set()
    with p.open(encoding="utf-8-sig", newline="") as f:
        return {r["sha256"] for r in csv.DictReader(f) if r.get("status") == "ok"}


class Writer:
    def __init__(self, path):
        self.path, self.lock = Path(path), threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = not self.path.exists() or self.path.stat().st_size == 0
        self.f = self.path.open("a", newline="", encoding="utf-8-sig" if new else "utf-8")
        self.w = csv.DictWriter(self.f, fieldnames=FIELDS, extrasaction="ignore")
        if new:
            self.w.writeheader()

    def write(self, row):
        with self.lock:
            self.w.writerow(row)
            self.f.flush()

    def close(self):
        self.f.close()


def run(items, load, meta, apk_hashes, out_path, workers=8, progress=100):
    """items: ten tep <sha>.json; load(name) -> dict bao cao. Ghi tung dong, tra Counter nhan."""
    done = done_hashes(out_path)
    todo = [n for n in items if n[:-5].lower() not in done]
    writer, stats = Writer(out_path), Counter()

    def one(name):
        try:
            row = label_report(load(name))
            if row is None:
                row = {"sha256": name[:-5].lower(), "label": "", "status": "no_droidbox"}
        except Exception as exc:
            row = {"sha256": name[:-5].lower(), "label": "", "status": "error:%s" % type(exc).__name__}
        m = meta.get(row["sha256"], {})
        row.update(ho=m.get("ho", ""), nhom_androtruth=m.get("nhom_androtruth", ""), lop=m.get("lop", ""),
                   apk_in_repo=int(row["sha256"] in apk_hashes))
        return row
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(one, n) for n in todo]
            for i, fut in enumerate(as_completed(futures), 1):
                row = fut.result()
                writer.write(row)
                stats[row["label"] or row["status"]] += 1
                if progress and i % progress == 0:
                    print("  %d/%d %s" % (i, len(todo), dict(stats)), flush=True)
    finally:
        writer.close()
    return stats, len(items) - len(todo)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="?", help="thu muc AndroTruth_dynamic_analysis da tai")
    ap.add_argument("--remote", action="store_true", help="doc tung bao cao tu GitHub, khong luu JSON")
    ap.add_argument("--csv", help="AndroTruth.csv da tai (mac dinh tai tu GitHub)")
    ap.add_argument("--out", default=str(Path("dataset") / "androtruth_layer3_labels.csv"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0, help="chi xu ly N bao cao dau (thu nghiem)")
    a = ap.parse_args(argv)
    if bool(a.folder) == bool(a.remote):
        ap.error("can dung mot trong hai: <folder> hoac --remote")
    import urllib.request
    opener = urllib.request.urlopen
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.fetch_androtruth import load_androtruth
    meta = {r["sha256"]: r for r in load_androtruth(a.csv)}
    if a.remote:
        listing = remote_listing(opener)
        items = sorted(n for n in listing.get(DYN_DIR, []) if n.endswith(".json"))
        apk_hashes = {n[:-4].lower() for n in listing.get("apks", []) if n.lower().endswith(".apk")}

        def load(name):
            return json.loads(_get(RAW_BASE + DYN_DIR + "/" + name, opener, MAX_REPORT_BYTES).decode("utf-8"))
    else:
        folder = Path(a.folder)
        items = sorted(p.name for p in folder.glob("*.json"))
        apk_hashes = set()

        def load(name):
            p = folder / name
            if p.stat().st_size > MAX_REPORT_BYTES:
                raise ValueError("qua lon")
            return json.loads(p.read_text(encoding="utf-8"))
    if a.limit:
        items = items[:a.limit]
    print("Bao cao: %d; APK trong kho: %d; ra: %s" % (len(items), len(apk_hashes), a.out), flush=True)
    stats, skipped = run(items, load, meta, apk_hashes, a.out, a.workers)
    print("Xong. Bo qua (da co): %d. Moi: %s" % (skipped, dict(stats)))


if __name__ == "__main__":
    sys.exit(main())
