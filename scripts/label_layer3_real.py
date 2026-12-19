"""Gán nhãn chuẩn cho Tầng 3 (API nhạy cảm đồng xuất hiện với API mạng) trên APK THẬT, độc lập với bộ quét.

Đọc ZIP và DEX bằng mã tự viết (giải mã trực tiếp luồng lệnh Dalvik): KHÔNG import scanner/ hay Androguard,
KHÔNG cài/chạy APK, không dùng mạng. Sinh nhãn TRƯỚC khi chạy Tầng 3, không ghi đè nhãn đã chốt.

python -I scripts/label_layer3_real.py <thư mục APK> --output reports/layer3_real/labels.json

Nhãn chỉ nói "có đồng xuất hiện", KHÔNG chứng minh dữ liệu thật sự bị gửi đi (không theo dõi thanh ghi).
Định nghĩa (True = Có, False = Không, None = DEX hỏng/không đọc được):
- same_method     : có hàm gọi cả API nguồn nhạy cảm lẫn API đích mạng (hoặc ContentResolver.query/openInputStream
                    cùng const-string URI nhạy cảm trong hàm đó).
- call_chain      : hàm A gọi TRỰC TIẾP hàm B trong app (1 bước), A có nguồn và B có đích mạng nhận tham số;
                    hoặc A có đích mạng và B có nguồn trả về giá trị; hoặc hàm C không có nguồn/đích gọi cả hai
                    (nguồn trả giá trị, đích nhận tham số). Hàm đã có cả nguồn và đích không tính vào đây.
- layer3_positive : same_method hoặc call_chain.
Mỗi nhãn tính hai mức: *_app (lớp chứa hàm KHÔNG thuộc tiền tố thư viện) và *_any (kể cả thư viện).
Giới hạn: không đọc AndroidManifest nên không phân biệt "app" với "gói lạ"; nguồn URI chỉ nhận const-string
(không nhận trường CONTENT_URI); lời gọi interface/ảo không được truy ngược.
"""
import argparse
import csv
import hashlib
import json
import os
import re
import struct
import sys
import zipfile
from pathlib import Path

DEX_MAGIC = b"dex\n"
MAX_MEMBER = 64 * 1024 * 1024
LIBRARY_PREFIXES = (
    "Landroid/", "Landroidx/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Ljavax/", "Lcom/google/", "Lcom/facebook/",
    "Lcom/unity3d/", "Lokhttp3/", "Lokio/", "Lretrofit2/", "Lorg/apache/", "Lio/reactivex/", "Lcom/squareup/",
    "Lcom/bumptech/", "Lcom/airbnb/", "Lorg/chromium/", "Lio/flutter/", "Lcom/tencent/", "Lcom/alibaba/",
    "Lorg/jetbrains/",
)
TEL = "Landroid/telephony/TelephonyManager;"
SOURCES = {
    ("Landroid/telephony/SmsMessage;", "getMessageBody"): "SMS",
    ("Landroid/telephony/SmsMessage;", "getDisplayMessageBody"): "SMS",
    (TEL, "getDeviceId"): "Định danh thiết bị", (TEL, "getImei"): "Định danh thiết bị",
    (TEL, "getMeid"): "Định danh thiết bị", (TEL, "getSubscriberId"): "Định danh thuê bao",
    (TEL, "getSimSerialNumber"): "Định danh thuê bao", (TEL, "getLine1Number"): "Số điện thoại",
    ("Landroid/location/Location;", "getLatitude"): "Vị trí",
    ("Landroid/location/Location;", "getLongitude"): "Vị trí",
    ("Landroid/location/LocationManager;", "getLastKnownLocation"): "Vị trí",
    ("Landroid/location/LocationManager;", "requestLocationUpdates"): "Vị trí",
    ("Landroid/telephony/gsm/GsmCellLocation;", "getLac"): "Vị trí",
    ("Landroid/telephony/gsm/GsmCellLocation;", "getCid"): "Vị trí",
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;", "getLastLocation"): "Vị trí",
    ("Lcom/google/android/gms/location/FusedLocationProviderClient;", "getCurrentLocation"): "Vị trí",
    ("Landroid/hardware/Camera;", "takePicture"): "Camera",
    ("Landroid/hardware/camera2/CameraCaptureSession;", "capture"): "Camera",
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): "Clipboard",
    ("Landroid/accounts/AccountManager;", "getAccounts"): "Tài khoản",
    ("Landroid/accounts/AccountManager;", "getAccountsByType"): "Tài khoản",
    ("Landroid/media/AudioRecord;", "read"): "Âm thanh",
    ("Landroid/media/MediaRecorder;", "start"): "Âm thanh/hình ảnh",
    ("Landroid/service/notification/StatusBarNotification;", "getNotification"): "Thông báo",
}
SINKS = {
    ("Ljava/net/URLConnection;", "getOutputStream"), ("Ljava/net/HttpURLConnection;", "getOutputStream"),
    ("Ljavax/net/ssl/HttpsURLConnection;", "getOutputStream"), ("Ljava/net/Socket;", "getOutputStream"),
    ("Ljava/net/DatagramSocket;", "send"),
    ("Lokhttp3/Call;", "execute"), ("Lokhttp3/Call;", "enqueue"),
    ("Lokhttp3/RealCall;", "execute"), ("Lokhttp3/RealCall;", "enqueue"),
    ("Lokhttp3/internal/connection/RealCall;", "execute"), ("Lokhttp3/internal/connection/RealCall;", "enqueue"),
    ("Lorg/apache/http/client/HttpClient;", "execute"), ("Lorg/apache/http/impl/client/DefaultHttpClient;", "execute"),
    ("Lcom/squareup/okhttp/Call;", "execute"), ("Lcom/squareup/okhttp/Call;", "enqueue"),
    ("Lretrofit2/Call;", "execute"), ("Lretrofit2/Call;", "enqueue"),
    ("Landroid/webkit/WebView;", "postUrl"), ("Lokhttp3/WebSocket;", "send"),
    ("Lcom/android/volley/RequestQueue;", "add"),
}
RESOLVER = "Landroid/content/ContentResolver;"
RESOLVER_CALLS = {"query", "openInputStream", "openFileDescriptor"}
URI_SOURCES = (("content://sms", "SMS"), ("content://mms", "MMS"), ("content://com.android.contacts", "Danh bạ"),
               ("content://contacts", "Danh bạ"), ("content://call_log", "Nhật ký cuộc gọi"),
               ("content://com.android.calendar", "Lịch"))


def _widths():
    """Độ rộng (đơn vị 16 bit) của từng mã lệnh Dalvik theo định dạng chuẩn."""
    table = [1] * 256
    spec = {0x02: 2, 0x03: 3, 0x05: 2, 0x06: 3, 0x08: 2, 0x09: 3, 0x13: 2, 0x14: 3, 0x15: 2, 0x16: 2, 0x17: 3,
            0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3, 0x1C: 2, 0x1F: 2, 0x20: 2, 0x22: 2, 0x23: 2, 0x24: 3, 0x25: 3,
            0x26: 3, 0x29: 2, 0x2A: 3, 0x2B: 3, 0x2C: 3, 0xFA: 4, 0xFB: 4, 0xFC: 3, 0xFD: 3, 0xFE: 2, 0xFF: 2}
    for op, width in spec.items():
        table[op] = width
    for lo, hi, width in ((0x2D, 0x3D, 2), (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3),
                          (0x90, 0xAF, 2), (0xD0, 0xE2, 2)):
        for op in range(lo, hi + 1):
            table[op] = width
    return table


WIDTH = _widths()
INVOKES = set(range(0x6E, 0x73)) | set(range(0x74, 0x79))


def uleb(data, pos):
    result = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7


def read_string(data, off):
    _, start = uleb(data, off)
    return data[start:data.index(b"\0", start)].decode("utf-8", "replace")


def iter_invokes(insns):
    """Trả về ([chỉ số hàm bị gọi], [chỉ số chuỗi từ const-string]) trong một thân hàm."""
    calls, consts = [], []
    pos, end = 0, len(insns)
    while pos < end:
        unit = insns[pos]
        op = unit & 0xFF
        if op == 0 and unit != 0:  # lệnh giả (bảng switch / dữ liệu mảng)
            if unit == 0x0100 and pos + 1 < end:
                pos += insns[pos + 1] * 2 + 4
            elif unit == 0x0200 and pos + 1 < end:
                pos += insns[pos + 1] * 4 + 2
            elif unit == 0x0300 and pos + 3 < end:
                size = insns[pos + 2] | (insns[pos + 3] << 16)
                pos += (size * insns[pos + 1] + 1) // 2 + 4
            else:
                pos += 1
            continue
        width = WIDTH[op]
        if pos + width > end:
            break
        if op in INVOKES:
            calls.append(insns[pos + 1])
        elif op == 0x1A:
            consts.append(insns[pos + 1])
        elif op == 0x1B:
            consts.append(insns[pos + 1] | (insns[pos + 2] << 16))
        pos += width
    return calls, consts


def parse_dex_methods(data):
    """Trả về danh sách hàm: {key:(lớp,tên,mô tả), calls:[key], strings:[str]} cho hàm có mã."""
    if not data.startswith(DEX_MAGIC) or len(data) < 0x70:
        raise ValueError("không phải DEX")
    (s_n, s_off, t_n, t_off, p_n, p_off, _f_n, _f_off, m_n, m_off, c_n, c_off) = struct.unpack_from("<12I", data, 0x38)
    string_cache = {}

    def string(idx):
        if idx not in string_cache:
            (off,) = struct.unpack_from("<I", data, s_off + 4 * idx)
            string_cache[idx] = read_string(data, off)
        return string_cache[idx]

    def type_name(idx):
        return string(struct.unpack_from("<I", data, t_off + 4 * idx)[0])

    def proto_desc(idx):
        _shorty, ret, params_off = struct.unpack_from("<III", data, p_off + 12 * idx)
        params = ""
        if params_off:
            (size,) = struct.unpack_from("<I", data, params_off)
            params = "".join(type_name(struct.unpack_from("<H", data, params_off + 4 + 2 * i)[0]) for i in range(size))
        return "(" + params + ")" + type_name(ret)

    method_keys = []
    for i in range(m_n):
        cls, proto, name = struct.unpack_from("<HHI", data, m_off + 8 * i)
        method_keys.append((type_name(cls), string(name), proto_desc(proto)))
    out = []
    for i in range(c_n):
        class_idx, _acc, _super, _ifc, _src, _ann, class_data_off, _static = struct.unpack_from("<8I", data, c_off + 32 * i)
        if not class_data_off:
            continue
        pos = class_data_off
        sizes = []
        for _ in range(4):
            value, pos = uleb(data, pos)
            sizes.append(value)
        for _ in range(sizes[0] + sizes[1]):  # trường tĩnh + trường thể hiện
            _, pos = uleb(data, pos)
            _, pos = uleb(data, pos)
        for count in sizes[2:]:  # hàm trực tiếp, hàm ảo
            idx = 0
            for _ in range(count):
                diff, pos = uleb(data, pos)
                _, pos = uleb(data, pos)
                code_off, pos = uleb(data, pos)
                idx += diff
                if not code_off:
                    continue
                size = struct.unpack_from("<I", data, code_off + 12)[0]
                insns = struct.unpack_from("<%dH" % size, data, code_off + 16)
                calls, consts = iter_invokes(insns)
                out.append({"key": method_keys[idx], "calls": [method_keys[c] for c in calls],
                            "strings": [string(c) for c in consts]})
    return out


def analyze(methods):
    """Áp định nghĩa nhãn lên danh sách hàm (mọi DEX của một APK)."""
    index = {}
    for method in methods:
        calls = [(c[0], c[1]) for c in method["calls"]]
        sources = [SOURCES[c] for c in calls if c in SOURCES]
        sinks = [c for c in calls if c in SINKS]
        if any(c[0] == RESOLVER and c[1] in RESOLVER_CALLS for c in method["calls"]):
            for prefix, kind in URI_SOURCES:
                if any(s == prefix or s.startswith(prefix + "/") for s in method["strings"]):
                    sources.append(kind)
        index[method["key"]] = {"method": method, "sources": sources, "sinks": sinks}
    found = {"same_method": [], "call_chain": []}
    for key, entry in index.items():
        if entry["sources"] and entry["sinks"]:
            found["same_method"].append({"holder": key, "sources": sorted(set(entry["sources"])),
                                         "sinks": sorted({"%s.%s" % s for s in entry["sinks"]})})
    for key, entry in index.items():
        if entry["sources"] and entry["sinks"]:
            continue
        callees = [(c, index[c]) for c in entry["method"]["calls"] if c in index and c != key]
        pattern = None
        if entry["sources"]:
            hit = [c for c, e in callees if e["sinks"] and not c[2].startswith("()")]
            pattern = "source_caller_to_sink_callee" if hit else None
        if not pattern and entry["sinks"]:
            hit = [c for c, e in callees if e["sources"] and not c[2].endswith(")V")]
            pattern = "sink_caller_to_source_callee" if hit else None
        if not pattern and not entry["sources"] and not entry["sinks"]:
            src = [c for c, e in callees if e["sources"] and not e["sinks"] and not c[2].endswith(")V")]
            snk = [c for c, e in callees if e["sinks"] and not e["sources"] and not c[2].startswith("()")]
            if src and snk and any(a != b for a in src for b in snk):
                pattern = "common_caller"
        if pattern:
            found["call_chain"].append({"holder": key, "pattern": pattern})
    return found


def is_library(holder):
    return holder[0].startswith(LIBRARY_PREFIXES)


def label_apk(path):
    methods, errors = [], []
    with zipfile.ZipFile(path) as apk:
        for info in apk.infolist():
            if info.is_dir() or not re.fullmatch(r"classes\d*\.dex", info.filename) or info.file_size > MAX_MEMBER:
                continue
            try:
                methods.extend(parse_dex_methods(apk.read(info)))
            except (ValueError, struct.error, IndexError, zipfile.BadZipFile, RuntimeError, OSError) as exc:
                errors.append(f"{info.filename}: {type(exc).__name__}")
    if not methods:
        labels = {k: None for k in ("same_method_any", "same_method_app", "call_chain_any", "call_chain_app",
                                    "layer3_positive_any", "layer3_positive_app")}
        return labels, {"dex_errors": errors, "method_count": 0}
    found = analyze(methods)
    labels = {}
    for kind in ("same_method", "call_chain"):
        labels[kind + "_any"] = bool(found[kind])
        labels[kind + "_app"] = any(not is_library(f["holder"]) for f in found[kind])
    labels["layer3_positive_any"] = labels["same_method_any"] or labels["call_chain_any"]
    labels["layer3_positive_app"] = labels["same_method_app"] or labels["call_chain_app"]
    evidence = {"dex_errors": errors, "method_count": len(methods)}
    for kind in ("same_method", "call_chain"):
        app_items = [f for f in found[kind] if not is_library(f["holder"])] or found[kind]
        evidence[kind + "_count"] = len(found[kind])
        evidence[kind + "_examples"] = [dict(f, holder="%s->%s%s" % f["holder"]) for f in app_items[:5]]
    return labels, evidence


def sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def group_of(path, root):
    parts = path.relative_to(root).parts
    if parts[0] == "benign":
        return "benign", "Benign"
    if parts[0] == "malicious" and len(parts) > 2:
        return "malicious", parts[1]
    return "chua_kiem_tra", "Chưa kiểm tra"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", help="thư mục APK (benign/ và malicious/<nhóm>/)")
    parser.add_argument("--output", required=True, help="labels.json mới (không ghi đè)")
    args = parser.parse_args()
    root, output = Path(args.root).resolve(), Path(args.output).resolve()
    if output.exists():
        parser.error("Tệp nhãn đã tồn tại; không ghi đè nhãn đã chốt")
    records, skipped, seen = [], [], {}
    found = [Path(d) / f for d, _, files in os.walk(root, followlinks=True)
             for f in files if f.lower().endswith((".apk", ".apk.disabled"))]
    for path in sorted(found):
        try:
            digest = sha256(path)
        except OSError as exc:
            skipped.append({"apk": str(path.relative_to(root)), "reason": f"{type(exc).__name__}: {exc}"})
            continue
        if digest in seen:
            skipped.append({"apk": str(path.relative_to(root)), "reason": "trùng SHA256 với " + seen[digest]})
            continue
        group, label = group_of(path, root)
        try:
            labels, evidence = label_apk(path)
        except (zipfile.BadZipFile, OSError) as exc:
            skipped.append({"apk": str(path.relative_to(root)), "reason": f"{type(exc).__name__}: {exc}"})
            continue
        seen[digest] = str(path.relative_to(root))
        records.append({"sample_id": f"{group}_{digest[:12]}", "sha256": digest, "apk": str(path), "group": group,
                        "class_label": label, "dataset_type": "real", "labels": labels, "evidence": evidence})
        print(len(records), path.name, labels["layer3_positive_app"], flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    meta = {"labeler": "scripts/label_layer3_real.py", "labeler_sha256": sha256(__file__), "root": str(root),
            "apk_execution": False, "imports_scanner": False, "skipped": skipped, "records": records}
    output.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    with output.with_suffix(".csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        if records:
            writer.writerow(["sample_id", "group", "class_label", "sha256", *records[0]["labels"]])
        for r in records:
            writer.writerow([r["sample_id"], r["group"], r["class_label"], r["sha256"],
                             *("Chưa xác định" if v is None else "Có" if v else "Không" for v in r["labels"].values())])
    print("Đã ghi", len(records), "mẫu; bỏ qua", len(skipped), file=sys.stderr)


if __name__ == "__main__":
    main()
