"""Gán nhãn chuẩn (gold) cho 6 kỹ thuật Tầng 2 trên APK THẬT, độc lập với bộ quét.

Chỉ đọc tệp ZIP và bảng DEX bằng mã tự viết: KHÔNG import scanner/ hay Androguard,
KHÔNG cài/chạy APK, không dùng mạng. Nhãn được sinh TRƯỚC khi chạy Tầng 2.

python -I scripts/label_layer2_real.py dataset/raw_apk --output reports/layer2_real_20261210/labels.json

Định nghĩa (True = Có, False = Không, None = Chưa xác định):
- dynamic_loading : DEX tham chiếu hàm khởi tạo/nạp của DexClassLoader, InMemoryDexClassLoader,
                    PathClassLoader, DelegateLastClassLoader hoặc DexFile.loadDex/<init>.
- reflection      : DEX tham chiếu Method.invoke hoặc Class.forName/getMethod/getDeclaredMethod.
- native_loading  : DEX tham chiếu System/Runtime.load|loadLibrary VÀ APK chứa tệp ELF.
                    Có lời gọi nhưng không có ELF -> None (có thể nạp thư viện hệ thống/tải về sau).
- embedded_payload: có tệp ngoài lib/ và ngoài classesN.dex ở gốc mà phần đầu là DEX, ELF,
                    hoặc ZIP/JAR/APK chứa .dex.
- encoded_strings : có chuỗi hằng (>=16 ký tự, chỉ ký tự Base64) mà giải mã Base64 ra
                    DEX/ZIP/ELF, hoặc ra văn bản đọc được (>=8 byte, >=95% in được, >=4 chữ cái).
                    Chuỗi chỉ "trông giống" Base64 nhưng giải ra nhị phân ngẫu nhiên -> Không.
- name_obfuscation: có một package (thư mục lớp) chứa >=30 lớp mà >=50% tên lớp dài <=2 ký tự.
DEX hỏng/không đọc được -> các nhãn dựa trên DEX là None.
"""
import argparse
import base64
import binascii
import csv
import hashlib
import io
import json
import os
import re
import struct
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

DEX_MAGIC, ELF_MAGIC, ZIP_MAGIC = b"dex\n", b"\x7fELF", b"PK\x03\x04"
MAX_MEMBER = 64 * 1024 * 1024
B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
REFS = {
    "dynamic_loading": {
        ("Ldalvik/system/DexClassLoader;", "<init>"),
        ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"),
        ("Ldalvik/system/PathClassLoader;", "<init>"),
        ("Ldalvik/system/DelegateLastClassLoader;", "<init>"),
        ("Ldalvik/system/DexFile;", "loadDex"), ("Ldalvik/system/DexFile;", "<init>"),
    },
    "reflection": {
        ("Ljava/lang/reflect/Method;", "invoke"), ("Ljava/lang/Class;", "forName"),
        ("Ljava/lang/Class;", "getMethod"), ("Ljava/lang/Class;", "getDeclaredMethod"),
    },
    "native_call": {
        ("Ljava/lang/System;", "load"), ("Ljava/lang/System;", "loadLibrary"),
        ("Ljava/lang/Runtime;", "load"), ("Ljava/lang/Runtime;", "loadLibrary"),
    },
}


def uleb(data, pos):
    result = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7


def parse_dex(data):
    """Trả về (strings, method_refs, class_names) từ bảng header DEX; lỗi -> ValueError."""
    if not data.startswith(DEX_MAGIC) or len(data) < 0x70:
        raise ValueError("không phải DEX")
    (s_n, s_off, t_n, t_off, _p_n, _p_off, _f_n, _f_off, m_n, m_off, c_n, c_off) = struct.unpack_from("<12I", data, 0x38)
    strings = []
    for i in range(s_n):
        (off,) = struct.unpack_from("<I", data, s_off + 4 * i)
        _, start = uleb(data, off)
        end = data.index(b"\0", start)
        strings.append(data[start:end].decode("utf-8", "replace"))
    types = [strings[struct.unpack_from("<I", data, t_off + 4 * i)[0]] for i in range(t_n)]
    methods = set()
    for i in range(m_n):
        cls, _proto, name = struct.unpack_from("<HHI", data, m_off + 8 * i)
        methods.add((types[cls], strings[name]))
    classes = [types[struct.unpack_from("<I", data, c_off + 32 * i)[0]] for i in range(c_n)]
    return strings, methods, classes


def decoded_kind(value):
    text = value.rstrip("=")
    if len(text) % 4 == 1:
        return None
    try:
        raw = (base64.urlsafe_b64decode if ("-" in text or "_" in text) else base64.b64decode)(
            text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        return None
    if raw.startswith(DEX_MAGIC):
        return "dex"
    if raw.startswith(ZIP_MAGIC):
        return "zip"
    if raw.startswith(ELF_MAGIC):
        return "elf"
    if len(raw) < 8 or re.fullmatch(r"[0-9a-fA-F]+", text):  # số/hex thuần không phải Base64 có chủ đích
        return None
    # Chỉ nhận văn bản ASCII in được: tên định danh thường (SystemJobScheduler) giải ra byte >0x7f.
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw)
    letters = sum(chr(b).isalpha() for b in raw if b < 128)
    if printable / len(raw) >= 0.95 and letters >= 4:
        return "text"
    return None


def payload_kind(name, head, reader):
    if name.startswith("lib/") or re.fullmatch(r"classes\d*\.dex", name):
        return None
    if head.startswith(DEX_MAGIC):
        return "dex"
    if head.startswith(ELF_MAGIC):
        return "elf"
    if head.startswith(ZIP_MAGIC):
        try:
            inner = zipfile.ZipFile(io.BytesIO(reader()))
            if any(n.endswith(".dex") for n in inner.namelist()):
                return "zip_dex"
        except (zipfile.BadZipFile, ValueError, OSError, RuntimeError):
            return None
    return None


def label_apk(path):
    evidence = {"payloads": [], "encoded_examples": [], "obfuscated_packages": [], "dex_errors": []}
    refs = set()
    strings_seen = set()
    package_counts, package_short = Counter(), Counter()
    has_elf, dex_ok = False, False
    with zipfile.ZipFile(path) as apk:
        for info in apk.infolist():
            if info.is_dir() or info.file_size < 4:
                continue
            name = info.filename
            try:
                with apk.open(info) as stream:
                    head = stream.read(4)
            except (RuntimeError, zipfile.BadZipFile, OSError, NotImplementedError) as exc:
                evidence["dex_errors"].append(f"{name}: {type(exc).__name__}")
                continue
            if head.startswith(ELF_MAGIC):
                has_elf = True
            kind = payload_kind(name, head, lambda: apk.read(info) if info.file_size <= MAX_MEMBER else b"")
            if kind and len(evidence["payloads"]) < 10:
                evidence["payloads"].append({"file": name, "kind": kind})
            elif kind:
                evidence["payloads"].append(None)
            if re.fullmatch(r"classes\d*\.dex", name):
                try:
                    strings, methods, classes = parse_dex(apk.read(info))
                except (ValueError, struct.error, IndexError, zipfile.BadZipFile, RuntimeError) as exc:
                    evidence["dex_errors"].append(f"{name}: {type(exc).__name__}")
                    continue
                dex_ok = True
                refs |= methods
                strings_seen.update(s for s in strings if B64.fullmatch(s))
                for cls in classes:
                    body = cls[1:-1] if cls.startswith("L") and cls.endswith(";") else cls
                    package, _, simple = body.rpartition("/")
                    package_counts[package] += 1
                    if len(simple.split("$")[0]) <= 2:
                        package_short[package] += 1
    for value in sorted(strings_seen):
        kind = decoded_kind(value)
        if kind:
            evidence["encoded_examples"].append({"value": value[:80], "length": len(value), "decoded": kind})
            if len(evidence["encoded_examples"]) >= 5:
                break
    for package, total in package_counts.most_common():
        if total >= 30 and package_short[package] / total >= 0.5:
            evidence["obfuscated_packages"].append(
                {"package": package or "(gốc)", "classes": total, "short": package_short[package]})
    evidence["obfuscated_packages"] = evidence["obfuscated_packages"][:5]
    payloads = [p for p in evidence["payloads"] if p]
    evidence["payload_count"] = len(evidence["payloads"])
    evidence["payloads"] = payloads
    evidence["has_elf"] = has_elf
    has = lambda key: bool(refs & REFS[key])
    native_call = has("native_call") if dex_ok else None
    native = None if native_call is None else False if not native_call else True if has_elf else None
    labels = {
        "dynamic_loading": has("dynamic_loading") if dex_ok else None,
        "reflection": has("reflection") if dex_ok else None,
        "native_loading": native,
        "embedded_payload": bool(payloads),
        "encoded_strings": bool(evidence["encoded_examples"]) if dex_ok else None,
        "name_obfuscation": bool(evidence["obfuscated_packages"]) if dex_ok else None,
    }
    evidence["native_call_ref"] = native_call
    return labels, evidence


def group_of(path, root):
    parts = path.relative_to(root).parts
    if parts[0] == "benign":
        return "benign", "Benign"
    if parts[0] == "malicious" and len(parts) > 2:
        return "malicious", parts[1]
    return "chua_kiem_tra", "Chưa kiểm tra"


def sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("root", help="thư mục APK (vd dataset/raw_apk)")
    parser.add_argument("--output", required=True, help="labels.json mới (không ghi đè)")
    args = parser.parse_args()
    root, output = Path(args.root).resolve(), Path(args.output).resolve()
    if output.exists():
        parser.error("Tệp nhãn đã tồn tại; không ghi đè nhãn đã chốt")
    records, skipped, seen = [], [], {}
    found = [Path(d) / f for d, _, files in os.walk(root, followlinks=True)  # malicious/ có thể là liên kết sang ổ khác
             for f in files if f.lower().endswith(".apk")]
    for path in sorted(found):
        try:
            digest = sha256(path)
        except OSError as exc:  # vd phần mềm diệt virus chặn đọc tệp độc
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
        records.append({"sample_id": f"{group}_{digest[:12]}", "sha256": digest, "apk": str(path),
                        "group": group, "class_label": label, "dataset_type": "real",
                        "labels": labels, "evidence": evidence})
        print(len(records), path.name, {k: v for k, v in labels.items()}, flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    meta = {"labeler": "scripts/label_layer2_real.py", "labeler_sha256": sha256(__file__),
            "root": str(root), "apk_execution": False, "imports_scanner": False,
            "skipped": skipped, "records": records}
    output.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    with output.with_suffix(".csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["sample_id", "group", "class_label", "sha256", *records[0]["labels"]] if records else [])
        for r in records:
            writer.writerow([r["sample_id"], r["group"], r["class_label"], r["sha256"],
                             *("Chưa xác định" if v is None else "Có" if v else "Không" for v in r["labels"].values())])
    print("Đã ghi", len(records), "mẫu; bỏ qua", len(skipped), file=sys.stderr)


if __name__ == "__main__":
    main()
