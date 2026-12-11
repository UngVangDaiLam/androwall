r"""Noi ket qua Tang 4 chay hang loat (scripts/layer4_batch.py) sang bang diem ho C cho Tang 5.

layer4_batch.py ghi MOT dong / luot (mau x driver x che do Frida). calibrate_arbiter.py va
eval_fusion.py can MOT diem / mau trong dataset/processed/family_c_scores.csv (cot sha256, score_c).
Script nay chon dung MOT cau hinh (driver + Frida) cho moi mau. Mac dinh la cau hinh mac dinh cua
web (web/layer4_connector.py: LAYER4_DRIVER=monkey, LAYER4_FRIDA=on): nguong phai hieu chinh tren
dung cau hinh ma nguoi dung se gap. Neu VM dat bien moi truong khac thi truyen --driver/--frida cho khop.

  python scripts/layer4_to_family_c.py reports/local/l4_batch_20261210
  python scripts/layer4_to_family_c.py reports/local/l4_batch_A reports/local/l4_batch_B --driver agent --write

Mac dinh chi in tong ket; them --write de ghi file. Luot khong dung duoc (sandbox loi, khong co su
kien) -> score_c de trong: ho C vang mat, KHONG coi la sach. Mot mau co nhieu luot cung cau hinh
(chay lai, nhieu thu muc) -> lay luot moi nhat.
"""
import argparse
import csv
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROCESSED = ROOT / "dataset" / "processed"
DEFAULT_OUT = PROCESSED / "family_c_scores.csv"
DEFAULT_OOF = PROCESSED / "oof_layer1.csv"
DRIVERS = ("monkey", "scripted", "agent")
FRIDA_MODES = ("on", "off")
MIN_BENIGN = 20                     # cung muc toi thieu cua calibrate_arbiter.py
FIELDS = ["sha256", "label", "score_c", "available", "status", "driver", "frida",
          "anti_suspected", "capabilities", "run_time", "source"]


def _bool(v):
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1", "yes")


def _score(v):
    if v is None or v == "":
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if 0.0 <= x <= 1.0 else None


def read_batch(batch_dir):
    """Cac dong ket qua cua mot thu muc --out cua layer4_batch.py (results.jsonl, du phong per_sample.csv)."""
    d = Path(batch_dir)
    rows = []
    jl = d / "results.jsonl"
    if jl.exists():
        for i, line in enumerate(jl.read_text(encoding="utf-8").splitlines()):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict):
                r["_order"] = i
                rows.append(r)
    elif (d / "per_sample.csv").exists():
        with open(d / "per_sample.csv", newline="", encoding="utf-8") as f:
            for i, r in enumerate(csv.DictReader(f)):
                r["_order"] = i
                rows.append(r)
    else:
        raise FileNotFoundError("Khong thay results.jsonl hay per_sample.csv trong %s" % d)
    for r in rows:
        r["_source"] = str(d)
    return rows


def build(rows, driver, frida):
    """{sha256: dong family_c} cho cau hinh da chon; luot moi nhat thang."""
    picked = {}
    for r in rows:
        sha = str(r.get("sha256") or "").strip().lower()
        if len(sha) != 64 or r.get("driver") != driver or r.get("frida") != frida:
            continue
        if r.get("outcome", "report") != "report":
            continue                                  # loi bo ket noi: khong co bao cao
        key = (str(r.get("time") or ""), r["_source"], r["_order"])
        if sha in picked and picked[sha][0] >= key:
            continue
        caps = r.get("capabilities") or []
        if isinstance(caps, str):
            caps = caps.split()
        available = _bool(r.get("available"))
        score = _score(r.get("score")) if available else None
        picked[sha] = (key, {
            "sha256": sha,
            "label": str(r.get("label") or "unknown"),
            "score_c": "" if score is None else round(score, 4),
            "available": bool(available and score is not None),
            "status": str(r.get("status") or ""),
            "driver": driver,
            "frida": frida,
            "anti_suspected": _bool(r.get("anti_suspected")),
            "capabilities": " ".join(caps),
            "run_time": str(r.get("time") or ""),
            "source": r["_source"],
        })
    return {sha: v for sha, (_, v) in picked.items()}


def oof_labels(path):
    out = {}
    if path and os.path.exists(path):
        with open(path, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                sha = str(r.get("sha256") or "").strip().lower()
                if sha:
                    out[sha] = str(r.get("label") or "")
    return out


def report(table, oof, driver, frida, oof_name=DEFAULT_OOF.name):
    """Cac dong tong ket (tieng Viet khong dau, de in ra PowerShell)."""
    rows = list(table.values())
    ok = [r for r in rows if r["available"]]
    L = ["Cau hinh: driver=%s, Frida=%s | so mau co luot: %d | co diem: %d | vang mat: %d"
         % (driver, frida, len(rows), len(ok), len(rows) - len(ok))]
    by = {}
    for r in ok:
        by.setdefault(r["label"], []).append(r["score_c"])
    for lab, xs in sorted(by.items()):
        xs = sorted(xs)
        L.append("  %-10s n=%3d  diem C: min %.3f  trung vi %.3f  max %.3f"
                 % (lab, len(xs), xs[0], xs[len(xs) // 2], xs[-1]))
    if oof:
        joined = [r for r in ok if r["sha256"] in oof]
        n_ben = sum(1 for r in joined if oof[r["sha256"]] == "Benign")
        L.append("Khop voi bang Tang 5 (%s): %d mau co diem C, trong do sach %d, doc %d."
                 % (oof_name, len(joined), n_ben, len(joined) - n_ben))
        if n_ben < MIN_BENIGN:
            L.append("CANH BAO: can >= %d mau SACH co ca diem A va C de hieu chinh ho C "
                     "(calibrate_arbiter.py se bo qua ho C). Chay Tang 4 tren cac APK sach co trong %s."
                     % (MIN_BENIGN, oof_name))
        extra = len(ok) - len(joined)
        if extra:
            L.append("Luu y: %d mau co diem C nhung khong co trong %s -> khong vao bang so sanh."
                     % (extra, oof_name))
    else:
        L.append("Khong doc duoc %s: khong kiem duoc so mau dung duoc cho Tang 5." % oof_name)
    sus = sum(r["anti_suspected"] for r in ok)
    if sus:
        L.append("Luu y: %d luot bi nghi ne Frida; diem C cua cac luot do co the thap hon thuc te." % sus)
    return L


def write(table, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for sha in sorted(table):
            w.writerow(table[sha])
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("batch_dirs", nargs="+", help="thu muc --out cua scripts/layer4_batch.py")
    ap.add_argument("--driver", default="monkey", choices=DRIVERS)
    ap.add_argument("--frida", default="on", choices=FRIDA_MODES)
    ap.add_argument("--oof", default=str(DEFAULT_OOF))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--write", action="store_true", help="ghi file (mac dinh chi in tong ket)")
    a = ap.parse_args(argv)
    rows = []
    for d in a.batch_dirs:
        try:
            rows += read_batch(d)
        except FileNotFoundError as e:
            print(e)
            return 2
    table = build(rows, a.driver, a.frida)
    if not table:
        configs = sorted({(r.get("driver"), r.get("frida")) for r in rows})
        print("Khong co luot nao voi driver=%s, Frida=%s. Cau hinh co trong ket qua: %s"
              % (a.driver, a.frida, ", ".join("%s/%s" % c for c in configs) or "(trong)"))
        return 2
    print("\n".join(report(table, oof_labels(a.oof), a.driver, a.frida, Path(a.oof).name)))
    if a.write:
        write(table, a.out)
        print("Da ghi", a.out)
    else:
        print("(Chua ghi file. Them --write de ghi %s)" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
