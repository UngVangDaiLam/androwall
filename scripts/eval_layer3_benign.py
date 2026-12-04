r"""Bao dong gia cua Tang 3 tren tap APK sach: so app bi danh dau theo tung rule va nguon goc ma.

Moi APK trong thu muc (de quy) duoc xem la SACH; script khong tu gan nhan. Chi phan tich tinh
(scanner.analysis_runner.run_deep_analysis), khong cai/chay APK.

"Bi danh dau" o day = co it nhat mot phat hien cua rule do. Tach rieng:
  - any: moi nguon goc;  app_or_unknown: bo phat hien chi nam trong thu vien da biet (third_party).
App ma Tang 3 khong 'completed' duoc bao rieng, khong vao mau so.

CHAY:
  .\venv\Scripts\python.exe scripts\eval_layer3_benign.py dataset\raw_apk\benign --out reports\layer3_benign_230.json
"""
import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

RULES = ("sensitive_network_same_method", "sensitive_network_call_chain")


def summarize_app(layer3):
    out = {}
    findings = layer3.get("findings") or []
    for rule in RULES:
        hits = [f for f in findings if f.get("rule_id") == rule]
        out[rule] = {"any": len(hits),
                     "app_or_unknown": sum(f.get("origin") != "third_party" for f in hits),
                     "data_types": sorted({d for f in hits for d in f.get("data_types", [])})}
    return out


def summarize(apps):
    done = [a for a in apps if a["status"] == "completed"]
    s = {"apps": len(apps), "apps_completed": len(done),
         "not_completed": dict(Counter(a["status"] for a in apps if a["status"] != "completed"))}
    for rule in RULES:
        for scope in ("any", "app_or_unknown"):
            s["%s_%s" % (rule, scope)] = sum(a["rules"][rule][scope] > 0 for a in done)
    for scope in ("any", "app_or_unknown"):
        s["call_chain_only_%s" % scope] = sum(
            a["rules"]["sensitive_network_call_chain"][scope] > 0 and
            a["rules"]["sensitive_network_same_method"][scope] == 0 for a in done)
        s["either_rule_%s" % scope] = sum(any(a["rules"][r][scope] > 0 for r in RULES) for a in done)
    s["seconds_total"] = round(sum(a["seconds"] for a in apps), 1)
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder")
    ap.add_argument("--out")
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args(argv)
    from scanner.analysis_runner import run_deep_analysis
    apps = []
    for apk in sorted(Path(a.folder).rglob("*.apk")):
        t = time.monotonic()
        report = run_deep_analysis(apk, a.timeout)
        l3 = report.get("layer3") or {}
        app = {"apk": apk.name, "status": l3.get("status") or report.get("status") or "unknown",
               "version": l3.get("version"), "seconds": round(time.monotonic() - t, 1),
               "rules": summarize_app(l3)}
        apps.append(app)
        r = app["rules"]
        print("%-60s %-10s cung_ham=%-3s lien_ham=%-3s (%ss)" % (
            apk.name[:60], app["status"], r[RULES[0]]["any"], r[RULES[1]]["any"], app["seconds"]), flush=True)
    s = summarize(apps)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"summary": s, "apps": apps}, ensure_ascii=False, indent=1),
                               encoding="utf-8")


if __name__ == "__main__":
    main()
