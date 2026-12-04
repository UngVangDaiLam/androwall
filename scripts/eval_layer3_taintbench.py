r"""Danh gia Tang 3 tren TaintBench: 39 APK ma doc that, luong ro ri da duoc chuyen gia gan nhan.

TaintBench (Luo et al., Empirical Software Engineering 2022): moi app la mot repo
https://github.com/TaintBench/<ten>; APK nam o release tag "APK", ground truth la
<ten>_findings.json (nguon -> dich, kem lop/ham cua tung dau).

Tang 3 hien tai chi bao khi API doc du lieu nhay cam va API gui mang nam TRONG CUNG MOT HAM.
Script nay do dung dieu do va tach rieng:
  - luong co dich la mang (network) va nguon/dich cung ham  -> pham vi luat hien tai
  - luong co dich la mang nhung di qua nhieu ham            -> ngoai pham vi (giai han cua luat)
  - luong co dich khong phai mang (SMS, log, file)          -> khong thuoc Tang 3 (khong tinh)

Khop o muc ham: mot phat hien Tang 3 o ham (lop, ten ham) khop mot luong neu ham do la ham
chua nguon hoac ham chua dich cua luong. Day la khop LONG hon so voi khop chinh xac cau lenh.

CHAY (APK la ma doc that: de trong thu muc da loai tru Defender, KHONG cai/chay):
  .\venv\Scripts\python.exe scripts\eval_layer3_taintbench.py --download D:\Malware\taintbench
  .\venv\Scripts\python.exe scripts\eval_layer3_taintbench.py D:\Malware\taintbench --out reports\layer3_taintbench.json

Thu muc chua: apk\<ten>.apk va findings\<ten>.json. Chi phan tich tinh; khong thuc thi APK.
"""
import argparse
import json
import re
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

APPS = """backflash beita_com_beita_contact cajino_baidu chat_hook chulia death_ring_materialflow dsencrypt_samp
exprespam fakeappstore fakebank_android_samp fakedaum fakemart fakeplay faketaobao godwon_samp
hummingbad_android_samp jollyserv overlay_android_samp overlaylocker2_android_samp phospy proxy_samp
remote_control_smack repane roidsec samsapo save_me scipiex slocker_android_samp smssend_packageInstaller
sms_google sms_send_locker_qqmagic smssilience_fake_vertu smsstealer_kysn_assassincreed_android_samp
stels_flashplayer_android_update tetus the_interview_movieshow threatjapan_uracto vibleaker_android_samp
xbot_android_samp""".split()

NETWORK_SINK = re.compile(
    r"(java\.net\.|HttpURLConnection|HttpClient|HttpPost|HttpGet|okhttp|Socket|URLConnection|"
    r"openConnection|org\.apache\.http|volley|retrofit|WebView|loadUrl|DataOutputStream|smack|XMPP|"
    r"RestTemplate|javax\.mail|BaiduBCS|ftp)", re.I)


def sink_kind(flow):
    ir = " ".join(i.get("IRstatement", "") for i in flow["sink"].get("IRs", []))
    return "network" if NETWORK_SINK.search(ir) else "other"


def method_key(class_name, method_sig):
    """('com.a.B', 'public void onCreate()') -> ('com.a.B', 'onCreate'); ham dung -> <init>.

    Lop long: TaintBench viet kieu Java 'A.B', Androguard viet kieu Dalvik 'LA$B;'.
    Ca hai ve 'A.B' (truoc 23/11 khong chuan hoa '$' nen phat hien dung trong lop long bi tinh la truot).
    """
    cls = class_name.strip()
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1].replace("/", ".")
    cls = cls.replace("$", ".")
    m = re.search(r"([\w$<>]+)\s*\(", method_sig or "")
    name = m.group(1) if m else (method_sig or "").strip()
    if name == cls.rsplit(".", 1)[-1]:
        name = "<init>"
    return cls, name


def load_flows(path):
    flows = []
    for f in json.loads(Path(path).read_text(encoding="utf-8")).get("findings", []):
        if f.get("isNegative"):
            continue
        src = method_key(f["source"]["className"], f["source"]["methodName"])
        dst = method_key(f["sink"]["className"], f["sink"]["methodName"])
        flows.append({"id": f.get("ID"), "kind": sink_kind(f), "same_method": src == dst,
                      "source_method": src, "sink_method": dst,
                      "source_api": f["source"].get("targetName"), "sink_api": f["sink"].get("targetName")})
    return flows


def finding_methods(finding):
    """Ham giu phat hien + moi ham trong chuoi goi (rule lien ham v2.3.0)."""
    keys = {method_key(finding.get("class_name", ""), finding.get("method_name", "") + "(")}
    for chain in finding.get("chains") or []:
        for m in chain.get("methods", []):
            keys.add(method_key(m.get("class_name", ""), m.get("method_name", "") + "("))
    return keys


def evaluate_app(layer3, flows):
    findings = [(x.get("rule_id", ""), finding_methods(x)) for x in layer3.get("findings", [])]
    rows = []
    for fl in flows:
        if fl["kind"] != "network":
            continue
        rules = sorted({rid for rid, keys in findings
                        if fl["source_method"] in keys or fl["sink_method"] in keys})
        rows.append(dict(fl, detected=bool(rules), detected_by=rules))
    flow_methods = {m for fl in flows for m in (fl["source_method"], fl["sink_method"])}
    unmatched = sorted({"%s.%s" % min(keys) for _, keys in findings if not keys & flow_methods})
    return rows, unmatched


def download(target):
    target = Path(target)
    (target / "apk").mkdir(parents=True, exist_ok=True)
    (target / "findings").mkdir(parents=True, exist_ok=True)
    for name in APPS:
        for sub, url in (("findings/%s.json" % name,
                          "https://raw.githubusercontent.com/TaintBench/%s/master/%s_findings.json" % (name, name)),
                         ("apk/%s.apk" % name,
                          "https://github.com/TaintBench/%s/releases/download/APK/%s.apk" % (name, name))):
            out = target / sub
            if out.exists() and out.stat().st_size:
                continue
            try:
                with urllib.request.urlopen(url, timeout=120) as r:
                    out.write_bytes(r.read())
                print("tai", sub)
            except Exception as exc:
                print("LOI", sub, type(exc).__name__, exc)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="?")
    ap.add_argument("--download", metavar="DIR")
    ap.add_argument("--out")
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args()
    if a.download:
        download(a.download)
        if not a.folder:
            return
    if not a.folder:
        ap.error("can thu muc TaintBench")
    from scanner.analysis_runner import run_deep_analysis
    base = Path(a.folder)
    apps, totals = [], Counter()
    for name in APPS:
        apk, fj = base / "apk" / (name + ".apk"), base / "findings" / (name + ".json")
        if not apk.exists() or not fj.exists():
            print("bo qua (thieu tep):", name)
            continue
        flows = load_flows(fj)
        t = time.monotonic()
        report = run_deep_analysis(apk, a.timeout)
        l3 = report["layer3"]
        rows, unmatched = evaluate_app(l3, flows)
        app = {"app": name, "status": l3.get("status"), "seconds": round(time.monotonic() - t, 1),
               "layer3_findings": l3.get("finding_count"),
               "data_types": sorted({d for x in l3.get("findings", []) for d in x.get("data_types", [])}),
               "network_flows": len(rows),
               "network_same_method": sum(r["same_method"] for r in rows),
               "detected": sum(r["detected"] for r in rows),
               "detected_same_method": sum(r["detected"] and r["same_method"] for r in rows),
               "detected_cross_method": sum(r["detected"] and not r["same_method"] for r in rows),
               "detected_only_by_call_chain": sum(r["detected_by"] == ["sensitive_network_call_chain"] for r in rows),
               "findings_outside_ground_truth": unmatched[:20], "flows": rows}
        apps.append(app)
        totals["apps"] += 1
        totals["apps_completed"] += l3.get("status") == "completed"
        totals["apps_with_network_flow"] += app["network_flows"] > 0
        totals["apps_flagged"] += (l3.get("finding_count") or 0) > 0
        totals["apps_flagged_with_network_flow"] += app["network_flows"] > 0 and (l3.get("finding_count") or 0) > 0
        for k in ("network_flows", "network_same_method", "detected", "detected_same_method",
                  "detected_cross_method", "detected_only_by_call_chain"):
            totals[k] += app[k]
        totals["findings_outside_ground_truth"] += len(unmatched)
        print("%-45s L3=%-3s mang=%-3s cung_ham=%-2s bat=%-3s (%ss)" % (
            name, app["layer3_findings"], app["network_flows"], app["network_same_method"], app["detected"], app["seconds"]))
    s = dict(totals)
    s["recall_network_flows"] = round(s["detected"] / s["network_flows"], 4) if s.get("network_flows") else None
    s["recall_same_method_flows"] = (round(s["detected_same_method"] / s["network_same_method"], 4)
                                     if s.get("network_same_method") else None)
    s["app_recall"] = (round(s["apps_flagged_with_network_flow"] / s["apps_with_network_flow"], 4)
                       if s.get("apps_with_network_flow") else None)
    print(json.dumps(s, ensure_ascii=False, indent=1))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"summary": s, "apps": apps}, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
