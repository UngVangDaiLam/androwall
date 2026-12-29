r"""Tang 4 chay hang loat: so sanh Monkey / kich ban (scripted) / agent, co va khong Frida.

Chay tren may co bo ket noi Tang 4 (cung cau hinh voi web: LAYER4_SSH_TARGET, khoa SSH,
LAYER4_AUTO_RESET=1 + cau hinh Proxmox). Moi luot di qua DUNG duong cua web:
web/layer4_connector.py -> layer4_gate tren VM 101 -> run_sample.py (kiem cach ly tu trong
Android, khoi phuc VM 113 ve snapshot clean + verify-reset sau moi mau). Script nay khong
tu cai, chay hay go APK nao.

  # 1) Xem ke hoach (mac dinh, khong gui gi sang sandbox)
  python scripts/layer4_batch.py --apk-dir dataset/l4_batch --out reports/local/l4_batch_20261210
  # 2) Chay that (tiep tuc duoc: luot da co trong results.jsonl duoc bo qua)
  python scripts/layer4_batch.py --apk-dir dataset/l4_batch --out reports/local/l4_batch_20261210 --run
  # 3) Chi tong hop lai tu ket qua da co
  python scripts/layer4_batch.py --out reports/local/l4_batch_20261210 --summarize

Nhan mau: thu muc cha gan nhat co ten benign / malicious (hoac --labels CSV sha256,label).
Ket qua trong --out:
  results.jsonl      mot dong / luot (mau x driver x che do Frida)
  reports/<sha16>_<driver>_<frida>.json   bao cao day du cua bo chay
  summary.md         bang so sanh (kem so mau tung nhom), summary_runs.csv, per_sample.csv
  reset_evidence.csv bang chung khoi phuc VM 113 sau MOI luot: rollback snapshot (giay), verify-reset
                     cua cong: tep moc da mat, goi con sot, mang ra van bi chan (tung dau do)
Khoi phuc luon chay DONG BO (LAYER4_RESET_IN_BACKGROUND=0) de bang chung nam trong bao cao luot do.
"""
import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner.dynamic_features import score_family_c  # noqa: E402
from scanner.layer4_compare import compare_runs  # noqa: E402

DRIVERS = ("monkey", "scripted", "agent")
ALLOWED_DRIVERS = DRIVERS + ("hybrid",)   # hybrid: cau hinh chinh thuc cua web, khong vao mac dinh
FRIDA_MODES = ("on", "off")
MAX_APKS = 500
APK_SUFFIXES = (".apk", ".apks", ".xapk")   # .apks/.xapk: goi tach, run_sample.py giai nen va cai ca bo
MARGIN_S = 60
LABEL_DIRS = {"benign": "benign", "sach": "benign", "clean": "benign",
              "malicious": "malicious", "malware": "malicious", "doc": "malicious"}
# capability khong tinh la "hanh vi" khi dem do phu (nen, khong phan biet driver)
BACKGROUND_CAPS = {"network_activity", "component_disable", "anti_analysis_evasion"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def label_of(path, labels):
    for part in reversed(Path(path).parent.parts):
        lab = LABEL_DIRS.get(part.lower())
        if lab:
            return lab
    return labels.get("default", "unknown")


def load_labels(path):
    out = {}
    if not path:
        return out
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            sha = (row.get("sha256") or "").strip().lower()
            if len(sha) == 64:
                out[sha] = (row.get("label") or "unknown").strip()[:40]
    return out


def find_apks(apk_dir, apks):
    found = []
    if apk_dir:
        found += sorted(p for p in Path(apk_dir).rglob("*") if p.is_file() and p.suffix.lower() in APK_SUFFIXES)
    found += [Path(p) for p in apks or []]
    seen, out = set(), []
    for p in found:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            out.append(p)
    return out


def plan_runs(samples, drivers, frida_modes):
    """[(sample, driver, frida)] - mau ngoai cung de mot mau chay xong ca bo truoc mau sau."""
    return [(s, d, f) for s in samples for d in drivers for f in frida_modes]


def run_key(sha, driver, frida):
    return "%s_%s_%s" % (sha[:16], driver, frida)


def done_keys(results_path):
    keys = set()
    if results_path.exists():
        for line in results_path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("key") and row.get("outcome") != "connector_error":
                keys.add(row["key"])
    return keys


def connector_command():
    raw = os.environ.get("ANDROWALL_LAYER4_COMMAND")
    if raw and raw.strip():
        cmd = json.loads(raw)
        if not isinstance(cmd, list) or not cmd or any(not isinstance(x, str) or not x for x in cmd):
            raise ValueError("ANDROWALL_LAYER4_COMMAND phai la mang JSON cac doi so")
        return cmd
    return [sys.executable, str(ROOT / "web" / "layer4_connector.py")]


def run_env(driver, frida, duration, base=None):
    env = dict(os.environ if base is None else base)
    env.update(LAYER4_DRIVER=driver, LAYER4_DURATION=str(duration),
               LAYER4_FRIDA=frida, LAYER4_FRIDA_FALLBACK="0", LAYER4_HOOK_RETRY="0",
               LAYER4_RESET_IN_BACKGROUND="0")
    return env


def timeout_for(env):
    from web.layer4_connector import budget_s     # chi import khi chay that (can fcntl/Linux)
    return budget_s(env) + MARGIN_S


def reset_rounds(report):
    """Cac vong khoi phuc trong mot bao cao (truoc luot neu sandbox chua sach, sau luot)."""
    rounds = []
    pre = report.get("auto_pre_reset")
    if isinstance(pre, dict):
        rounds.append(("truoc_luot", {"status": "auto_" + str(pre.get("status")), "auto": pre}))
    for when, key in (("sau_luot", "reset"),):
        r = report.get(key)
        if isinstance(r, dict):
            rounds.append((when, r))
    out = []
    for when, r in rounds:
        auto = r.get("auto") if isinstance(r.get("auto"), dict) else {}
        ev = auto.get("evidence") if isinstance(auto.get("evidence"), dict) else {}
        probes = ev.get("probes") or []
        out.append({
            "when": when,
            "reset_status": str(r.get("status") or "")[:30],
            "auto_status": str(auto.get("status") or "")[:30] or None,
            "snapshot": str(auto.get("snapshot") or "")[:40] or None,
            "rollback_s": auto.get("rollback_s"),
            "total_s": auto.get("seconds"),
            "verify_tries": auto.get("tries"),
            "finished_at": str(auto.get("finished_at") or "")[:30] or None,
            "canary": ev.get("canary"),
            "packages_left": len(ev.get("packages_left") or []),
            "isolation": ev.get("isolation"),
            "probes_blocked": "%d/%d" % (sum(1 for p in probes if p.get("tcp_exit") not in (0, None)
                                             and p.get("icmp_exit") != 0), len(probes)) if probes else None,
            "reason": str(auto.get("reason") or "")[:200] or None,
        })
    return out


def reset_ok(rnd):
    return (rnd["reset_status"] in ("auto_verified", "completed")
            and (rnd["reset_status"] == "completed"
                 or (rnd["canary"] == "gone" and rnd["packages_left"] == 0 and rnd["isolation"] == "blocked")))


def summarize_run(report):
    """Dong ket qua (khong chua su kien tho) tu mot bao cao cua bo chay."""
    fc = score_family_c(report)
    obs = report.get("observed") if isinstance(report.get("observed"), dict) else {}
    aa = report.get("anti_analysis") if isinstance(report.get("anti_analysis"), dict) else {}
    dropped = report.get("dropped_files") if isinstance(report.get("dropped_files"), list) else []
    agent = report.get("agent_trace") if isinstance(report.get("agent_trace"), dict) else {}
    monkey = report.get("monkey") if isinstance(report.get("monkey"), dict) else {}
    caps = sorted({e["capability"] for e in fc.get("evidence", []) if e.get("weight", 0) > 0.05}
                  - BACKGROUND_CAPS) if fc.get("available") else []
    return {
        "status": str(report.get("status") or ""),
        "available": bool(fc.get("available")),
        "score": fc.get("score"),
        "behaviour": bool(caps),
        "capabilities": caps,
        "event_count": report.get("event_count") if type(report.get("event_count")) is int else 0,
        "anti_suspected": aa.get("suspected") is True,
        "anti_signals": [str(x)[:40] for x in (aa.get("signals") or [])][:6],
        "alive_ratio": obs.get("alive_ratio"),
        "endpoints": len(obs.get("net_endpoints") or []),
        "dropped": len(dropped),
        "dropped_yara_hits": sum(len(f.get("yara") or []) for f in dropped if isinstance(f, dict)),
        "agent_steps": agent.get("step_count"),
        "agent_screens": agent.get("distinct_screens"),
        "monkey_events": monkey.get("events_injected"),
        "reset": str((report.get("reset") or {}).get("status") or "") if isinstance(
            report.get("reset"), dict) else "",
        "reset_evidence": reset_rounds(report),
    }


def execute(plan, out, duration, labels, runner=subprocess.run, clock=time.monotonic, log=print):
    """Chay tung luot qua bo ket noi. Dung lai neu sandbox ban/khong sach (khong chay tiep tren
    may chua khoi phuc)."""
    results = out / "results.jsonl"
    rep_dir = out / "reports"
    rep_dir.mkdir(parents=True, exist_ok=True)
    skip = done_keys(results)
    cmd = connector_command()
    total = len(plan)
    for i, (sample, driver, frida) in enumerate(plan, 1):
        key = run_key(sample["sha256"], driver, frida)
        if key in skip:
            continue
        env = run_env(driver, frida, duration)
        log("[%d/%d] %s %s frida=%s" % (i, total, sample["name"][:60], driver, frida))
        t0 = clock()
        row = {"key": key, "sample": sample["name"], "sha256": sample["sha256"],
               "label": sample["label"], "driver": driver, "frida": frida,
               "time": time.strftime("%Y-%m-%dT%H:%M:%S")}
        try:
            p = runner(cmd + [sample["path"], sample["sha256"]], capture_output=True,
                       timeout=timeout_for(env), env=env, encoding="utf-8", check=False)
            code, stdout, stderr = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            code, stdout, stderr = 124, "", "het han chot"
        row["seconds"] = round(clock() - t0, 1)
        report = None
        if code == 0:
            try:
                report = json.loads(stdout)
            except ValueError:
                report = None
        if not isinstance(report, dict) or report.get("layer") != 4:
            row.update(outcome="connector_error", exit=code, error=(stderr or "")[-300:])
        else:
            (rep_dir / (key + ".json")).write_text(json.dumps(report, ensure_ascii=True), encoding="utf-8")
            row.update(outcome="report", **summarize_run(report))
        with open(results, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        reset = row.get("reset", "")
        if row["outcome"] == "connector_error" or row.get("status") in (
                "sandbox_dirty", "awaiting_reset", "isolation_failed", "reset_unavailable") \
                or reset == "auto_failed":
            log("DUNG: sandbox khong san sang hoac khong khoi phuc duoc (%s %s). Kiem tra VM 101/113 "
                "roi chay lai lenh --run (cac luot da xong se duoc bo qua)."
                % (row.get("status") or row["outcome"], reset))
            return 2
    return 0


# --- tong hop ---

def load_rows(out):
    path = out / "results.jsonl"
    rows = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            rows[row.get("key")] = row           # lan chay sau cung cua mot khoa thang
    return list(rows.values())


def pct(a, b):
    return "%.0f%% (%d/%d)" % (100.0 * a / b, a, b) if b else "-"


def mean(xs):
    xs = [x for x in xs if isinstance(x, (int, float))]
    return round(sum(xs) / len(xs), 2) if xs else None


def group_table(rows):
    """Bang 1: theo driver x Frida (va theo nhan)."""
    out = []
    keys = sorted({(r["driver"], r["frida"]) for r in rows},
                  key=lambda k: (DRIVERS.index(k[0]) if k[0] in DRIVERS else 9, k[1]))
    for driver, frida in keys:
        rs = [r for r in rows if r["driver"] == driver and r["frida"] == frida]
        ok = [r for r in rs if r.get("available")]
        mal = [r for r in ok if r["label"] == "malicious"]
        ben = [r for r in ok if r["label"] == "benign"]
        out.append({
            "driver": driver, "frida": frida, "runs": len(rs),
            "usable": len(ok),
            "behaviour_rate": pct(sum(r["behaviour"] for r in ok), len(ok)),
            "malicious_detected": pct(sum(r["behaviour"] for r in mal), len(mal)),
            "benign_flagged": pct(sum(r["behaviour"] for r in ben), len(ben)),
            "mean_capabilities": mean([len(r.get("capabilities") or []) for r in ok]),
            "mean_score": mean([r.get("score") for r in ok]),
            "mean_events": mean([r.get("event_count") for r in ok]),
            "anti_suspected": pct(sum(r.get("anti_suspected") is True for r in rs if r.get("outcome") == "report"),
                                  sum(r.get("outcome") == "report" for r in rs)),
            "mean_seconds": mean([r.get("seconds") for r in rs]),
        })
    return out


def driver_coverage(rows, frida="on"):
    """Bang 2: moi mau, capability ma CHI driver nay tim ra; driver tim nhieu nhat."""
    by_sample = {}
    for r in rows:
        if r["frida"] == frida and r.get("available"):
            by_sample.setdefault(r["sha256"], {})[r["driver"]] = set(r.get("capabilities") or [])
    stats = {d: {"samples": 0, "unique_caps": 0, "best": 0} for d in DRIVERS}
    for drivers in by_sample.values():
        if len(drivers) < 2:
            continue
        top = max(len(c) for c in drivers.values())
        for d, caps in drivers.items():
            if d not in stats:
                continue
            others = set().union(*[c for o, c in drivers.items() if o != d])
            stats[d]["samples"] += 1
            stats[d]["unique_caps"] += len(caps - others)
            stats[d]["best"] += int(top > 0 and len(caps) == top)
    return stats


def frida_comparison(rows, out):
    """Bang 3: cung mau + driver, luot co Frida so voi khong Frida (scanner/layer4_compare)."""
    pairs = {}
    for r in rows:
        if r.get("outcome") == "report":
            pairs.setdefault((r["sha256"], r["driver"]), {})[r["frida"]] = r
    result = []
    for (sha, driver), modes in sorted(pairs.items()):
        if "on" not in modes or "off" not in modes:
            continue
        reps = []
        for m in ("on", "off"):
            p = out / "reports" / (modes[m]["key"] + ".json")
            try:
                reps.append(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                reps.append(None)
        cmp = compare_runs(reps[0], reps[1])
        result.append({"sha256": sha, "sample": modes["on"]["sample"], "label": modes["on"]["label"],
                       "driver": driver, "anti_suspected": modes["on"].get("anti_suspected") is True,
                       "verdict": cmp["verdict"], "reasons": "; ".join(cmp["reasons"])[:300]})
    return result


def write_summary(out):
    rows = load_rows(out)
    if not rows:
        print("Chua co ket qua trong", out / "results.jsonl")
        return 1
    groups = group_table(rows)
    cov = driver_coverage(rows)
    cmp = frida_comparison(rows, out)
    samples = {r["sha256"]: r["label"] for r in rows}
    n_label = {}
    for lab in samples.values():
        n_label[lab] = n_label.get(lab, 0) + 1

    with open(out / "summary_runs.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(groups[0].keys()))
        w.writeheader()
        w.writerows(groups)
    with open(out / "per_sample.csv", "w", newline="", encoding="utf-8") as f:
        fields = ["sample", "sha256", "label", "driver", "frida", "status", "available", "score",
                  "behaviour", "capabilities", "anti_suspected", "anti_signals", "alive_ratio",
                  "endpoints", "dropped", "dropped_yara_hits", "seconds", "outcome"]
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in sorted(rows, key=lambda r: (r["sample"], r["driver"], r["frida"])):
            w.writerow(dict(r, capabilities=" ".join(r.get("capabilities") or []),
                            anti_signals=" ".join(r.get("anti_signals") or [])))

    L = ["# Tầng 4 chạy hàng loạt — %s" % time.strftime("%d/%m/%Y %H:%M"), "",
         "Số mẫu: %d (%s). Số lượt: %d." % (len(samples), ", ".join(
             "%s %d" % (k, v) for k, v in sorted(n_label.items())), len(rows)), "",
         "Hành vi = có ít nhất một capability trọng số > 0.05, không tính kết nối mạng nền, tắt "
         "thành phần và dấu hiệu né phân tích. Trọng số là đề xuất, chưa hiệu chỉnh.", "",
         "## 1. Theo cách thao tác và chế độ Frida", "",
         "| Driver | Frida | Lượt | Dùng được | Có hành vi | Độc phát hiện | Sạch bị gắn cờ | "
         "TB capability | TB điểm C | TB sự kiện | Nghi né Frida | TB giây |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for g in groups:
        L.append("| %(driver)s | %(frida)s | %(runs)d | %(usable)d | %(behaviour_rate)s | "
                 "%(malicious_detected)s | %(benign_flagged)s | %(mean_capabilities)s | %(mean_score)s | "
                 "%(mean_events)s | %(anti_suspected)s | %(mean_seconds)s |" % g)
    L += ["", "## 2. Độ phủ giữa các driver (lượt có Frida, mẫu chạy được ≥ 2 driver)", "",
          "| Driver | Số mẫu | Capability chỉ driver này thấy | Số mẫu driver này thấy nhiều nhất |",
          "|---|---|---|---|"]
    for d in DRIVERS:
        s = cov[d]
        L.append("| %s | %d | %d | %d |" % (d, s["samples"], s["unique_caps"], s["best"]))
    L += ["", "## 3. Có Frida so với không Frida (cùng mẫu, cùng driver)", ""]
    if cmp:
        counts = {}
        for c in cmp:
            counts[c["verdict"]] = counts.get(c["verdict"], 0) + 1
        L.append("Kết luận: " + ", ".join("%s %d" % kv for kv in sorted(counts.items()))
                 + " (trên %d cặp)." % len(cmp))
        sus = [c for c in cmp if c["anti_suspected"]]
        if sus:
            hit = sum(c["verdict"] == "evasion_observed" for c in sus)
            L.append("Trong %d cặp mà lượt có Frida bị nghi né, %d cặp hành xử khác khi bỏ Frida." % (len(sus), hit))
        L += ["", "| Mẫu | Nhãn | Driver | Nghi né | Kết luận | Lý do |", "|---|---|---|---|---|---|"]
        for c in cmp:
            L.append("| %s | %s | %s | %s | %s | %s |" % (c["sample"][:40], c["label"], c["driver"],
                                                       "có" if c["anti_suspected"] else "",
                                                       c["verdict"], c["reasons"].replace("|", "/")))
    else:
        L.append("Chưa có cặp có/không Frida nào.")
    ev_rows = []
    for r in sorted(rows, key=lambda r: r.get("time") or ""):
        for rnd in r.get("reset_evidence") or []:
            ev_rows.append(dict(rnd, key=r["key"], sample=r["sample"], sha256=r["sha256"], label=r["label"],
                                driver=r["driver"], frida=r["frida"], run_time=r.get("time"),
                                verified=reset_ok(rnd)))
    ev_fields = ["run_time", "sample", "sha256", "label", "driver", "frida", "when", "reset_status",
                 "auto_status", "snapshot", "rollback_s", "total_s", "verify_tries", "finished_at", "canary",
                 "packages_left", "isolation", "probes_blocked", "verified", "reason"]
    with open(out / "reset_evidence.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=ev_fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(ev_rows)
    after = [e for e in ev_rows if e["when"] == "sau_luot"]
    ran = [r for r in rows if r.get("outcome") == "report" and r.get("status") not in (
        "isolation_failed", "reset_unavailable", "sandbox_dirty", "awaiting_reset", "device_unavailable")]
    L += ["", "## 4. Khôi phục VM 113 sau mỗi lượt", "",
          "Lượt đã cài APK: %d. Có vòng khôi phục sau lượt: %d; kiểm chứng sạch đủ cả ba điều kiện "
          "(tệp mốc đã mất, không còn gói lạ, mạng ra vẫn bị chặn): %d. Chi tiết: `reset_evidence.csv`."
          % (len(ran), len(after), sum(e["verified"] for e in after)), ""]
    if after:
        L += ["| Thời điểm | Mẫu | Driver | Frida | Rollback (s) | Cả vòng (s) | Tệp mốc | Gói sót | Mạng ra | Đạt |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for e in after:
            L.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s %s | %s |" % (
                e.get("finished_at") or e.get("run_time") or "", e["sample"][:30], e["driver"], e["frida"],
                e.get("rollback_s"), e.get("total_s"), e.get("canary"), e.get("packages_left"),
                e.get("isolation"), e.get("probes_blocked") or "", "có" if e["verified"] else "**không**"))
    missing = [r for r in ran if not any(x["when"] == "sau_luot" and reset_ok(x)
                                         for x in r.get("reset_evidence") or [])]
    if missing:
        L += ["", "Lượt thiếu bằng chứng khôi phục đạt: " + ", ".join(
            "%s/%s/%s" % (r["sample"][:30], r["driver"], r["frida"]) for r in missing[:20])]
    errs = [r for r in rows if r.get("outcome") != "report"]
    if errs:
        L += ["", "## Lượt lỗi bộ kết nối", ""] + ["- %s %s frida=%s: %s" % (
            r["sample"][:40], r["driver"], r["frida"], str(r.get("error") or "")[:150]) for r in errs]
    L += ["", "Giới hạn: Java hook chỉ ở lượt có Frida; lượt không Frida chỉ thấy tiến trình, socket của "
          "uid app, log và tệp thả ra. Mỗi lượt là một lần chạy với một seed; kết quả agent phụ thuộc "
          "model cục bộ đã dùng."]
    (out / "summary.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("Da ghi", out / "summary.md")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apk-dir")
    ap.add_argument("--apk", action="append", help="them tung APK (lap lai duoc)")
    ap.add_argument("--labels", help="CSV sha256,label (ghi de nhan theo thu muc)")
    ap.add_argument("--drivers", default=",".join(DRIVERS))
    ap.add_argument("--frida", default="on,off", help="on,off | on | off")
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--limit", type=int, default=None, help="chi lay N mau dau")
    ap.add_argument("--out", required=True)
    ap.add_argument("--run", action="store_true", help="chay that (mac dinh chi in ke hoach)")
    ap.add_argument("--summarize", action="store_true", help="chi tong hop tu results.jsonl")
    a = ap.parse_args(argv)
    out = Path(a.out)
    if a.summarize:
        return write_summary(out)

    drivers = [d.strip() for d in a.drivers.split(",") if d.strip()]
    modes = [m.strip() for m in a.frida.split(",") if m.strip()]
    if not drivers or any(d not in ALLOWED_DRIVERS for d in drivers):
        ap.error("--drivers chi gom %s" % ",".join(ALLOWED_DRIVERS))
    if not modes or any(m not in FRIDA_MODES for m in modes):
        ap.error("--frida chi gom on,off")
    if not 10 <= a.duration <= 600:
        ap.error("--duration 10..600")
    paths = find_apks(a.apk_dir, a.apk)
    if a.limit:
        paths = paths[:a.limit]
    if not paths:
        ap.error("khong thay APK nao")
    if len(paths) > MAX_APKS:
        ap.error("toi da %d APK moi lan" % MAX_APKS)
    labels = load_labels(a.labels)
    samples = []
    for p in paths:
        sha = sha256_file(p)
        samples.append({"path": str(p.resolve()), "name": p.name, "sha256": sha,
                        "label": labels.get(sha) or label_of(p, {})})
    plan = plan_runs(samples, drivers, modes)
    skip = done_keys(out / "results.jsonl")
    todo = [x for x in plan if run_key(x[0]["sha256"], x[1], x[2]) not in skip]
    n_label = {}
    for s in samples:
        n_label[s["label"]] = n_label.get(s["label"], 0) + 1
    print("Mau: %d (%s) | driver: %s | Frida: %s | %d s/luot" % (
        len(samples), ", ".join("%s %d" % kv for kv in sorted(n_label.items())),
        ",".join(drivers), ",".join(modes), a.duration))
    print("Luot: %d, da xong: %d, con lai: %d" % (len(plan), len(plan) - len(todo), len(todo)))
    if not a.run:
        for s, d, f in todo[:20]:
            print("  %s  %-8s frida=%s" % (s["name"][:60], d, f))
        if len(todo) > 20:
            print("  ...")
        print("Chi in ke hoach. Them --run de chay that.")
        return 0
    if str(os.environ.get("LAYER4_AUTO_RESET", "")).strip() != "1":
        print("Can LAYER4_AUTO_RESET=1 (tu rollback VM 113 sau moi mau); neu khong, moi luot sau "
              "luot dau deu bi tu choi (awaiting_reset).")
        return 2
    out.mkdir(parents=True, exist_ok=True)
    code = execute(plan, out, a.duration, labels)
    write_summary(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
