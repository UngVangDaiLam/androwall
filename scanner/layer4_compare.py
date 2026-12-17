r"""Tang 4: so sanh luot chay CO Frida va KHONG Frida cua cung mot mau (run_sample.py v0.5).

Dung chung cho scanner/dynamic_features.py (diem ho C), web (hien ket qua) va
scripts/layer4_batch.py (bang so sanh hang loat).

Ca hai luot deu co cung bo quan sat (report["observed"]): tien trinh con song bao nhieu phan
thoi gian, socket cua uid app, tep tha ra. Hook Frida chi co o luot CO Frida nen KHONG dua vao
so sanh (so su kien hook voi 0 thi luon "khac").

Ket luan (verdict):
  evasion_observed : luot khong Frida hoat dong RO hon (app chay duoc / song lau hon / mo them
                     ket noi / tha them tep) -> mau hanh xu khac khi bi Frida theo doi.
  no_difference    : hai luot giong nhau tren cac do do chung.
  inconclusive     : thieu mot trong hai luot hoac luot khong Frida khong hoan tat.
Day la bang chung ve CACH HANH XU, khong tu no chung minh mau doc (SDK chong gian lan cua app
sach cung phat hien Frida).
"""

ALIVE_GAP = 0.3          # chenh lech ty le thoi gian song toi thieu de tinh la khac


def run_metrics(report):
    """Do do chung cua mot bao cao (hoac None)."""
    if not isinstance(report, dict):
        return None
    obs = report.get("observed") if isinstance(report.get("observed"), dict) else {}
    endpoints = obs.get("net_endpoints") if isinstance(obs.get("net_endpoints"), list) else []
    dropped = report.get("dropped_files") if isinstance(report.get("dropped_files"), list) else []
    yara_hits = sum(len(f.get("yara") or []) for f in dropped if isinstance(f, dict))
    alive = obs.get("alive_ratio")
    status = str(report.get("status") or "")
    return {
        "status": status,
        "frida_mode": str(report.get("frida_mode") or "on"),
        "launched": status not in ("not_launched", "crashed_early", "install_failed", "package_unknown", ""),
        "alive_ratio": alive if isinstance(alive, (int, float)) else None,
        "first_gone_s": obs.get("first_gone_s"),
        "endpoints": sorted({"%s:%s" % (e.get("ip"), e.get("port")) for e in endpoints
                             if isinstance(e, dict)}),
        "dropped": len(dropped),
        "dropped_yara_hits": yara_hits,
    }


def compare_runs(frida_report, nofrida_report):
    """{"verdict", "reasons", "with_frida", "without_frida"}; chi doc, khong nem loi."""
    a, b = run_metrics(frida_report), run_metrics(nofrida_report)
    out = {"verdict": "inconclusive", "reasons": [], "with_frida": a, "without_frida": b}
    if a is None or b is None:
        out["reasons"].append("thiếu một trong hai lượt chạy")
        return out
    if b["status"] != "completed":
        out["reasons"].append("lượt không Frida không hoàn tất (%s)" % (b["status"] or "?"))
        return out
    reasons = []
    if not a["launched"] and b["launched"]:
        reasons.append("có Frida app không chạy được, không Frida thì chạy")
    if a["alive_ratio"] is not None and b["alive_ratio"] is not None \
            and b["alive_ratio"] - a["alive_ratio"] >= ALIVE_GAP:
        reasons.append("tiến trình sống %.0f%% thời gian khi không Frida so với %.0f%% khi có Frida"
                       % (b["alive_ratio"] * 100, a["alive_ratio"] * 100))
    extra = [e for e in b["endpoints"] if e not in a["endpoints"]]
    if extra:
        reasons.append("không Frida mở thêm %d kết nối (%s)" % (len(extra), ", ".join(extra[:3])))
    if b["dropped"] > a["dropped"] or b["dropped_yara_hits"] > a["dropped_yara_hits"]:
        reasons.append("không Frida thả thêm tệp (%d so với %d; khớp YARA %d so với %d)"
                       % (b["dropped"], a["dropped"], b["dropped_yara_hits"], a["dropped_yara_hits"]))
    out["reasons"] = reasons
    out["verdict"] = "evasion_observed" if reasons else "no_difference"
    return out
