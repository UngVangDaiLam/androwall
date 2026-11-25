"""Bound the complete local APK analysis in one child process.

ZIP preflight, model loading, layer 1, and layers 2/3 share one deadline.
The child only reads APK data; it never installs/executes an APK or uses MobSF.
"""
import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from scanner.analysis_runner import preflight, unavailable_report
from scanner.progress import PROGRESS_ENV, Timeline, emit as _emit_worker_progress

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TIMEOUT = 180


def _watch_progress(path, callback, stop_event, timeline=None):
    """Forward worker progress while subprocess.run is blocking this request."""
    offset = 0
    while not stop_event.wait(0.08):
        offset = _drain_progress(path, callback, offset, timeline)
    _drain_progress(path, callback, offset, timeline)


def _drain_progress(path, callback, offset, timeline=None):
    """Doc cac dong moi cua file tien trinh. Dong dang ghi do (chua co xuong dong) de lai lan sau."""
    try:
        with open(path, "rb") as stream:
            stream.seek(offset)
            while True:
                line = stream.readline()
                if not line.endswith(b"\n"):
                    break
                offset = stream.tell()
                try:
                    event = json.loads(line.decode("utf-8"))
                    stage, message = event.get("stage", "working"), event.get("message", "")
                except (ValueError, TypeError, AttributeError):
                    continue
                if timeline is not None:
                    timeline.add(event)
                if callable(callback):
                    try:
                        callback(stage, message)
                    except Exception:
                        pass  # loi cua noi nhan khong duoc lam hong luot quet
            return offset
    except OSError:
        return offset


def _package_summary(path):
    """So lieu nho ve goi ZIP cho giao dien (sau khi preflight da gioi han kich thuoc)."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
        return {"zip_entries": len(members),
                "dex_files": sum(1 for m in members if m.filename.endswith(".dex") and "/" not in m.filename),
                "native_libs": sum(1 for m in members if m.filename.startswith("lib/") and m.filename.endswith(".so")),
                "unpacked_mb": round(sum(m.file_size for m in members) / 1048576, 1),
                "size_mb": round(path.stat().st_size / 1048576, 2)}
    except Exception:
        return {}


def _layer_facts(layer):
    if not isinstance(layer, dict):
        return {}
    return {"status": layer.get("status"), "finding_count": layer.get("finding_count"),
            "methods_scanned": layer.get("methods_scanned"),
            "analysis_errors": layer.get("analysis_errors"), "truncated": bool(layer.get("truncated"))}


def failed_result(reason, filename, status="unavailable", http_status=503):
    return {
        "success": False, "type": "apk", "filename": filename,
        "error": reason, "analysis_incomplete": True,
        "incomplete_reasons": [reason], "analysis_status": status,
        "http_status": http_status, "label": "Không xác định", "class": None,
        "confidence": None, "probabilities": {}, "all_probabilities": {},
        "deep": unavailable_report(reason), "deep_error": reason,
        "verdict": {"verdict": "CHƯA ĐỦ BẰNG CHỨNG — cần kiểm tra thêm",
                    "level": "unknown", "final_score": None, "rule_score": None,
                    "ml_risk": None, "engines_agree": None},
        "apk_executed": False,
    }


def _analyze_in_worker(path, filename):
    # All APK parsing and model loading happen after preflight in this child.
    _emit_worker_progress("preflight_started", "Đang kiểm tra cấu trúc và giới hạn tệp APK",
                          "preflight", None, "started")
    try:
        inventory = preflight(path)
    except Exception as exc:
        _emit_worker_progress("preflight_failed", "APK không vượt qua kiểm tra đầu vào",
                              "preflight", None, "failed", error_type=type(exc).__name__)
        return failed_result(f"Preflight: {type(exc).__name__}: {exc}", filename,
                             "rejected", 422)
    _emit_worker_progress("preflight_completed", "Cấu trúc APK hợp lệ; bắt đầu đọc đặc trưng",
                          "preflight", None, "completed", **_package_summary(path))
    from scanner.deep_analysis import analyze_deep, combine_verdict
    _emit_worker_progress("layer1_started", "Tầng 1 đang trích đặc trưng và chạy mô hình",
                          "layer1", None, "started")
    try:
        from scanner.detect_and_classify import MalwareDetector
        _emit_worker_progress("layer1_load", "Đang nạp mô hình Tầng 1", "layer1", "load", "started")
        detector = MalwareDetector()
        _emit_worker_progress("layer1_load", "Đã nạp mô hình và lược đồ đặc trưng", "layer1", "load",
                              "completed", features_in_schema=len(getattr(detector, "feature_names", []) or []),
                              classes=len(getattr(detector, "class_names", []) or []))
        result = detector.analyze_apk(str(path), filename)
    except Exception as exc:
        result = {"success": False, "error": f"Tầng 1: {type(exc).__name__}: {exc}"}
    if not result.get("success"):
        # Missing ML/model must not prevent independent layer 2/3 evidence.
        reason = result.get("error", "Tầng 1 không khả dụng")
        result = {"success": True, "type": "apk", "filename": filename,
                  "analysis_incomplete": True, "incomplete_reasons": [reason],
                  "label": "Không xác định", "class": None, "confidence": None,
                  "probabilities": {}, "all_probabilities": {}, "notes": [reason]}
        _emit_worker_progress("layer1_unavailable", "Tầng 1 chưa xác định; tiếp tục phân tích mã độc lập",
                              "layer1", None, "skipped")
    elif result.get("analysis_incomplete"):
        _emit_worker_progress("layer1_completed", "Tầng 1 không dự đoán: không đủ dữ liệu DEX",
                              "layer1", None, "skipped",
                              manifest_tampered=result.get("manifest_tampered"),
                              zip_tampered=result.get("zip_tampered"))
    else:
        _emit_worker_progress("layer1_completed", "Tầng 1 đã hoàn tất", "layer1", None, "completed",
                              label=result.get("label"), confidence=result.get("confidence"),
                              features_present=result.get("feature_count"),
                              manifest_tampered=result.get("manifest_tampered"),
                              zip_tampered=result.get("zip_tampered"))
    _emit_worker_progress("layers_started", "Tầng 2 và Tầng 3 đang đọc mã, tài nguyên và API",
                          "layer2", None, "started")
    deep = analyze_deep(str(path))
    for name in ("layer2", "layer3"):
        facts = _layer_facts(deep.get(name))
        _emit_worker_progress(f"{name}_completed",
                              f"Tầng {name[-1]}: {facts.get('finding_count')} phát hiện",
                              name, None, "completed" if facts.get("status") == "completed" else "skipped",
                              **facts)
    _emit_worker_progress("layers_completed", "Tầng 2 và Tầng 3 đã hoàn tất đối chiếu bằng chứng")
    result["deep"] = deep
    result["apk_inventory"] = inventory
    result["sha256"] = deep["info"]["sha256"]
    result["version"] = deep["info"]["version_name"]
    reliable = not (result.get("unreliable") or result.get("analysis_incomplete"))
    # Keep the existing combination inputs; never sum layer2/layer3 scores here.
    verdict = combine_verdict(result.get("class") or "1", result.get("confidence") or 0,
                              deep["rule_score"], ml_reliable=reliable)
    incomplete = not reliable or any(deep[name]["status"] != "completed"
                                     for name in ("layer2", "layer3"))
    result["layers_incomplete"] = any(deep[name]["status"] != "completed"
                                      for name in ("layer2", "layer3"))
    result["analysis_status"] = "partial" if incomplete else "completed"
    if incomplete and verdict["level"] == "safe":
        verdict.update(verdict="CHƯA ĐỦ BẰNG CHỨNG — cần kiểm tra thêm",
                       level="unknown", final_score=None)
    result["verdict"] = verdict
    # Tang 5 (phuong phap chinh cua de cuong): xac nhan cheo theo ho bang chung A/B/C.
    # CHI THEM khoi 'arbiter'; khong doi 'verdict' (combine_verdict) va khong dung no lam dau vao.
    _emit_worker_progress("arbiter_started", "Tầng 5 đang gom bằng chứng theo họ A/B/C",
                          "layer5", "family", "started")
    try:
        from scanner.family_arbiter import arbitrate, build_context
        from scanner.family_scores import score_family_b
        family_b = deep.get("family_b") or score_family_b(deep["layer2"], deep["layer3"])
        # Ngu canh lay tu bao cao tinh; nguon cai/thoi gian dung can ADB (device=...) - chua co.
        arbiter = arbitrate(result if reliable else None, family_b, None,
                            context=build_context(deep))
        if incomplete and arbiter["level"] == "safe":
            arbiter.update(level="unknown", verdict="CHƯA ĐỦ BẰNG CHỨNG — cần kiểm tra thêm")
        arbiter["analysis_incomplete"] = bool(incomplete)   # add_family_c ap lai khi Tang 4 xong
        result["arbiter"] = arbiter
        _emit_worker_progress("arbiter_completed", "Tầng 5: xác nhận chéo theo họ bằng chứng",
                              "layer5", "family", "completed", level=arbiter.get("level"),
                              families_over=", ".join(arbiter.get("families_over") or []) or "không có",
                              families_absent=", ".join(arbiter.get("families_absent") or []) or "không có")
    except Exception as exc:
        result["arbiter"] = {"error": f"Không tính được trọng tài theo họ ({type(exc).__name__})."}
        _emit_worker_progress("arbiter_failed", "Tầng 5: không tính được trọng tài theo họ",
                              "layer5", "family", "failed", error_type=type(exc).__name__)
    result["apk_executed"] = False
    _emit_worker_progress("report_started", "Đang tổng hợp kết quả và bằng chứng",
                          "report", None, "started")
    return result


def run_apk_analysis(apk_path, filename=None, timeout=DEFAULT_TIMEOUT, progress=None, timeline=None):
    """Return one stable report, including on timeout, without parsing in the caller.

    progress(stage, message): moc tien trinh kieu cu. timeline: scanner.progress.Timeline de nhan
    moc co cau truc ngay khi worker phat (giao dien doc truc tiep). Bao cao luon co "timeline",
    ke ca khi worker het gio hoac chet: do la cac moc da nhan duoc cho toi luc do.
    """
    path = Path(apk_path).resolve()
    filename = filename or path.name
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Thời gian phân tích phải là số hữu hạn lớn hơn 0")
    if timeline is None:
        timeline = Timeline()
    started = time.monotonic()
    progress_path = None
    progress_stop = None
    progress_thread = None
    try:
        # Cheap metadata check only; even ZIP directory parsing stays in the child.
        if path.stat().st_size > 500 * 1024 * 1024:
            rejected = failed_result("APK vượt giới hạn 500 MiB", filename, "rejected", 413)
            timeline.mark("rejected_size", "APK vượt giới hạn 500 MiB", "receive", None, "failed")
            rejected["timeline"] = timeline.export()
            return rejected
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
        env.pop(PROGRESS_ENV, None)
        handle, progress_path = tempfile.mkstemp(prefix="droidguard-progress-", suffix=".jsonl")
        os.close(handle)
        env[PROGRESS_ENV] = progress_path
        progress_stop = threading.Event()
        progress_thread = threading.Thread(
            target=_watch_progress,
            args=(progress_path, progress if callable(progress) else None, progress_stop, timeline),
            name="apk-progress-forwarder",
            daemon=True,
        )
        progress_thread.start()
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        process = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "scanner.pipeline_runner",
             str(path), "--worker", "--filename", filename],
            cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, check=True, **options)
        result = json.loads(process.stdout.decode("utf-8"))
        if not isinstance(result, dict) or type(result.get("success")) is not bool:
            raise ValueError("Worker trả báo cáo không hợp lệ")
        if not all(isinstance(result.get("deep", {}).get(name), dict)
                   for name in ("layer2", "layer3")):
            raise ValueError("Worker thiếu báo cáo Tầng 2/3")
    except subprocess.TimeoutExpired:
        result = failed_result(f"Quá thời gian phân tích toàn bộ {timeout:g} giây; worker đã dừng",
                               filename, "timeout", 504)
        failure = ("worker_timeout", f"Worker bị dừng sau {timeout:g} giây")
    except Exception as exc:
        result = failed_result(f"{type(exc).__name__}: {exc}", filename)
        failure = ("worker_failed", f"Worker không trả báo cáo hợp lệ ({type(exc).__name__})")
    else:
        failure = None
    finally:
        if progress_stop is not None:
            progress_stop.set()
        if progress_thread is not None:
            progress_thread.join(timeout=1)
        if progress_path:
            with contextlib.suppress(OSError):
                os.unlink(progress_path)
    if failure:
        # Gan loi vao nut dang chay do khi worker dung, de giao dien chi dung cho bi dung.
        timeline.mark(failure[0], failure[1], _running_node(timeline), None, "failed")
    result["analysis_seconds"] = round(time.monotonic() - started, 3)
    result["analysis_timeout_seconds"] = timeout
    result["timeline"] = timeline.export()
    return result


def _running_node(timeline):
    """Nut cuoi cung da 'started' ma chua co moc ket thuc o muc nut; mac dinh la nut tiep nhan."""
    open_nodes = []
    for event in timeline.events:
        node = event.get("node")
        if not node or event.get("step"):
            continue
        if event["state"] == "started" and node not in open_nodes:
            open_nodes.append(node)
        elif event["state"] in ("completed", "failed", "skipped") and node in open_nodes:
            open_nodes.remove(node)
    return open_nodes[-1] if open_nodes else "receive"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    parser.add_argument("--filename")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--output")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        try:
            with contextlib.redirect_stdout(sys.stderr):
                from loguru import logger
                logger.remove()
                report = _analyze_in_worker(Path(args.apk), args.filename or Path(args.apk).name)
        except Exception as exc:
            report = failed_result(f"{type(exc).__name__}: {exc}", args.filename or Path(args.apk).name)
    else:
        report = run_apk_analysis(args.apk, args.filename, args.timeout)
    content = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
    if args.output:
        Path(args.output).write_text(content, encoding="utf-8")
    else:
        print(content)
    if not args.worker and report.get("analysis_status") != "completed":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
