r"""Ve hinh cho bao cao tu ket qua da co (khong train, khong doc APK).

  1. Ma tran nham lan 9 lop cua Tang 1 tren OOF (5 fold theo nhom, tap phat trien).
  2. Duong cong nguong "Ma doc - chua xac dinh loai": ti le giu lai vs do chinh xac nhom.
  3. So sanh cac cach ket hop o Tang 5 (precision / recall / bao dong gia).
  4. Do quan trong dac trung (gain) cua model Tang 1 dang trien khai: top 20.

Chay: .\venv\Scripts\python.exe -X utf8 scripts\make_report_figures.py
Ket qua: docs/hinh/*.png
"""
import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORDER = ["Benign", "Banking", "SMS", "Spyware", "RAT", "Dropper", "Adware", "Riskware", "Ransomware"]


def oof_predictions(oof):
    pcols = [c for c in oof.columns if c.startswith("p_")]
    classes = [c[2:] for c in pcols]
    probs = oof[pcols].to_numpy(dtype=float)
    pred = np.array(classes)[probs.argmax(axis=1)]
    return classes, probs, pred


def confusion(labels, pred, order):
    m = pd.crosstab(pd.Series(labels, name="that"), pd.Series(pred, name="du_doan"))
    return m.reindex(index=order, columns=order, fill_value=0)


def fig_confusion(oof, out):
    _, _, pred = oof_predictions(oof)
    order = [c for c in ORDER if c in set(oof.label)]
    m = confusion(oof.label.to_numpy(), pred, order)
    norm = m.div(m.sum(axis=1).replace(0, 1), axis=0)
    fig, ax = plt.subplots(figsize=(9, 7.5))
    im = ax.imshow(norm.to_numpy(), cmap="Blues", vmin=0, vmax=1)
    for i in range(len(order)):
        for j in range(len(order)):
            v, n = norm.iat[i, j], m.iat[i, j]
            if n:
                ax.text(j, i, "%.2f\n(%d)" % (v, n), ha="center", va="center", fontsize=7.5,
                        color="white" if v > 0.55 else "black")
    ax.set_xticks(range(len(order)), order, rotation=40, ha="right")
    ax.set_yticks(range(len(order)), ["%s (n=%d)" % (c, m.loc[c].sum()) for c in order])
    ax.set_xlabel("Dự đoán")
    ax.set_ylabel("Nhãn thật")
    acc = float(np.trace(m.to_numpy()) / m.to_numpy().sum())
    ax.set_title("Tầng 1 – ma trận nhầm lẫn 9 lớp (OOF 5 fold theo nhóm, n=%d, accuracy %.3f)" % (len(oof), acc),
                 fontsize=10)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="Tỉ lệ theo hàng (recall)")
    fig.tight_layout()
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return {"n": int(len(oof)), "accuracy": round(acc, 4)}


def threshold_curve(oof):
    """Tren mau that su doc VA duoc du doan la doc: xac suat nhom lon nhat va dung/sai."""
    classes, probs, pred = oof_predictions(oof)
    mal = (oof.label.to_numpy() != "Benign") & (pred != "Benign")
    conf = probs[mal].max(axis=1)
    correct = pred[mal] == oof.label.to_numpy()[mal]
    taus = np.round(np.arange(0.30, 0.991, 0.01), 2)
    rows = []
    for t in taus:
        keep = conf >= t
        rows.append((t, keep.mean(), correct[keep].mean() if keep.any() else np.nan))
    return pd.DataFrame(rows, columns=["tau", "giu_lai", "do_chinh_xac"]), int(mal.sum()), float(correct.mean())


def fig_threshold(oof, tau, out):
    df, n, base = threshold_curve(oof)
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(df.tau, df.giu_lai, label="Tỉ lệ được gán nhóm (giữ lại)", color="#2b6cb0")
    ax.plot(df.tau, df.do_chinh_xac, label="Độ chính xác nhóm trên phần giữ lại", color="#c05621")
    ax.axhline(base, color="#c05621", ls=":", lw=1, label="Độ chính xác khi không dùng ngưỡng (%.3f)" % base)
    if tau:
        r = df.iloc[(df.tau - tau).abs().argmin()]
        ax.axvline(tau, color="gray", ls="--", lw=1)
        ax.annotate("τ = %.2f\ngiữ %.1f%%, đúng %.3f" % (tau, 100 * r.giu_lai, r.do_chinh_xac),
                    (tau, r.giu_lai), xytext=(tau - 0.2, 0.5), fontsize=9,
                    arrowprops=dict(arrowstyle="->", color="gray"))
    ax.set_xlabel("Ngưỡng xác suất nhóm τ")
    ax.set_ylim(0, 1.02)
    ax.set_title("Ngưỡng 'Mã độc – chưa xác định loại' (OOF, %d mẫu độc được dự đoán là độc)" % n, fontsize=10)
    ax.legend(loc="lower left", fontsize=8.5)
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return {"n": n, "baseline_accuracy": round(base, 4)}


FUSION_METHODS = [
    "Tầng 1 đơn lẻ (họ A)", "Tầng 2+3 đơn lẻ (họ B)", "HOẶC", "Xác nhận chéo: từ Đáng ngờ",
    "Bỏ phiếu có trọng số (baseline)", "Logistic Regression (học)",
]


def fig_fusion(csv_path, n_label, out):
    df = pd.read_csv(csv_path).set_index("method")
    df = df.loc[[m for m in FUSION_METHODS if m in df.index]]
    x = np.arange(len(df))
    w = 0.27
    fig, ax = plt.subplots(figsize=(10, 5))
    for k, (col, name, color) in enumerate([("precision", "Precision", "#2b6cb0"),
                                            ("recall", "Recall", "#2f855a"),
                                            ("fpr", "Báo động giả (FPR)", "#c53030")]):
        bars = ax.bar(x + (k - 1) * w, df[col], w, yerr=df.get(col + "_std"), label=name, color=color,
                      capsize=2)
        for b, v in zip(bars, df[col]):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.015, "%.2f" % v, ha="center", fontsize=7)
    ax.set_xticks(x, [m.replace(" (", "\n(") for m in df.index], fontsize=8)
    ax.set_ylim(0, 1.18)
    ax.set_title("Tầng 5 – so sánh cách kết hợp họ A + B (%s; CV nhóm 5 fold × 5 lần)" % n_label, fontsize=10)
    ax.legend(fontsize=8.5, loc="upper center", ncol=3)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return {"methods": list(df.index)}


def fig_importance(model_path, schema_path, out, top=20):
    import joblib
    model = joblib.load(model_path)
    with open(schema_path, encoding="utf-8") as f:
        names = json.load(f)
    gain = model.get_booster().get_score(importance_type="gain")
    # XGBoost dat ten f0, f1... khi train bang mang numpy; doi ve ten dac trung theo schema
    named = {}
    for k, v in gain.items():
        name = names[int(k[1:])] if k.startswith("f") and k[1:].isdigit() and int(k[1:]) < len(names) else k
        named[name] = v
    total = sum(named.values()) or 1.0
    s = pd.Series(named).div(total).sort_values(ascending=False).head(top)[::-1]
    fig, ax = plt.subplots(figsize=(8, 7))
    colors = ["#2b6cb0" if n.startswith("perm__") else "#2f855a" if n.startswith("api__")
              else "#c05621" if n.startswith("opcode__") else "#718096" for n in s.index]
    ax.barh(range(len(s)), s.to_numpy(), color=colors)
    ax.set_yticks(range(len(s)), s.index, fontsize=8)
    ax.set_xlabel("Tỉ lệ gain trên tổng (XGBoost)")
    ax.set_title("Tầng 1 – %d đặc trưng quan trọng nhất (model 9 lớp đang triển khai)\n"
                 "xanh dương: quyền · xanh lá: API · cam: opcode · xám: khác" % len(s), fontsize=10)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out, dpi=160)
    plt.close(fig)
    return {"top5": list(s.index[::-1][:5]), "n_features": len(names)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oof", default=os.path.join(ROOT, "dataset", "processed", "oof_layer1_8nhom.csv"))
    ap.add_argument("--threshold", default=os.path.join(ROOT, "models", "static_group_threshold.json"))
    ap.add_argument("--fusion", default=os.path.join(ROOT, "reports", "layer5_9lop_302B_20261211",
                                                    "fusion_metrics_cv.csv"))
    ap.add_argument("--fusion-label", default="302 mẫu: sạch 100, độc 202")
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "docs", "hinh"))
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    oof = pd.read_csv(a.oof)
    tau = None
    if os.path.exists(a.threshold):
        with open(a.threshold, encoding="utf-8") as f:
            tau = float(json.load(f).get("threshold"))
    info = {
        "confusion": fig_confusion(oof, os.path.join(a.out_dir, "tang1_ma_tran_nham_lan_oof.png")),
        "threshold": fig_threshold(oof, tau, os.path.join(a.out_dir, "tang1_nguong_chua_xac_dinh.png")),
    }
    if os.path.exists(a.fusion):
        info["fusion"] = fig_fusion(a.fusion, a.fusion_label, os.path.join(a.out_dir, "tang5_so_sanh_ket_hop.png"))
    info["importance"] = fig_importance(os.path.join(ROOT, "models", "static_model.pkl"),
                                        os.path.join(ROOT, "models", "static_feature_schema.json"),
                                        os.path.join(a.out_dir, "tang1_dac_trung_quan_trong.png"))
    print(json.dumps(info, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
