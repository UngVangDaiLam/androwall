r"""Do khoang cach goi ham (do thi goi tinh Androguard) giua ham nguon va ham dich cua cac
luong ro ri ra mang KHAC HAM trong TaintBench. Dung de chon pham vi rule lien ham Tang 3 (23/11).

Phan loai moi luong: goi_truc_tiep_1 (A goi B hoac B goi A), goi_2_buoc, cung_ham_goi_chung
(mot ham C goi ca A va B), qua_truong (A ghi truong ma B doc), xa_hon, khong_tim_thay_ham
(ten ham trong nhan khong co trong DEX, vd lop an danh). Chi doc tinh, khong chay APK.

CHAY:
  .\venv\Scripts\python.exe scripts\layer3_taintbench_call_distance.py D:\Malware\taintbench reports\layer3_taintbench_khoangcach.json
"""
import json, sys
from collections import Counter, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
tb, out = Path(sys.argv[1]), sys.argv[2]
sys.path.insert(0, str(ROOT))
from scripts.eval_layer3_taintbench import APPS, load_flows, method_key  # noqa
from loguru import logger
logger.remove()
from androguard.misc import AnalyzeAPK


def bfs(adj, start, goal, limit=3):
    if start == goal:
        return 0
    seen, q = {start}, deque([(start, 0)])
    while q:
        n, d = q.popleft()
        if d >= limit:
            continue
        for m in adj.get(n, ()):
            if m == goal:
                return d + 1
            if m not in seen:
                seen.add(m); q.append((m, d + 1))
    return None


rows, tally = [], Counter()
for name in APPS:
    flows = [f for f in load_flows(tb / "findings" / (name + ".json")) if f["kind"] == "network" and not f["same_method"]]
    if not flows:
        continue
    _, _, dx = AnalyzeAPK(str(tb / "apk" / (name + ".apk")))
    fwd, back, writes, reads = {}, {}, {}, {}
    internal = set()
    for m in dx.get_methods():
        if m.is_external():
            continue
        raw = m.get_method()
        k = method_key(str(raw.get_class_name()), str(raw.get_name()) + "(")
        internal.add(k)
        for _, callee, _ in m.get_xref_to():
            if callee.is_external():
                continue
            c = callee.get_method()
            ck = method_key(str(c.get_class_name()), str(c.get_name()) + "(")
            fwd.setdefault(k, set()).add(ck); back.setdefault(ck, set()).add(k)
    for f in dx.get_fields():
        fk = str(f.get_field().get_class_name()) + "->" + str(f.get_field().get_name())
        for _, meth in f.get_xref_write():
            raw = meth.get_method() if hasattr(meth, "get_method") else meth
            writes.setdefault(method_key(str(raw.get_class_name()), str(raw.get_name()) + "("), set()).add(fk)
        for _, meth in f.get_xref_read():
            raw = meth.get_method() if hasattr(meth, "get_method") else meth
            reads.setdefault(method_key(str(raw.get_class_name()), str(raw.get_name()) + "("), set()).add(fk)
    for fl in flows:
        s, k = fl["source_method"], fl["sink_method"]
        r = {"app": name, "id": fl["id"], "source": "%s.%s" % s, "sink": "%s.%s" % k,
             "source_api": fl["source_api"], "found": s in internal and k in internal,
             "src_calls_sink": bfs(fwd, s, k), "sink_calls_src": bfs(fwd, k, s),
             "common_caller": bool(back.get(s, set()) & back.get(k, set())),
             "shared_field": bool(writes.get(s, set()) & reads.get(k, set()))}
        best = min([d for d in (r["src_calls_sink"], r["sink_calls_src"]) if d] or [None], key=lambda x: x or 99)
        r["class"] = ("khong_tim_thay_ham" if not r["found"] else
                      "goi_truc_tiep_1" if best == 1 else "goi_2_buoc" if best == 2 else
                      "cung_ham_goi_chung" if r["common_caller"] else
                      "qua_truong" if r["shared_field"] else "xa_hon")
        tally[r["class"]] += 1
        rows.append(r)
    print(name, len(flows), flush=True)
Path(out).write_text(json.dumps({"tally": tally, "flows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps(tally, ensure_ascii=False))
