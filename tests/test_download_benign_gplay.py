r"""Kiem tra download_benign_gplay.py bang APK gia va HTTP gia (khong can mang, khong can khoa).

Chay:  .\venv\Scripts\python.exe -B tests\test_download_benign_gplay.py -v
"""
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import download_benign_gplay as m


def fake_apk(tag=b"x"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"manifest-" + tag)
        z.writestr("classes.dex", b"dex-" + tag)
    return buf.getvalue()


def fake_xapk(pkg="com.a.b", with_manifest=True):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        if with_manifest:
            z.writestr("manifest.json", json.dumps({"package_name": pkg}))
        z.writestr("config.arm64_v8a.apk", fake_apk(b"split") + b"0" * 5000)
        z.writestr((pkg if with_manifest else "base") + ".apk", fake_apk(b"base"))
    return buf.getvalue()


class Resp:
    def __init__(self, status=200, body=b"", js=None):
        self.status_code, self._body, self._js = status, body, js

    def iter_content(self, n):
        for i in range(0, len(self._body), n):
            yield self._body[i:i + n]

    def json(self):
        if self._js is None:
            raise ValueError("khong phai json")
        return self._js


class Session:
    """routes: ham (url) -> Resp. Ghi lai moi lan goi."""
    def __init__(self, route):
        self.route, self.calls = route, []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.route(url)


def vt_json(mal=0, sus=0, harmless=10, undetected=55, first=1700000000):
    return {"data": {"attributes": {"first_submission_date": first, "last_analysis_stats": {
        "malicious": mal, "suspicious": sus, "harmless": harmless, "undetected": undetected,
        "type-unsupported": 9, "timeout": 1}}}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = os.path.join(self.tmp.name, "raw_apk")
        self._old = {k: getattr(m, k) for k in
                     ("RAW_ROOT", "BENIGN_DIR", "STAGING_DIR", "REJECT_DIR", "MANIFEST_PATH", "FAILED_PATH")}
        m.RAW_ROOT = root
        m.BENIGN_DIR = os.path.join(root, "benign")
        m.STAGING_DIR = os.path.join(root, "_cho_kiem_tra")
        m.REJECT_DIR = os.path.join(root, "_bi_loai")
        m.MANIFEST_PATH = os.path.join(root, "benign_gplay_manifest.csv")
        m.FAILED_PATH = os.path.join(root, "benign_gplay_loi.csv")
        self.addCleanup(lambda: [setattr(m, k, v) for k, v in self._old.items()])
        self.logs = []

    def log(self, s):
        self.logs.append(s)

    def put(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path


class TestArchive(Base):
    def test_apk(self):
        p = self.put(os.path.join(self.tmp.name, "a.apk"), fake_apk())
        self.assertEqual(m.classify_archive(p), ("apk", None))

    def test_xapk_chon_apk_goc_theo_manifest(self):
        p = self.put(os.path.join(self.tmp.name, "a.xapk"), fake_xapk("com.a.b"))
        self.assertEqual(m.classify_archive(p), ("xapk", "com.a.b.apk"))

    def test_xapk_khong_manifest_chon_base_khong_chon_split(self):
        p = self.put(os.path.join(self.tmp.name, "a.xapk"), fake_xapk(with_manifest=False))
        self.assertEqual(m.classify_archive(p), ("xapk", "base.apk"))

    def test_html_va_zip_hong(self):
        p = self.put(os.path.join(self.tmp.name, "a.apk"), b"<html>Just a moment...</html>")
        self.assertEqual(m.classify_archive(p)[0], "invalid")
        p = self.put(os.path.join(self.tmp.name, "b.apk"), b"PK\x03\x04rac")
        self.assertEqual(m.classify_archive(p)[0], "invalid")
        p = self.put(os.path.join(self.tmp.name, "c.apk"), b"")
        self.assertEqual(m.classify_archive(p)[0], "invalid")

    def test_normalize_xapk_ra_apk_goc(self):
        src = self.put(os.path.join(self.tmp.name, "a.xapk"), fake_xapk("com.a.b"))
        dst = os.path.join(self.tmp.name, "out", "com.a.b.apk")
        ok, note = m.normalize_to_apk(src, dst)
        self.assertTrue(ok)
        with open(dst, "rb") as f:
            self.assertEqual(f.read(), fake_apk(b"base"))


class TestDownload(Base):
    def test_apk_loi_thi_thu_xapk(self):
        def route(url):
            return Resp(404) if "/b/APK/" in url else Resp(200, fake_xapk("com.a.b"))
        s = Session(route)
        dst = m.staging_path("com.a.b")
        ok, note = m.download_package(s, "com.a.b", dst)
        self.assertTrue(ok, note)
        self.assertEqual(len(s.calls), 2)
        self.assertEqual(m.classify_archive(dst), ("apk", None))
        self.assertFalse(os.path.exists(dst + ".part"))

    def test_trang_chan_bot_khong_de_lai_file(self):
        s = Session(lambda url: Resp(200, b"<html>captcha</html>"))
        dst = m.staging_path("com.a.b")
        ok, note = m.download_package(s, "com.a.b", dst)
        self.assertFalse(ok)
        self.assertIn("HTML", note)
        self.assertEqual(os.listdir(m.STAGING_DIR), [])

    def test_qua_lon(self):
        s = Session(lambda url: Resp(200, fake_apk() + b"0" * (2 << 20)))
        ok, note = m.download_package(s, "com.a.b", m.staging_path("com.a.b"), max_mb=1)
        self.assertFalse(ok)
        self.assertEqual(os.listdir(m.STAGING_DIR), [])

    def test_step_download_bo_qua_package_da_co_va_ton_trong_limit(self):
        s = Session(lambda url: Resp(200, fake_apk(url.encode())))
        rows = {}
        pk = [("com.a", "game"), ("com.b", ""), ("com.c", "")]
        self.assertEqual(m.step_download(s, pk, rows, limit=2, delay=0, max_mb=50, log=self.log), (2, 0))
        self.assertEqual(sorted(r["package"] for r in rows.values()), ["com.a", "com.b"])
        self.assertEqual(m.step_download(s, pk, rows, limit=5, delay=0, max_mb=50, log=self.log), (1, 0))
        self.assertEqual(len(m.load_manifest()), 3)
        self.assertEqual({r["trang_thai"] for r in m.load_manifest().values()}, {"cho_kiem_tra"})


    def test_loi_khong_an_vao_limit_va_dung_khi_loi_lien_tiep(self):
        s = Session(lambda url: Resp(404) if "com.hong" in url else Resp(200, fake_apk(url.encode())))
        rows = {}
        pk = [("com.hong1", ""), ("com.a", ""), ("com.b", "")]
        self.assertEqual(m.step_download(s, pk, rows, limit=2, delay=0, max_mb=50, log=self.log), (2, 1))
        s = Session(lambda url: Resp(403) if "com.x" in url else Resp(404))
        pk = [(f"com.x{i}", "") for i in range(20)]
        self.assertEqual(m.step_download(s, pk, {}, limit=10, delay=0, max_mb=50, log=self.log), (0, 5))
        self.assertEqual(len(s.calls), 10)          # 5 package x 2 URL roi dung


    def test_404_va_qua_lon_khong_lam_dung_som_va_lan_sau_bo_qua(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:                # APK hop le nang ~2 MB
            z.writestr("AndroidManifest.xml", b"m")
            z.writestr("assets/big.bin", os.urandom(2 << 20))
        big = buf.getvalue()

        def route(url):
            if "com.sai" in url:
                return Resp(404)
            if "com.to" in url:
                return Resp(200, big)
            return Resp(200, fake_apk(url.encode()))
        pk = [(f"com.sai{i}", "") for i in range(6)] + [("com.to1", ""), ("com.ok", "")]
        s = Session(route)
        self.assertEqual(m.step_download(s, pk, {}, limit=5, delay=0, max_mb=1, log=self.log), (1, 7))
        self.assertEqual(len(m.load_failed()), 7)
        s = Session(route)
        self.assertEqual(m.step_download(s, pk, {}, limit=5, delay=0, max_mb=1, log=self.log), (0, 0))
        self.assertEqual(s.calls, [])                                   # khong hoi lai package loi
        s = Session(route)                                              # --retry-failed, tang max-mb
        ok, _ = m.step_download(s, pk, {}, limit=5, delay=0, max_mb=50, log=self.log, retry_failed=True)
        self.assertEqual(ok, 1)
        self.assertNotIn("com.to1", m.load_failed())
        self.assertEqual(len(m.load_failed()), 6)


class TestVT(Base):
    def stage(self, name, data):
        return self.put(os.path.join(m.STAGING_DIR, name), data)

    def run_vt(self, route, **kw):
        s = Session(route)
        rows = m.load_manifest()
        waits = []
        counts = m.step_vt(s, "KHOA-BI-MAT", rows, 16, kw.get("max_det", 0), kw.get("min_eng", 40),
                           log=self.log, sleep=waits.append)
        return s, rows, counts, waits

    def test_phan_loai_va_chuyen_file(self):
        a = self.stage("com.a.apk", fake_apk(b"a"))
        b = self.stage("com.b.apk", fake_apk(b"b"))
        c = self.stage("com.c.apk", fake_apk(b"c"))
        d = self.stage("com.d.apk", fake_apk(b"d"))
        h = {n: m.sha256_file(p) for n, p in zip("abcd", (a, b, c, d))}

        def route(url):
            if h["a"] in url:
                return Resp(200, js=vt_json())
            if h["b"] in url:
                return Resp(200, js=vt_json(mal=1))
            if h["c"] in url:
                return Resp(404)
            return Resp(200, js=vt_json(harmless=2, undetected=5))

        s, rows, counts, waits = self.run_vt(route)
        self.assertEqual(counts, {"sach": 1, "bi_bao": 1, "chua_co_tren_vt": 1, "it_engine": 1})
        self.assertEqual(os.listdir(m.BENIGN_DIR), ["gplay_com.a.apk"])
        self.assertEqual(os.listdir(m.REJECT_DIR), ["com.b.apk"])
        self.assertEqual(sorted(os.listdir(m.STAGING_DIR)), ["com.c.apk", "com.d.apk"])
        self.assertEqual(waits, [16, 16, 16])                       # nghi giua cac lan hoi
        self.assertEqual(rows[h["a"]]["vt_engines"], 65)             # khong tinh type-unsupported/timeout
        self.assertEqual(rows[h["a"]]["ngay"], "2023-11-14")
        self.assertEqual(m.load_manifest()[h["b"]]["trang_thai"], "bi_bao")
        for url, kw in s.calls:                                      # khoa chi nam trong header
            self.assertNotIn("KHOA-BI-MAT", url)
            self.assertEqual(kw["headers"], {"x-apikey": "KHOA-BI-MAT"})
        self.assertFalse(any("KHOA-BI-MAT" in line for line in self.logs))

    def test_trung_hash_voi_tap_da_co(self):
        data = fake_apk(b"same")
        self.put(os.path.join(m.RAW_ROOT, "malicious", "Banking", "x.apk"), data)
        self.stage("com.a.apk", data)
        s, rows, counts, _ = self.run_vt(lambda url: Resp(200, js=vt_json()))
        self.assertEqual(counts, {"trung": 1})
        self.assertEqual(s.calls, [])
        self.assertEqual(os.listdir(m.STAGING_DIR), [])
        self.assertFalse(os.path.isdir(m.BENIGN_DIR))

    def test_het_han_muc_thi_dung_va_giu_file(self):
        self.stage("com.a.apk", fake_apk(b"a"))
        self.stage("com.b.apk", fake_apk(b"b"))
        s, rows, counts, _ = self.run_vt(lambda url: Resp(429))
        self.assertEqual(counts, {})
        self.assertEqual(len(s.calls), 1)
        self.assertEqual(len(os.listdir(m.STAGING_DIR)), 2)

    def test_khoa_sai_va_phan_hoi_la(self):
        self.stage("com.a.apk", fake_apk(b"a"))
        _, _, counts, _ = self.run_vt(lambda url: Resp(401))
        self.assertEqual(counts, {})
        _, _, counts, _ = self.run_vt(lambda url: Resp(200, js={"data": {}}))
        self.assertEqual(counts, {})
        _, _, counts, _ = self.run_vt(lambda url: Resp(500))
        self.assertEqual(counts, {})
        self.assertEqual(os.listdir(m.STAGING_DIR), ["com.a.apk"])   # loi tam thoi: khong ket luan

    def test_cho_phep_vai_engine_bao(self):
        self.stage("com.a.apk", fake_apk(b"a"))
        _, _, counts, _ = self.run_vt(lambda url: Resp(200, js=vt_json(mal=1, sus=1)), max_det=2)
        self.assertEqual(counts, {"sach": 1})

    def test_chay_lai_file_cho_duoc_kiem_lai(self):
        p = self.stage("com.c.apk", fake_apk(b"c"))
        self.run_vt(lambda url: Resp(404))
        self.assertTrue(os.path.exists(p))
        _, rows, counts, _ = self.run_vt(lambda url: Resp(200, js=vt_json()))
        self.assertEqual(counts, {"sach": 1})
        self.assertEqual(len(rows), 1)


class TestMisc(Base):
    def test_doc_danh_sach(self):
        p = self.put(os.path.join(self.tmp.name, "l.txt"),
                     "﻿# tieu de\ncom.a , game\n\ncom.b  # ghi chu\ncom.a\n".encode("utf-8"))
        self.assertEqual(m.read_package_list(p), [("com.a", "game"), ("com.b", "")])

    def test_doc_khoa_tu_env(self):
        p = self.put(os.path.join(self.tmp.name, ".env"), b'OTHER=1\nVT_API_KEY="abc123"\n')
        old = os.environ.pop("VT_API_KEY", None)
        try:
            self.assertEqual(m.load_env_key(env_path=p), "abc123")
            self.assertEqual(m.load_env_key(env_path=p + ".khongco"), "")
        finally:
            if old is not None:
                os.environ["VT_API_KEY"] = old

    def test_nhap_tu_thu_muc_tai_tay(self):
        src = os.path.join(self.tmp.name, "taytai")
        self.put(os.path.join(src, "com.a.apk"), fake_apk(b"a"))
        self.put(os.path.join(src, "com.b.xapk"), fake_xapk("com.b"))
        self.put(os.path.join(src, "rac.apk"), b"<html>")
        self.put(os.path.join(src, "ghichu.txt"), b"x")
        rows = {}
        self.assertEqual(m.step_import_dir(src, rows, log=self.log), 2)
        self.assertEqual(sorted(os.listdir(m.STAGING_DIR)), ["com.a.apk", "com.b.apk"])
        self.assertEqual(m.step_import_dir(src, rows, log=self.log), 0)   # chay lai khong nhan doi
        self.assertEqual(len(os.listdir(src)), 4)                         # khong dong vao file goc


if __name__ == "__main__":
    unittest.main()
