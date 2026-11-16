r"""scripts/fetch_androtruth.py voi MalwareBazaar gia (khong goi mang).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_fetch_androtruth
"""
import csv
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import pyzipper

from scripts import fetch_androtruth as fa

REAL_BAZAAR = fa.Bazaar


def apk_bytes(tag=b"x", dex=True):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"m" + tag)
        if dex:
            z.writestr("classes.dex", b"dex\n035\0" + tag)
    return buf.getvalue()


def mb_zip(data, name="a.apk", password=b"infected", extra=False):
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_LZMA, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(password)
        z.writestr(name, data)
        if extra:
            z.writestr("b.apk", data)
    return buf.getvalue()


class Resp:
    def __init__(self, json_data=None, content=b"", ctype="application/json"):
        self._j, self.content, self.headers = json_data, content, {"content-type": ctype}

    def json(self):
        return self._j

    def raise_for_status(self):
        pass


class FakeSession:
    def __init__(self, files):
        self.files, self.calls = files, []

    def post(self, url, headers, data, timeout):
        self.calls.append(dict(data))
        assert headers["Auth-Key"] == "k"
        sha = data.get("hash") or data.get("sha256_hash")
        if data["query"] == "get_info":
            if sha not in self.files:
                return Resp({"query_status": "hash_not_found"})
            return Resp({"query_status": "ok", "data": [{"signature": "Fam", "tags": ["apk"],
                                                         "first_seen": "2024-01-02 03:04:05", "reporter": "r"}]})
        blob = self.files.get(sha)
        return Resp(content=blob, ctype="application/zip") if blob else Resp({"query_status": "file_not_found"})


CSV_TEXT = """File hash,Reported family,Source,First Submission date,Report date,Report URL,Category
{a},Godfather,ESET,2023/1/5,2023/2/1,u,Trojan-Banker
{b},Joker,McAfee,2020/12/31,2021/1/1,u,Trojan-SMS;Trojan-Clicker
{c},HiddenAds,X,2019/7/7,2019/8/8,u,Adware;Trojan-Clicker
{d},SpyNote,Y,2022/3/3,2022/4/4,u,Trojan-Spy;Backdoor
nothex,Bad,Z,2022/3/3,2022/4/4,u,Trojan-Banker
{e},Unknown,Z,bad-date,2022/4/4,u,
"""


class MappingTests(unittest.TestCase):
    def test_category_priority(self):
        self.assertEqual(fa.map_category("Trojan-Banker;Trojan-Ransom"), "Banking")
        self.assertEqual(fa.map_category("Trojan-SMS;Trojan-Clicker"), "SMS")
        self.assertEqual(fa.map_category("Adware;Trojan-Clicker"), "Adware")
        self.assertEqual(fa.map_category("Trojan-Clicker"), "Adware")
        for c in ("RiskTool", "Trojan-Spy", "Backdoor;Trojan-Spy", "Trojan", "Trojan-Ransom"):
            self.assertEqual(fa.map_category(c), "Riskware", c)
        self.assertIsNone(fa.map_category(""))
        self.assertIsNone(fa.map_category(None))

    def test_dates(self):
        self.assertEqual(fa.norm_date("2024/2/9"), "2024-02-09")
        self.assertEqual(fa.norm_date("2024-12-31"), "2024-12-31")
        for bad in ("", "x", None, "2024"):
            self.assertEqual(fa.norm_date(bad), "")

    def test_load_filters_bad_rows(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.csv"
            hs = {k: hashlib.sha256(k.encode()).hexdigest() for k in "abcde"}
            p.write_text(CSV_TEXT.format(**hs), encoding="utf-8")
            rows = fa.load_androtruth(p)
        self.assertEqual([r["lop"] for r in rows], ["Banking", "SMS", "Adware", "Riskware"])
        self.assertEqual(rows[1]["ngay"], "2020-12-31")


class PlanTests(unittest.TestCase):
    def rows(self):
        out = []
        for i in range(300):     # 1 ho chiem 2/3 lop Banking
            fam = "Godfather" if i < 200 else "Fam%d" % (i % 20)
            out.append({"sha256": "%064x" % i, "lop": "Banking", "ho": fam, "nhom_androtruth": "Trojan-Banker",
                        "ngay": "%d-01-01" % (2016 + i % 10), "nguon": "s"})
        return out

    def test_family_cap_and_year_spread(self):
        chosen = fa.plan(self.rows(), per_class=40, max_per_family=5)
        b = chosen["Banking"]
        self.assertEqual(len(b), 40)
        fam = {}
        for r in b:
            fam[r["ho"]] = fam.get(r["ho"], 0) + 1
        self.assertLessEqual(max(fam.values()), 5)
        self.assertGreaterEqual(len({r["ngay"][:4] for r in b}), 8)
        self.assertEqual(chosen["SMS"], [])

    def test_deterministic_and_excludes(self):
        rows = self.rows()
        a = fa.plan(rows, 20, 5, seed=1)["Banking"]
        self.assertEqual(a, fa.plan(rows, 20, 5, seed=1)["Banking"])
        skip = {r["sha256"] for r in a}
        again = fa.plan(rows, 20, 5, seed=1, exclude=skip)["Banking"]
        self.assertFalse(skip & {r["sha256"] for r in again})

    def test_not_enough_samples(self):
        self.assertEqual(len(fa.plan(self.rows()[:3], 40, 5)["Banking"]), 3)


class UnpackTests(unittest.TestCase):
    def test_ok(self):
        data = apk_bytes()
        self.assertEqual(fa.unpack(mb_zip(data), hashlib.sha256(data).hexdigest()), data)

    def test_rejects(self):
        data = apk_bytes()
        sha = hashlib.sha256(data).hexdigest()
        with self.assertRaisesRegex(ValueError, "SHA256"):
            fa.unpack(mb_zip(data), "0" * 64)
        with self.assertRaisesRegex(ValueError, "2 tep"):
            fa.unpack(mb_zip(data, extra=True), sha)
        with self.assertRaises(RuntimeError):
            fa.unpack(mb_zip(data, password=b"khac"), sha)
        nodex = apk_bytes(dex=False)
        with self.assertRaisesRegex(ValueError, "classes.dex"):
            fa.unpack(mb_zip(nodex), hashlib.sha256(nodex).hexdigest())
        with patch.object(fa, "MAX_BYTES", 10):
            with self.assertRaisesRegex(ValueError, "vuot"):
                fa.unpack(mb_zip(data), sha)


class DownloadFlowTests(unittest.TestCase):
    def test_download_resumable_and_logged(self):
        good, bad = apk_bytes(b"1"), apk_bytes(b"2")
        hg, hb, hm = (hashlib.sha256(good).hexdigest(), hashlib.sha256(bad).hexdigest(), "f" * 64)
        csv_text = ("File hash,Reported family,Source,First Submission date,Report date,Report URL,Category\n"
                    f"{hg},Godfather,ESET,2023/1/5,x,u,Trojan-Banker\n"
                    f"{hb},Joker,McAfee,2021/1/5,x,u,Trojan-SMS\n"
                    f"{hm},Necro,K,2020/1/5,x,u,Adware\n")
        files = {hg: mb_zip(good), hb: mb_zip(good)}     # hb: noi dung sai -> SHA256 khong khop
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "at.csv").write_text(csv_text, encoding="utf-8")
            args = ["--download", "--csv", str(d / "at.csv"), "--per-class", "5",
                    "--dest-root", str(d / "mal"), "--manifest", str(d / "m.csv"), "--log", str(d / "log.csv")]
            sess = FakeSession(files)
            with patch.object(fa, "Bazaar", lambda key: REAL_BAZAAR("k", sess, pause=0)), \
                 patch("dotenv.load_dotenv"):
                fa.main(args)
                self.assertTrue((d / "mal" / "Banking" / (hg + ".apk")).exists())
                self.assertFalse((d / "mal" / "SMS" / (hb + ".apk")).exists())
                with (d / "log.csv").open(encoding="utf-8-sig") as f:
                    status = {r["sha256"]: r["trang_thai"] for r in csv.DictReader(f)}
                self.assertEqual(status, {hg: "da_tai", hb: "loi", hm: "khong_co_tren_mb"})
                with (d / "m.csv").open(encoding="utf-8-sig") as f:
                    man = list(csv.DictReader(f))
                self.assertEqual(man[0]["nhom"], "Banking")
                self.assertEqual(man[0]["signature"], "Godfather")
                self.assertEqual(man[0]["ngay"], "2023-01-05")
                self.assertEqual(list(man[0]), fa.MANIFEST_FIELDS)
                # Chay lai: mau da co khong tai lai
                sess.calls.clear()
                fa.main(args)
                self.assertNotIn(hg, {c.get("hash") for c in sess.calls})

    def test_check_mode_never_downloads(self):
        h = "a" * 64
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "at.csv").write_text("File hash,Reported family,Source,First Submission date,Report date,"
                                      f"Report URL,Category\n{h},F,S,2022/1/1,x,u,Trojan-Banker\n", encoding="utf-8")
            sess = FakeSession({h: b"zip"})
            with patch.object(fa, "Bazaar", lambda key: REAL_BAZAAR("k", sess, pause=0)), patch("dotenv.load_dotenv"):
                fa.main(["--check", "--csv", str(d / "at.csv"), "--dest-root", str(d / "mal"),
                         "--log", str(d / "log.csv")])
            self.assertEqual({c["query"] for c in sess.calls}, {"get_info"})
            self.assertFalse((d / "mal").exists())

    def test_missing_key(self):
        with self.assertRaises(SystemExit):
            fa.Bazaar("", session=object())


class FillExistingTests(unittest.TestCase):
    def test_fill_keeps_group_and_backs_up(self):
        h1, h2, h3 = "1" * 64, "2" * 64, "3" * 64
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "m.csv"
            m.write_text("﻿sha256,nhom,signature,tags,nguoi_dang,ngay,nguon_nhan\n"
                         f"{h1},Banking,,,,,thu muc\n{h2},SMS,Old,t,r,2020-01-01,thu muc\n{h3},Adware,,,,,thu muc\n",
                         encoding="utf-8")
            at = [{"sha256": h3, "ho": "Necro", "nhom_androtruth": "Adware", "ngay": "2019-05-05", "nguon": "K"}]
            n = fa.fill_existing(m, fa.Bazaar("k", FakeSession({h1: b"z"}), pause=0), at)
            self.assertEqual(n, 2)
            rows = list(csv.DictReader(m.open(encoding="utf-8-sig")))
            self.assertEqual(rows[0]["nhom"], "Banking")             # khong doi nhan
            self.assertEqual(rows[0]["signature"], "Fam")
            self.assertEqual(rows[0]["ngay"], "2024-01-02")
            self.assertEqual(rows[1]["signature"], "Old")            # da co -> giu nguyen
            self.assertEqual(rows[2]["signature"], "Necro")          # lay tu AndroTruth
            self.assertTrue(m.with_suffix(".csv.bak_truoc_dien").exists())


class RealCsvTest(unittest.TestCase):
    """Chay voi AndroTruth.csv that neu co (khong bat buoc)."""

    def test_real_csv_if_available(self):
        p = Path("/tmp/ti/AndroTruth.csv")
        if not p.exists():
            self.skipTest("khong co AndroTruth.csv")
        rows = fa.load_androtruth(p)
        self.assertGreater(len(rows), 8000)
        chosen = fa.plan(rows, 60, 5)
        self.assertEqual(len(chosen["Banking"]), 60)
        self.assertEqual(len(chosen["Riskware"]), 60)
        # AndroTruth chi co 3 ho SMS va 6 ho Adware: gioi han 5 mau/ho -> it hon 60 (gioi han that cua nguon)
        self.assertGreaterEqual(len(chosen["SMS"]), 10)
        self.assertGreaterEqual(len(chosen["Adware"]), 25)


if __name__ == "__main__":
    unittest.main()
