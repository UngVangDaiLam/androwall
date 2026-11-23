r"""Nhan duong Tang 3 tu DroidBox (scripts/androtruth_layer3_leaks.py). Khong ket noi mang.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_androtruth_layer3_leaks
"""
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import androtruth_layer3_leaks as L  # noqa: E402

SHA = "a" * 64
UA = "User-Agent: Dalvik/2.1.0 (Linux; U; Android 9; VirtualBox Build/PI)\r\n"


def http(request_line, headers="", body=""):
    raw = request_line + "\r\n" + UA + "Host: evil.example\r\n" + headers + "\r\n" + body
    return raw.encode("latin-1").hex()


def report(sendnet=None, fingerprint=None, sha=SHA, box_extra=None):
    box = {"sendnet": [{"data": d, "desthost": "1.2.3.4", "destport": 80} for d in (sendnet or [])],
           "fingerprint": fingerprint or []}
    box.update(box_extra or {})
    return {"apk_info": {"sha256": sha.upper()}, "dynamic_analysis": {"droidbox": box}}


class LabelTests(unittest.TestCase):
    def label(self, *a, **k):
        return L.label_report(report(*a, **k))

    def test_strong_identifier_in_url_confirmed_by_fingerprint(self):
        r = self.label([http("GET /reg?imei=358240051111110&model=x HTTP/1.1")], ["get_device_id"])
        self.assertEqual((r["label"], r["sent_categories"], r["fingerprint_l3"]), ("strong", "device_id", "device_id"))
        self.assertEqual(r["sha256"], SHA)                     # chu thuong
        self.assertIn("imei=so(15)@1.2.3.4:80", r["evidence"])
        self.assertNotIn("358240051111110", json.dumps(r))     # khong chep gia tri

    def test_id_shaped_value_confirms_without_fingerprint(self):
        # fingerprint cua DroidBox thuong rong: gia tri dung hinh dang IMEI/IMSI/so may la du
        for query, cat in (("imsi=452040000000001", "subscriber"), ("imei=35824005111111", "device_id"),
                           ("phonenumber=84900000000", "phone"), ("msisdn=%2B84900000000", "phone"),
                           ("iccid=89840480000000000000", "subscriber")):
            r = self.label([http("GET /reg?%s HTTP/1.1" % query)])
            self.assertEqual((r["label"], r["sent_categories"]), ("strong", cat), query)

    def test_identifier_with_wrong_shape_is_payload_only(self):
        # 32 ky tu hex (ma bam/UUID app tu sinh), qua ngan, qua dai, co chu
        for query in ("device_id=5d41402abc4b2a76b9719d911017c592", "imei=1234567", "imsi=123456789012345678901",
                      "deviceid=abcdef", "phone=0900-000-000", "udid=3582400511111a0"):
            r = self.label([http("GET /reg?%s HTTP/1.1" % query)])
            self.assertEqual(r["label"], "payload_only", query)
        # cung gia tri do, nhung fingerprint xac nhan -> strong
        r = self.label([http("GET /reg?device_id=5d41402abc4b2a76b9719d911017c592 HTTP/1.1")], ["get_device_id"])
        self.assertEqual(r["label"], "strong")

    def test_location_and_account_need_no_fingerprint(self):
        body = json.dumps({"lat": "21.0285", "lng": "105.8542", "email": "a@b.c"})
        r = self.label([http("POST /loc HTTP/1.1", "Content-Type: application/json\r\n", body)])
        self.assertEqual(r["label"], "strong")
        self.assertEqual(r["sent_categories"], "account;location")

    def test_phone_in_form_body_percent_encoded(self):
        r = self.label([http("POST /p HTTP/1.1", "", "a=1&phone%5Fnumber=%2B84900000000&x=2")],
                       ["get_line_1_number"])
        self.assertEqual((r["label"], r["sent_categories"]), ("strong", "phone"))

    def test_imei_like_value_counts_only_with_device_fingerprint(self):
        payload = http("POST /u HTTP/1.1", "", "data=358240051111110")
        self.assertEqual(self.label([payload], ["get_device_id"])["label"], "strong")
        self.assertEqual(self.label([payload], [])["label"], "none")

    def test_headers_are_ignored(self):
        # UA "VirtualBox", Cookie co imei: do thu vien/may chu dat, khong phai app gui di
        r = self.label([http("GET /x HTTP/1.1", "Cookie: imei=358240051111110; deviceid=abc\r\n"
                             "X-Phone: 0900000000\r\n")], ["get_device_id"])
        self.assertEqual(r["label"], "weak")
        self.assertEqual(r["sent_categories"], "")

    def test_device_info_is_not_a_layer3_source(self):
        r = self.label([http("GET /get_task/?sdk=28&manufacturer=innotek%20GmbH&model=VirtualBox HTTP/1.1")],
                       ["get_device_id"])
        self.assertEqual(r["label"], "weak")
        r = self.label([http("GET /get_task/?sdk=28 HTTP/1.1")])
        self.assertEqual(r["label"], "none")

    def test_empty_values_ignored(self):
        for v in ("", "null", "0", "unknown", "-1"):
            r = self.label([http("GET /r?imei=%s&lat=%s HTTP/1.1" % (v, v))], ["get_device_id"])
            self.assertNotEqual(r["label"], "strong", v)

    def test_no_network(self):
        r = self.label([], ["get_device_id"])
        self.assertEqual((r["label"], r["sendnet_count"]), ("no_network", 0))

    def test_raw_tcp_and_non_hex_data(self):
        raw = "imei:358240051111110|op:x".encode().hex()
        self.assertEqual(self.label([raw], ["get_imei"])["label"], "strong")
        r = self.label(["not hex at all; imsi=452040000000001"], ["get_subscriber_id"])
        self.assertEqual(r["label"], "strong")

    def test_word_boundaries(self):
        # 'flat=', 'balance=' khong duoc hieu la 'lat='/ 'lan...'
        r = self.label([http("GET /x?flat=1&translation=2&simulate=3&phoneme=4 HTTP/1.1")])
        self.assertEqual(r["label"], "none")

    def test_destinations_and_bounds(self):
        many = [http("GET /a?lat=1.5 HTTP/1.1")] * 5
        rep = report(many)
        rep["dynamic_analysis"]["droidbox"]["sendnet"].append({"data": http("GET / HTTP/1.1"),
                                                               "desthost": "5.6.7.8", "destport": 443})
        rep["dynamic_analysis"]["droidbox"]["sendnet"].append("rac")       # muc hong bi bo qua
        r = L.label_report(rep)
        self.assertEqual(r["destinations"], "1.2.3.4:80;5.6.7.8:443")
        self.assertEqual(r["sendnet_count"], 7)
        self.assertLessEqual(len(r["evidence"]), 500)
        huge = "aa" * (L.MAX_PAYLOAD_BYTES * 4)
        self.assertLessEqual(len(L.decode_payload(huge)), L.MAX_PAYLOAD_BYTES * 2)

    def test_reports_without_droidbox_or_sha(self):
        self.assertIsNone(L.label_report({}))
        self.assertIsNone(L.label_report(None))
        self.assertIsNone(L.label_report({"apk_info": {"sha256": "x"}, "dynamic_analysis": {"droidbox": {}}}))
        self.assertIsNone(L.label_report({"apk_info": {"sha256": SHA}, "dynamic_analysis": {}}))


class RunTests(unittest.TestCase):
    def test_run_writes_resumes_and_records_errors(self):
        b, c = "b" * 64, "c" * 64
        reports = {SHA + ".json": report([http("GET /r?lat=1.5 HTTP/1.1")]),
                   b + ".json": report([], sha=b),
                   c + ".json": "loi"}

        def load(name):
            if reports[name] == "loi":
                raise ValueError("JSON hong")
            return reports[name]
        meta = {SHA: {"ho": "Joker", "nhom_androtruth": "Trojan-SMS", "lop": "SMS"}}
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "labels.csv"
            stats, skipped = L.run(sorted(reports), load, meta, {SHA}, out, workers=2, progress=0)
            self.assertEqual(skipped, 0)
            self.assertEqual(dict(stats), {"strong": 1, "no_network": 1, "error:ValueError": 1})
            with out.open(encoding="utf-8-sig") as f:
                rows = {r["sha256"]: r for r in csv.DictReader(f)}
            self.assertEqual((rows[SHA]["lop"], rows[SHA]["ho"], rows[SHA]["apk_in_repo"]), ("SMS", "Joker", "1"))
            self.assertEqual(rows[c]["status"], "error:ValueError")
            # chay lai: 2 bao cao 'ok' duoc bo qua, bao cao loi duoc thu lai
            stats2, skipped2 = L.run(sorted(reports), load, meta, set(), out, workers=2, progress=0)
            self.assertEqual(skipped2, 2)
            self.assertEqual(dict(stats2), {"error:ValueError": 1})


class EvalScoringTests(unittest.TestCase):
    def setUp(self):
        from scripts import eval_layer3_androtruth as E
        self.E = E

    def row(self, label="strong", cats="device_id;location"):
        return {"sha256": SHA, "label": label, "sent_categories": cats, "lop": "SMS", "ho": "Joker"}

    def test_category_names_match_scanner_sources(self):
        from scanner.code_layers import SOURCES, URI_SOURCES
        known = set(SOURCES.values()) | {t for _, t in URI_SOURCES}
        for cat, types in self.E.CATEGORY_DATA_TYPES.items():
            self.assertTrue(types <= known, (cat, types - known))
        self.assertEqual(set(self.E.CATEGORY_DATA_TYPES), set(L.KEY_CATEGORY.values()))

    def test_score_cases(self):
        hit = {"status": "completed", "findings": [{"data_types": ["Vị trí"]}]}
        other = {"status": "completed", "findings": [{"data_types": ["Clipboard"]}]}
        none = {"status": "completed", "findings": []}
        s = self.E.score_app(self.row(), hit)
        self.assertEqual((s["detected"], s["category_match"]), (True, True))
        s = self.E.score_app(self.row(), other)
        self.assertEqual((s["detected"], s["category_match"]), (True, False))
        s = self.E.score_app(self.row(), none)
        self.assertEqual((s["detected"], s["category_match"]), (False, False))
        for layer3 in ({"status": "timeout", "findings": [{"data_types": ["Vị trí"]}]}, None, {"status": "error:X"}):
            s = self.E.score_app(self.row(), layer3)        # chua xong -> khong tinh la bat duoc
            self.assertEqual((s["detected"], s["category_match"]), (False, False))
        s = self.E.score_app(self.row(label="weak", cats=""), hit)
        self.assertEqual((s["detected"], s["category_match"]), (True, False))

    def test_summary_excludes_incomplete_from_denominator(self):
        apps = [self.E.score_app(dict(self.row(), sha256=str(i) * 64), l3) for i, l3 in enumerate([
            {"status": "completed", "findings": [{"data_types": ["Định danh thiết bị"]}]},
            {"status": "completed", "findings": []},
            {"status": "timeout"}])]
        s = self.E.summarize(apps)["strong"]
        self.assertEqual((s["n_with_apk"], s["n_layer3_completed"], s["detected"]), (3, 2, 1))
        self.assertEqual((s["recall_app"], s["recall_category"]), (0.5, 0.5))
        self.assertEqual(s["layer3_not_completed"], {"timeout": 1})
        cats = self.E.summarize(apps)["strong_by_category"]
        self.assertEqual(cats["device_id"], {"n": 2, "layer3_same_category": 1})
        self.assertIsNone(self.E.summarize([])["strong"]["recall_app"])


if __name__ == "__main__":
    unittest.main()
