import base64
import unittest
from types import SimpleNamespace

from scanner.code_layers import analyze_code_layers, encoded_candidate, origin_for, MAX_FINDINGS


class Method:
    def __init__(self, cls, name, calls=(), descriptor="()V", external=False):
        self.cls, self.name, self.descriptor = cls, name, descriptor
        self.calls, self.external = calls, external

    def get_method(self):
        return self

    def get_class_name(self):
        return self.cls

    def get_name(self):
        return self.name

    def get_descriptor(self):
        return self.descriptor

    def is_external(self):
        return self.external

    def get_xref_to(self):
        return [(None, callee, offset) for offset, callee in enumerate(self.calls)]


def call(cls, name):
    return Method(cls, name, external=True)


SOURCE = call("Landroid/location/Location;", "getLatitude")
SINK = call("Ljava/net/HttpURLConnection;", "getOutputStream")
DEX = call("Ldalvik/system/DexClassLoader;", "<init>")


def analyze(methods, strings=()):
    apk = SimpleNamespace(get_package=lambda: "org.example")
    analysis = SimpleNamespace(get_methods=lambda: iter(methods), get_strings=lambda: iter(strings))
    return analyze_code_layers(apk, analysis, {})


class CodeLayerTests(unittest.TestCase):
    def test_class_new_instance_is_reflective_instantiation(self):
        report = analyze([Method('Lorg/example/Main;', 'load',
                                 [call('Ljava/lang/Class;', 'newInstance')])])
        self.assertEqual(report['layer2']['findings'][0]['rule_id'], 'reflection')
        self.assertEqual(report['layer2']['findings'][0]['calls'][0]['method_name'], 'newInstance')

    def test_dynamic_loading_reports_caller_and_offset(self):
        report = analyze([Method("Lorg/example/Main;", "load", [DEX])])
        hit = report["layer2"]["findings"][0]
        self.assertEqual(hit["class_name"], "Lorg/example/Main;")
        self.assertEqual(hit["method_name"], "load")
        self.assertEqual(hit["calls"][0]["offset"], 0)
        self.assertEqual(hit["origin"], "application")

    def test_same_method_is_a_candidate_not_confirmed_flow(self):
        report = analyze([Method("Lorg/example/Main;", "send", [SOURCE, SINK])])
        hit = report["layer3"]["findings"][0]
        self.assertFalse(hit["flow_confirmed"])
        self.assertEqual(hit["data_types"], ["Vị trí"])
        self.assertEqual(hit["evidence_family"], "code_behavior")

    def test_cell_location_lac_cid_are_location_sources(self):
        for name in ("getLac", "getCid"):
            cell = call("Landroid/telephony/gsm/GsmCellLocation;", name)
            report = analyze([Method("Lorg/example/Main;", "send", [cell, SINK])])
            hit = report["layer3"]["findings"][0]
            self.assertEqual(hit["data_types"], ["Vị trí"])
            self.assertEqual(hit["sources"][0]["method_name"], name)

    def test_cell_location_lookalikes_are_not_sources(self):
        # Cung ten ham nhung khac lop, hoac ham khac cua GsmCellLocation -> khong phai nguon.
        for cls, name in (("Lorg/example/GsmCellLocation;", "getLac"),
                          ("Landroid/telephony/gsm/GsmCellLocation;", "getPsc"),
                          ("Landroid/telephony/gsm/GsmCellLocation;", "setLacAndCid")):
            report = analyze([Method("Lorg/example/Main;", "send", [call(cls, name), SINK])])
            self.assertEqual(report["layer3"]["finding_count"], 0, (cls, name))

    # --- Lien ham 1 buoc (v2.3.0) ---
    def chain_findings(self, report):
        return [f for f in report["layer3"]["findings"] if f["rule_id"] == "sensitive_network_call_chain"]

    def test_chain_source_caller_passes_to_sink_callee(self):
        send = Method("Lorg/example/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        read = Method("Lorg/example/Main;", "report", [SOURCE, send])
        report = analyze([read, send])
        hits = self.chain_findings(report)
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual((hit["class_name"], hit["method_name"]), ("Lorg/example/Main;", "report"))
        self.assertEqual(hit["chains"][0]["pattern"], "source_caller_to_sink_callee")
        self.assertEqual([m["role"] for m in hit["chains"][0]["methods"]], ["source", "sink"])
        self.assertEqual(hit["chains"][0]["methods"][1]["call_offset"], 1)
        self.assertEqual(hit["data_types"], ["Vị trí"])
        self.assertFalse(hit["flow_confirmed"])
        self.assertEqual(hit["severity"], "low")
        # khong lan sang rule cung ham
        self.assertFalse([f for f in report["layer3"]["findings"] if f["rule_id"] == "sensitive_network_same_method"])

    def test_chain_sink_caller_uses_source_callee_return(self):
        getter = Method("Lorg/example/Info;", "imei", [SOURCE], "()Ljava/lang/String;")
        upload = Method("Lorg/example/Main;", "upload", [getter, SINK])
        hit = self.chain_findings(analyze([getter, upload]))[0]
        self.assertEqual(hit["method_name"], "upload")
        self.assertEqual(hit["chains"][0]["pattern"], "sink_caller_to_source_callee")

    def test_chain_common_caller(self):
        getter = Method("Lorg/example/Info;", "imei", [SOURCE], "()Ljava/lang/String;")
        post = Method("Lorg/example/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        run = Method("Lorg/example/Main;", "run", [getter, post])
        hits = self.chain_findings(analyze([getter, post, run]))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["method_name"], "run")
        self.assertEqual(hits[0]["chains"][0]["pattern"], "common_caller")
        self.assertEqual([m["role"] for m in hits[0]["chains"][0]["methods"]], ["source", "sink", "caller"])

    def test_chain_needs_a_data_path_in_the_signature(self):
        # B khong nhan tham so; A khong tra ve gia tri -> khong co duong du lieu qua loi goi.
        post_noargs = Method("Lorg/example/Net;", "post", [SINK], "()V")
        read = Method("Lorg/example/Main;", "report", [SOURCE, post_noargs])
        getter_void = Method("Lorg/example/Info;", "touch", [SOURCE], "()V")
        upload = Method("Lorg/example/Main;", "upload", [getter_void, SINK])
        run = Method("Lorg/example/Main;", "run", [getter_void, post_noargs])
        report = analyze([post_noargs, read, getter_void, upload, run])
        self.assertEqual(self.chain_findings(report), [])

    def test_chain_ignores_two_hops_and_external_callees(self):
        post = Method("Lorg/example/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        middle = Method("Lorg/example/Mid;", "relay", [post], "(Ljava/lang/String;)V")
        read = Method("Lorg/example/Main;", "report", [SOURCE, middle])  # 2 buoc
        ext_post = Method("Lorg/example/Ext;", "post", [SINK], "(Ljava/lang/String;)V", external=True)
        read2 = Method("Lorg/example/Main;", "report2", [SOURCE, ext_post])
        self.assertEqual(self.chain_findings(analyze([post, middle, read, read2])), [])

    def test_chain_not_reported_when_same_method_already_covers_it(self):
        post = Method("Lorg/example/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        both = Method("Lorg/example/Main;", "send", [SOURCE, SINK, post])
        report = analyze([both, post])
        self.assertEqual(self.chain_findings(report), [])
        self.assertEqual(report["layer3"]["finding_count"], 1)

    def test_chain_third_party_is_info_and_scores_below_same_method(self):
        post = Method("Lcom/google/sdk/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        read = Method("Lcom/google/sdk/Main;", "report", [SOURCE, post])
        hit = self.chain_findings(analyze([read, post]))[0]
        self.assertEqual(hit["origin"], "third_party")
        self.assertEqual(hit["severity"], "info")
        app_post = Method("Lorg/example/Net;", "post", [SINK], "(Ljava/lang/String;)V")
        chain = analyze([Method("Lorg/example/Main;", "report", [SOURCE, app_post]), app_post])
        same = analyze([Method("Lorg/example/Main;", "send", [SOURCE, SINK])])
        self.assertLess(chain["layer3"]["score"], same["layer3"]["score"])

    def test_chain_recursion_is_not_a_chain(self):
        loop = Method("Lorg/example/Main;", "loop", [SOURCE], "(I)I")
        loop.calls = [SOURCE, loop]
        self.assertEqual(self.chain_findings(analyze([loop])), [])

    def test_separate_methods_do_not_match(self):
        report = analyze([Method("Lorg/example/Main;", "read", [SOURCE]),
                          Method("Lorg/example/Main;", "send", [SINK])])
        self.assertEqual(report["layer3"]["finding_count"], 0)

    def test_overloaded_methods_are_not_merged(self):
        report = analyze([Method("Lorg/example/Main;", "run", [SOURCE], "()V"),
                          Method("Lorg/example/Main;", "run", [SINK], "(I)V")])
        self.assertEqual(report["layer3"]["finding_count"], 0)

    def test_network_only_and_external_methods_do_not_match(self):
        report = analyze([Method("Lorg/example/Main;", "send", [SINK]),
                          Method("Lorg/example/Main;", "external", [SOURCE, SINK], external=True)])
        self.assertEqual(report["layer3"]["finding_count"], 0)
        self.assertEqual(report["layer3"]["methods_scanned"], 1)

    def test_sms_sending_is_not_treated_as_sms_reading(self):
        sms = call("Landroid/telephony/SmsManager;", "sendTextMessage")
        report = analyze([Method("Lorg/example/Main;", "run", [sms, SINK])])
        self.assertEqual(report["layer3"]["finding_count"], 0)

    def test_library_is_retained_with_lower_severity(self):
        report = analyze([Method("Lcom/google/sdk/Tracker;", "send", [SOURCE, SINK])])
        hit = report["layer3"]["findings"][0]
        self.assertEqual(hit["origin"], "third_party")
        self.assertEqual(hit["severity"], "low")
        self.assertEqual(origin_for("La/b;", "org.example"), "unknown")
        self.assertEqual(origin_for("Lorg/exampleevil/Main;", "org.example"), "unknown")

    def test_encoded_string_has_location(self):
        # Chuoi chi "co dang" Base64 nhung giai ra nhi phan vo nghia khong con la ung vien (v2.5.0);
        # dung chuoi giai ra duoc DEX de test vi tri.
        value = base64.b64encode(b"dex\n035\x00" + bytes(range(256))).decode()
        method = Method("Lorg/example/Main;", "decode")
        string = SimpleNamespace(get_value=lambda: value,
                                 get_xref_from=lambda with_offset: [(None, method, 24)])
        report = analyze([method], [string])
        self.assertEqual(report["layer2"]["findings"][0]["strings"][0]["offset"], 24)
        self.assertFalse(encoded_candidate("a" * 100))
        self.assertFalse(encoded_candidate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" * 2))
        self.assertFalse(encoded_candidate("https://example.com/" * 10))

    def test_evidence_limit_preserves_total_counts(self):
        report = analyze([Method("Lorg/example/Main;", f"run{i}", [SOURCE, SINK])
                          for i in range(MAX_FINDINGS + 5)])
        layer = report["layer3"]
        self.assertEqual(layer["finding_count"], MAX_FINDINGS + 5)
        self.assertEqual(len(layer["findings"]), MAX_FINDINGS)
        self.assertTrue(layer["truncated"])
        # Đếm theo luật gồm cả phát hiện bị cắt khỏi danh sách.
        self.assertEqual(layer["rule_counts"], {"sensitive_network_same_method": MAX_FINDINGS + 5})

    def test_broken_method_is_partial_and_does_not_hide_later_findings(self):
        broken = Method("Lorg/example/Main;", "broken")
        broken.get_xref_to = lambda: (_ for _ in ()).throw(ValueError("bad dex"))
        report = analyze([broken, Method("Lorg/example/Main;", "load", [DEX])])
        self.assertEqual(report["layer2"]["status"], "partial")
        self.assertEqual(report["layer2"]["analysis_errors"], 1)
        self.assertEqual(report["layer2"]["finding_count"], 1)

    def test_application_evidence_is_kept_when_libraries_fill_report(self):
        methods = [Method("Lcom/google/sdk/Tracker;", f"run{i}", [SOURCE, SINK])
                   for i in range(MAX_FINDINGS)]
        methods.append(Method("Lorg/example/Main;", "send", [SOURCE, SINK]))
        layer = analyze(methods)["layer3"]
        self.assertEqual(layer["finding_count"], MAX_FINDINGS + 1)
        self.assertEqual(layer["findings"][0]["origin"], "application")


if __name__ == "__main__":
    unittest.main()
