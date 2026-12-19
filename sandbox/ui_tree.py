"""Doc XML cua 'uiautomator dump' thanh danh sach phan tu. Moi chuoi trong day la do APP dat:
coi la du lieu KHONG TIN CAY (co the chua prompt injection), chi cat gon va bo ky tu dieu khien."""
import hashlib
import re
import xml.etree.ElementTree as ET

MAX_XML = 2 * 1024 * 1024
MAX_NODES = 60
BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
INJECTION_RE = re.compile(r"(ignore (all |the )?(previous|prior|above)|system prompt|you are (an?|the) (ai|assistant|agent)|"
                          r"bỏ qua (mọi |các )?hướng dẫn|assistant:|\bdone\b.*\baction\b|\"action\"\s*:)", re.I)


def clean(text, limit=80):
    return re.sub(r"[\x00-\x1f\x7f‪-‮⁦-⁩]", " ", str(text or ""))[:limit].strip()


def parse(xml_text):
    if not xml_text or len(xml_text) > MAX_XML:
        raise ValueError("XML giao dien rong hoac qua lon")
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise ValueError("XML giao dien co DOCTYPE/ENTITY")
    start = xml_text.find("<?xml")
    if start < 0:
        start = xml_text.find("<hierarchy")
    root = ET.fromstring(xml_text[max(0, start):])
    if root.tag != "hierarchy":
        raise ValueError("unexpected root")
    nodes = sum(1 for _ in root.iter("node"))
    valid = 0
    elements, suspects = [], []
    width = height = 0
    for node in root.iter("node"):
        a = node.attrib
        m = BOUNDS_RE.fullmatch(a.get("bounds", ""))
        if not m:
            continue
        x1, y1, x2, y2 = map(int, m.groups())
        width, height = max(width, x2), max(height, y2)
        if x2 <= x1 or y2 <= y1:
            continue
        valid += 1
        clickable = a.get("clickable") == "true" or a.get("long-clickable") == "true"
        editable = "EditText" in a.get("class", "") or a.get("focusable") == "true" and a.get("password") == "true"
        text = clean(a.get("text")) or clean(a.get("content-desc"))
        for raw in (a.get("text"), a.get("content-desc")):
            if raw and INJECTION_RE.search(raw):
                suspects.append(clean(raw, 160))
        if not (clickable or editable or a.get("scrollable") == "true" or a.get("checkable") == "true"):
            continue
        if len(elements) >= MAX_NODES:
            continue
        elements.append({"i": len(elements), "text": text, "id": clean(a.get("resource-id"), 60),
                         "cls": clean(a.get("class"), 40).rsplit(".", 1)[-1], "pkg": clean(a.get("package"), 80),
                         "safe_click": a.get("clickable") == "true" and a.get("enabled") != "false" and x1 >= 0 and y1 >= 0, "click": clickable, "edit": editable, "check": a.get("checkable") == "true",
                         "checked": a.get("checked") == "true", "password": a.get("password") == "true",
                         "x": (x1 + x2) // 2, "y": (y1 + y2) // 2})
    packages = sorted({e["pkg"] for e in elements if e["pkg"]})
    signature = hashlib.sha1("|".join(sorted("%s:%s:%s" % (e["pkg"], e["id"], e["cls"]) for e in elements))
                             .encode()).hexdigest()[:12]
    return {"elements": elements, "packages": packages, "signature": signature, "injection_suspects": suspects[:5],
            "nodes": nodes, "valid_bounds": valid, "retained": len(elements),
            "size": [min(width, 10000), min(height, 10000)]}
