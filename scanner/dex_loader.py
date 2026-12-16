"""Nap DEX theo dung thu tu Android, bo qua DEX moi.

androguard.misc.AnalyzeAPK nap moi tep khop ``classes\\d*.dex``. Mau moi chen hang tram
``classes001.dex`` rong (toan byte 0): Android bo qua chung, con androguard gap la hong ca
luot va mat luon cac DEX that. Ham o day chi nap ``classes.dex``, ``classes2.dex``, ... (dung
o so dau tien bi thieu), dung nhu ART.
"""
import re

_DEX_NAME = re.compile(r"^classes(\d*)\.dex$")


def official_dex_names(files):
    """Ten DEX ma Android thuc su nap, theo thu tu."""
    files = set(files)
    names = []
    while True:
        name = "classes.dex" if not names else f"classes{len(names) + 1}.dex"
        if name not in files:
            return names
        names.append(name)


def decoy_dex_names(files):
    """Tep trong goc APK trong giong DEX nhung Android khong nap (vd classes001.dex, classes1.dex)."""
    files = set(files)
    official = set(official_dex_names(files))
    return sorted(f for f in files if _DEX_NAME.match(f) and f not in official)


def analyze_apk(path):
    """Nhu AnalyzeAPK nhung chi nap DEX chinh thuc; DEX hong bi bo qua va ghi lai.

    Tra ve (a, d, dx, info) voi info = {"decoy_dex": [...], "dex_errors": [...]}.
    Co DEX chinh thuc ma khong doc duoc cai nao -> ValueError (nguoi goi lui ve chi doc manifest).
    """
    # Nap muon: artifact_scan chi can ham doc ten tep, khong can androguard.
    from androguard.core import apk, dex
    from androguard.core.analysis.analysis import Analysis
    from androguard.decompiler import decompiler

    a = apk.APK(path)
    files = a.get_files()
    d, dx, errors = [], Analysis(), []
    for name in official_dex_names(files):
        try:
            df = dex.DEX(a.get_file(name), using_api=a.get_target_sdk_version())
        except Exception as exc:
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        dx.add(df)
        d.append(df)
        df.set_decompiler(decompiler.DecompilerDAD(df, dx))
    if errors and not d:
        raise ValueError("Không đọc được DEX chính thức nào: " + "; ".join(errors[:3]))
    dx.create_xref()
    return a, d, dx, {"decoy_dex": decoy_dex_names(files), "dex_errors": errors}
