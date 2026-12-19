"""Build ung dung doi chung lanh tinh cua Tang 4 (3 bien the, chung mot ma nguon).

  python -X utf8 sandbox/control_app/build.py --sdk <thu muc co android-14 va android-13> --out <thu muc ra>

Khong can Gradle, khong can mang. Can JDK 21. Khoa ky la khoa THU NGHIEM,
tu tao trong --out neu chua co: giu lai tep khoa do thi lan build sau ra dung SHA-256 cu.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
VARIANTS = {            # ten -> (nhan, man hinh launcher)
    'nav': ('AW Control Nav', 'HomeScreen'),
    'popup': ('AW Control Popup', 'PopupScreen'),
    'canvas': ('AW Control Canvas', 'CanvasScreen'),
}
SCREENS = ('HomeScreen', 'DetailScreen', 'RelatedScreen', 'OptionsScreen', 'ReportScreen',
           'PopupScreen', 'CanvasScreen')
KEY_PASS = 'android'    # mat khau quy uoc cua khoa debug Android, khong phai bi mat


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, encoding='utf-8', errors='replace')
    if p.returncode:
        sys.exit('FAILED %s\n%s%s' % (os.path.basename(str(cmd[0])), p.stdout, p.stderr))
    return p.stdout


def jdk_tool(name):
    """Windows chi dua java/javac vao PATH, khong co keytool: hoi java xem JDK nam o dau."""
    p = subprocess.run(['java', '-XshowSettings:properties', '-version'], capture_output=True, text=True)
    home = next((x.split('=', 1)[1].strip() for x in p.stderr.splitlines() if 'java.home =' in x), '')
    return os.path.join(home, 'bin', name)


def sha256(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def manifest(name):
    label, launcher = VARIANTS[name]
    rows = []
    for screen in SCREENS:
        cls = 'com.androwall.control.' + screen
        if screen == launcher:
            rows.append('        <activity android:name="%s" android:exported="true"><intent-filter>'
                        '<action android:name="android.intent.action.MAIN" />'
                        '<category android:name="android.intent.category.LAUNCHER" />'
                        '</intent-filter></activity>' % cls)
        else:
            rows.append('        <activity android:name="%s" android:exported="false" />' % cls)
    with open(os.path.join(HERE, 'AndroidManifest.xml'), encoding='utf-8') as f:
        text = f.read()
    head, body = text.split('<manifest', 1)          # chu thich dau tep co chua ten cac o trong
    body = (body.replace('@PACKAGE@', 'com.androwall.control.' + name).replace('@LABEL@', label)
            .replace('@ACTIVITIES@', '\n'.join(rows)))
    return '<?xml version="1.0" encoding="utf-8"?>\n<manifest' + body


def build(name, sdk, out, key, work):
    tools, jar = os.path.join(sdk, 'android-14'), os.path.join(sdk, 'android-13', 'android.jar')
    exe = '.exe' if os.name == 'nt' else ''
    aapt2 = os.path.join(tools, 'aapt2' + exe)
    man = os.path.join(work, 'AndroidManifest.xml')
    with open(man, 'w', encoding='utf-8', newline='\n') as f:
        f.write(manifest(name))
    res, gen, classes, base = (os.path.join(work, x) for x in ('res.zip', 'gen', 'classes', 'base.apk'))
    os.makedirs(classes)
    run(aapt2, 'compile', '--dir', os.path.join(HERE, 'res'), '-o', res)
    run(aapt2, 'link', '-I', jar, '--manifest', man, '--java', gen,
        '--custom-package', 'com.androwall.control', '-o', base, res)
    src = os.path.join(HERE, 'src', 'com', 'androwall', 'control')
    java = [os.path.join(src, f) for f in sorted(os.listdir(src))]
    # -parameters: javac 21 ghi tham so khong ten cho lop long, d8 8.2.2 gap la NullPointerException
    run('javac', '--release', '11', '-parameters', '-Xlint:-options', '-encoding', 'UTF-8', '-classpath', jar, '-d', classes,
        os.path.join(gen, 'com', 'androwall', 'control', 'R.java'), *java)
    found = sorted(os.path.join(d, f) for d, _, fs in os.walk(classes) for f in fs)
    run('java', '-cp', os.path.join(tools, 'lib', 'd8.jar'), 'com.android.tools.r8.D8', '--release',
        '--min-api', '26', '--lib', jar, '--output', work, *found)
    info = zipfile.ZipInfo('classes.dex', (1981, 1, 1, 1, 1, 2))      # gio co dinh: build lap lai duoc
    info.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(base, 'a') as z, open(os.path.join(work, 'classes.dex'), 'rb') as f:
        z.writestr(info, f.read())
    aligned = os.path.join(work, 'aligned.apk')
    run(os.path.join(tools, 'zipalign' + exe), '-f', '4', base, aligned)
    apk = os.path.join(out, 'control_%s.apk' % name)
    signer = ('java', '-jar', os.path.join(tools, 'lib', 'apksigner.jar'))
    run(*signer, 'sign', '--ks', key, '--ks-pass', 'pass:' + KEY_PASS, '--v1-signing-enabled', 'false',
        '--v4-signing-enabled', 'false', '--out', apk, aligned)
    run(*signer, 'verify', '--min-sdk-version', '26', apk)
    if run(aapt2, 'dump', 'permissions', apk).count('permission:'):
        sys.exit('FAILED: the control app must not request any permission')
    return {'package': 'com.androwall.control.' + name, 'sha256': sha256(apk), 'unsigned_sha256': sha256(aligned)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sdk', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    out, sdk = os.path.abspath(a.out), os.path.abspath(a.sdk)
    os.makedirs(out, exist_ok=True)
    key = os.path.join(out, 'control_test_key.p12')
    if not os.path.exists(key):
        run(jdk_tool('keytool'), '-genkeypair', '-keystore', key, '-storetype', 'PKCS12', '-storepass', KEY_PASS,
            '-alias', 'control', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650',
            '-dname', 'CN=AndroWall control app TEST KEY')
    done = {}
    for name in VARIANTS:
        work = tempfile.mkdtemp(prefix='awcontrol_')
        try:
            done[name] = build(name, sdk, out, key, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    with open(os.path.join(out, 'control_apks.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(done, f, indent=1, sort_keys=True)
        f.write('\n')
    print(json.dumps(done, indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
