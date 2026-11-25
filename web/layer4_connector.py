r"""Bo ket noi Tang 4: gui APK sang cong layer4_gate tren VM 101 qua SSH.

web/layer4_jobs.py goi file nay qua ANDROWALL_LAYER4_COMMAND:

    ANDROWALL_LAYER4_COMMAND='["python","/app/web/layer4_connector.py"]'
    LAYER4_SSH_TARGET=cherry@<IP Tailscale cua VM 101>
    LAYER4_DURATION=60          (tuy chon, 10..600 giay, giong cong)
    LAYER4_DRIVER=monkey        (tuy chon: monkey | agent | scripted)

va tu them 2 doi so cuoi: <duong dan APK> <SHA256>. APK di qua stdin cua mot phien
SSH duy nhat; cong tra mot dong JSON; file nay in ra stdout dung report.json cua
bo chay (layer = 4) de layer4_jobs kiem tra tiep.

Ma thoat: 0 = co bao cao (xem "status" ben trong); 2 = cau hinh/doi so sai;
3 = cong khong tao duoc bao cao; 4 = loi SSH hoac phan hoi khong hop le.
Ly do loi in ra stderr. Khong bao gio tat kiem tra khoa may chu (StrictHostKeyChecking).
budget_s() la han chot cua ca phien SSH; web/layer4_jobs.py dung cung ham nay (+ du phong)
de khong cat ngang mot luot chay hop le (cong v0.3: thoi luong + phan cong them cua driver).

Tu khoi phuc (web/layer4_autoreset.py, LAYER4_AUTO_RESET=1): sau luot chay ma bao cao co
reset.status = awaiting_external, bo ket noi rollback VM 113 qua Proxmox roi goi
`layer4_gate verify-reset`; bao cao doi reset.status thanh auto_verified / auto_failed. Neu cong
tu choi vi awaiting_reset (luot truoc chua khoi phuc), bo ket noi khoi phuc mot lan roi chay lai.
"""
import json
import os
import re
import subprocess
import sys

try:
    from web import layer4_autoreset as autoreset
except ImportError:                     # chay nhu script: /app/web nam tren sys.path
    import layer4_autoreset as autoreset

KEY = os.environ.get('LAYER4_SSH_KEY', '/run/layer4_ssh/id_ed25519')
KNOWN_HOSTS = os.environ.get('LAYER4_SSH_KNOWN_HOSTS', '/run/layer4_ssh/known_hosts')
GATE = '~/lab/layer4_gate'
MAX_REPLY_BYTES = 25 * 1024 * 1024
DRIVERS = ('monkey', 'agent', 'scripted')
MIN_DURATION, MAX_DURATION = 10, 600
# Phai >= RUNNER_EXTRA_S cua sandbox/vm101/layer4_gate (test kiem); + TRANSFER_S cho
# SSH, chep APK va hang doi cua cong.
GATE_EXTRA_S = {'monkey': 600 + 520, 'agent': 900 + 520, 'scripted': 900 + 520}
TRANSFER_S = 240
MAX_VERIFY_REPLY_BYTES = 256 * 1024


def settings(environ=None):
    """(duration, driver) tu bien moi truong; ValueError neu sai."""
    environ = os.environ if environ is None else environ
    duration = str(environ.get('LAYER4_DURATION', '60')).strip()
    if not re.fullmatch(r'[0-9]{1,4}', duration) or not MIN_DURATION <= int(duration) <= MAX_DURATION:
        raise ValueError('LAYER4_DURATION phai la so giay %d..%d' % (MIN_DURATION, MAX_DURATION))
    driver = str(environ.get('LAYER4_DRIVER', 'monkey')).strip() or 'monkey'
    if driver not in DRIVERS:
        raise ValueError('LAYER4_DRIVER phai la mot trong %s' % '|'.join(DRIVERS))
    return int(duration), driver


def run_budget_s(environ=None):
    """Han chot cua MOT phien SSH 'run'."""
    duration, driver = settings(environ)
    return duration + GATE_EXTRA_S[driver] + TRANSFER_S


def budget_s(environ=None):
    """Han chot cua ca bo ket noi: luot chay + toi da 2 vong tu khoi phuc (truoc va sau)."""
    extra = 2 * autoreset.RESET_BUDGET_S if autoreset.enabled(environ) else 0
    return run_budget_s(environ) + extra


def fail(code, message):
    sys.stderr.write('layer4_connector: %s\n' % message)
    sys.exit(code)


def main(argv):
    if len(argv) != 2:
        fail(2, 'can dung 2 doi so: <apk> <sha256>')
    apk, sha256 = argv
    if not re.fullmatch(r'[0-9a-f]{64}', sha256):
        fail(2, 'SHA256 khong hop le')
    target = os.environ.get('LAYER4_SSH_TARGET', '')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9.:-]{1,253}', target):
        fail(2, 'LAYER4_SSH_TARGET phai co dang user@host')
    try:
        duration, driver = settings()
    except ValueError as exc:
        fail(2, str(exc))
    for path in (KEY, KNOWN_HOSTS, apk):
        if not os.path.isfile(path):
            fail(2, 'khong thay file: %s' % path)

    auto_cfg = None
    if autoreset.enabled():
        try:
            auto_cfg = autoreset.load_config()
        except ValueError as exc:
            fail(2, str(exc))

    base = ['ssh', '-i', KEY, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + KNOWN_HOSTS,
            '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15',
            '-o', 'ServerAliveCountMax=4', '-T', target]
    report = run_gate(base, apk, sha256, duration, driver)
    if auto_cfg is not None:
        if report.get('status') == 'awaiting_reset':
            res = autoreset.auto_reset(auto_cfg, verifier(base))
            if res['status'] == 'verified':
                report = run_gate(base, apk, sha256, duration, driver)
                report['auto_pre_reset'] = res
            else:
                report['reset'] = {'status': 'auto_failed', 'auto': res}
        reset = report.get('reset')
        if isinstance(reset, dict) and reset.get('status') == 'awaiting_external':
            res = autoreset.auto_reset(auto_cfg, verifier(base))
            report['reset'] = dict(reset, auto=res,
                                   status='auto_verified' if res['status'] == 'verified' else 'auto_failed')
    sys.stdout.write(json.dumps(report, ensure_ascii=True))
    sys.stdout.flush()


def run_gate(base, apk, sha256, duration, driver):
    """Mot phien 'run': APK qua stdin, tra report cua bo chay (hoac fail())."""
    with open(apk, 'rb') as src:
        try:
            p = subprocess.run(base + ['%s run %d %s' % (GATE, duration, driver)], stdin=src,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=run_budget_s())
        except subprocess.TimeoutExpired:
            fail(4, 'het han chot %d s cho phien SSH' % run_budget_s())

    out = p.stdout[:MAX_REPLY_BYTES + 1]
    if len(out) > MAX_REPLY_BYTES:
        fail(4, 'phan hoi cua cong qua lon')
    try:
        reply = json.loads(out.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        reply = None
    if not isinstance(reply, dict) or 'gate_version' not in reply:
        err = p.stderr.decode('utf-8', 'replace').strip()[-300:]
        fail(4, 'SSH/cong khong tra JSON hop le (ma thoat ssh %d): %s' % (p.returncode, err))

    report = reply.get('report')
    if not isinstance(report, dict):
        fail(3, 'cong khong co bao cao: %s (%s)' % (str(reply.get('status'))[:40],
                                                     str(reply.get('note'))[:300]))
    if report.get('sha256') != sha256:
        fail(4, 'SHA256 trong bao cao khac APK da gui')
    return report


def verifier(base):
    """verify(timeout) cho autoreset: tra loi JSON cua `layer4_gate verify-reset`, None neu loi."""
    def verify(timeout):
        try:
            p = subprocess.run(base + ['%s verify-reset' % GATE], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        try:
            reply = json.loads(p.stdout[:MAX_VERIFY_REPLY_BYTES].decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            return None
        return reply if isinstance(reply, dict) and 'gate_version' in reply else None
    return verify


if __name__ == '__main__':
    main(sys.argv[1:])
