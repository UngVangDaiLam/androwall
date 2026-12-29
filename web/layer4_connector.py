r"""Bo ket noi Tang 4: gui APK sang cong layer4_gate tren VM 101 qua SSH.

web/layer4_jobs.py goi file nay qua ANDROWALL_LAYER4_COMMAND:

    ANDROWALL_LAYER4_COMMAND='["python","/app/web/layer4_connector.py"]'
    LAYER4_SSH_TARGET=cherry@<IP Tailscale cua VM 101>
    LAYER4_DURATION=60          (tuy chon, 10..600 giay, giong cong)
    LAYER4_DRIVER=hybrid        (tuy chon: hybrid | monkey | agent | scripted; hybrid = Agent dieu khien, Monkey chi bo sung khi Agent be tac)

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

Khoi phuc chay ngam (LAYER4_RESET_IN_BACKGROUND=1, can LAYER4_AUTO_RESET=1): in bao cao ngay
(reset.status = auto_background) de web hien ket qua, roi mot tien trinh con tach ra lam
rollback + verify-reset. Tien trinh con giu khoa RESET_LOCK; luot ke tiep cho khoa nay truoc khi
gui APK, nen khong bao gio chay mau moi khi sandbox chua sach. Neu khoi phuc ngam that bai,
cong van o awaiting_reset va luot sau tu khoi phuc truoc (nhanh awaiting_reset o tren).
Nhat ky cua tien trinh con: RESET_LOG.

Mau phat hien Frida (cong v0.5):
    LAYER4_FRIDA=off            chay KHONG Frida ngay tu dau (`layer4_gate run <s> <driver> nofrida`)
    LAYER4_FRIDA_FALLBACK=1     (can LAYER4_AUTO_RESET=1) neu luot co Frida nghi bi phat hien hoac Frida
                                loi ma chua co du lieu (needs_control_run) -> khoi phuc sach (dong bo) -> chay lai cung mau KHONG Frida;
                                bao cao luot 2 nam trong report["no_frida_run"], viec khoi phuc con lai
                                la cua luot 2 (report["reset"]); reset cua luot 1 o "first_run_reset".
Sandbox cu (sandbox_stale): lan khoi phuc dat gan nhat qua 6 gio hoac khong ro -> khoi phuc truoc khi
chay (report["auto_pre_reset"]); khoi phuc hong thi van hoi cong, cong tu choi neu sandbox khong sach.

Frida im lang ngay tu dau (frida_hung): khoi phuc sach roi chay lai DUNG MOT lan, van co Frida; bao cao la
cua luot 2, luot 1 tom tat o report["hook_retry"]. Tat bang LAYER4_HOOK_RETRY=0 (lo do hang loat tat).

Moi luot van qua kiem cach ly + khoi phuc cua bo chay; khong luot nao chay tren may chua sach.
"""
import json
import os
import re
import subprocess
import sys
import time

try:
    import fcntl
except ImportError:                    # Windows: khong co fcntl/fork, chi khoi phuc ngam can den
    fcntl = None

try:
    from web import layer4_autoreset as autoreset
except ImportError:                     # chay nhu script: /app/web nam tren sys.path
    import layer4_autoreset as autoreset

# Giong scanner/layer4_compare.FRIDA_BROKEN (file nay chay nhu script, khong import scanner; test kiem).
FRIDA_BROKEN = ('ATTACH_FAILED', 'SCRIPT_ERROR', 'TOOL_ERROR', 'JAVA_ERROR', 'JAVA_NOT_READY', 'UNKNOWN')

KEY = os.environ.get('LAYER4_SSH_KEY', '/run/layer4_ssh/id_ed25519')
KNOWN_HOSTS = os.environ.get('LAYER4_SSH_KNOWN_HOSTS', '/run/layer4_ssh/known_hosts')
GATE = '~/lab/layer4_gate'
MAX_REPLY_BYTES = 25 * 1024 * 1024
DRIVERS = ('hybrid', 'monkey', 'agent', 'scripted')
MIN_DURATION, MAX_DURATION = 10, 600
# Phai >= RUNNER_EXTRA_S cua sandbox/vm101/layer4_gate (test kiem); + TRANSFER_S cho
# SSH, chep APK va hang doi cua cong.
GATE_EXTRA_S = {'monkey': 600 + 520, 'agent': 900 + 520, 'scripted': 900 + 520, 'hybrid': 900 + 520}
TRANSFER_S = 240
MAX_VERIFY_REPLY_BYTES = 256 * 1024
RESET_LOCK = os.environ.get('LAYER4_RESET_LOCK', '/tmp/androwall_layer4_reset.lock')
RESET_LOG = os.environ.get('LAYER4_RESET_LOG', '/tmp/androwall_layer4_reset.log')
LOCK_POLL_S = 2
# Moc lan khoi phuc dat gan nhat (mtime). Sandbox de lau thi Frida treo khi mo app: hong o ~31 va ~38 gio,
# con tot o ~3,7 gio; khoang giua chua do nen chon 6 gio. Mat moc (container moi) = coi nhu da cu.
RESET_MARK = os.environ.get('LAYER4_RESET_MARK', '/tmp/androwall_layer4_reset.ok')
MAX_SANDBOX_AGE_S = 6 * 3600


def background_reset(environ=None):
    environ = os.environ if environ is None else environ
    return (autoreset.enabled(environ)
            and str(environ.get('LAYER4_RESET_IN_BACKGROUND', '')).strip() == '1')


def sandbox_stale(now=None):
    try:
        age = (time.time() if now is None else now) - os.path.getmtime(RESET_MARK)
    except OSError:
        return True
    return not 0 <= age < MAX_SANDBOX_AGE_S


def restore(auto_cfg, base):
    """autoreset.auto_reset + ghi moc thoi gian khi cong xac nhan sandbox sach."""
    res = autoreset.auto_reset(auto_cfg, verifier(base))
    if res['status'] == 'verified':
        try:
            with open(RESET_MARK, 'w') as f:
                f.write(str(res.get('finished_at')))
        except OSError as exc:              # khong ghi duoc: luot sau khoi phuc them mot lan
            sys.stderr.write('layer4_connector: khong ghi duoc moc khoi phuc: %s\n' % exc.__class__.__name__)
    return res


def wait_reset_lock(timeout, sleep=time.sleep, clock=time.monotonic):
    """Mo + khoa doc quyen RESET_LOCK (cho khoi phuc ngam cua luot truoc). Tra fd dang giu khoa."""
    fd = os.open(RESET_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    deadline = clock() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if clock() >= deadline:
                os.close(fd)
                fail(3, 'khoi phuc ngam cua luot truoc chua xong sau %d s' % timeout)
            sleep(LOCK_POLL_S)


def detach():
    """Tach tien trinh: cha tra True (da xong, thoat), con tra False va thoi giu stdout/stderr
    cua web (de subprocess.run ben web ket thuc ngay). Con van giu fd khoa ke thua."""
    sys.stdout.flush()
    sys.stderr.flush()
    if os.fork():
        return True
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    log = os.open(RESET_LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(null, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    return False


def settings(environ=None):
    """(duration, driver) tu bien moi truong; ValueError neu sai."""
    environ = os.environ if environ is None else environ
    duration = str(environ.get('LAYER4_DURATION', '60')).strip()
    if not re.fullmatch(r'[0-9]{1,4}', duration) or not MIN_DURATION <= int(duration) <= MAX_DURATION:
        raise ValueError('LAYER4_DURATION phai la so giay %d..%d' % (MIN_DURATION, MAX_DURATION))
    driver = str(environ.get('LAYER4_DRIVER', 'hybrid')).strip() or 'hybrid'
    if driver not in DRIVERS:
        raise ValueError('LAYER4_DRIVER phai la mot trong %s' % '|'.join(DRIVERS))
    return int(duration), driver


def frida_settings(environ=None):
    """(frida_on, fallback) tu LAYER4_FRIDA / LAYER4_FRIDA_FALLBACK; ValueError neu sai."""
    environ = os.environ if environ is None else environ
    mode = str(environ.get('LAYER4_FRIDA', 'on')).strip().lower() or 'on'
    if mode not in ('on', 'off'):
        raise ValueError('LAYER4_FRIDA phai la on | off')
    fallback = str(environ.get('LAYER4_FRIDA_FALLBACK', '')).strip() == '1'
    return mode == 'on', fallback and mode == 'on' and autoreset.enabled(environ)


def retry_enabled(environ=None):
    environ = os.environ if environ is None else environ
    return (autoreset.enabled(environ) and str(environ.get('LAYER4_HOOK_RETRY', '1')).strip() != '0'
            and str(environ.get('LAYER4_FRIDA', 'on')).strip().lower() != 'off')


def run_budget_s(environ=None):
    """Han chot cua MOT phien SSH 'run'."""
    duration, driver = settings(environ)
    return duration + GATE_EXTRA_S[driver] + TRANSFER_S


def budget_s(environ=None):
    """Han chot cua ca bo ket noi: luot chay + toi da 2 vong tu khoi phuc (truoc va sau);
    chay lai khong Frida va chay lai khi Frida treo: moi loai them 1 luot chay + 1 vong khoi phuc."""
    extra = 2 * autoreset.RESET_BUDGET_S if autoreset.enabled(environ) else 0
    total = run_budget_s(environ) + extra
    try:
        fallback = frida_settings(environ)[1]
    except ValueError:
        fallback = False
    if fallback:
        total += run_budget_s(environ) + autoreset.RESET_BUDGET_S
    if retry_enabled(environ):
        total += run_budget_s(environ) + autoreset.RESET_BUDGET_S
    return total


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
        frida_on, fallback = frida_settings()
    except ValueError as exc:
        fail(2, str(exc))
    for path in (KEY, KNOWN_HOSTS, apk):
        if not os.path.isfile(path):
            fail(2, 'khong thay file: %s' % path)

    if background_reset() and fcntl is None:
        fail(2, 'LAYER4_RESET_IN_BACKGROUND=1 can fcntl/fork (Linux); tat bien nay khi chay tren Windows')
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
    if auto_cfg is not None and background_reset():
        wait_reset_lock(autoreset.RESET_BUDGET_S + 60)
    pre = restore(auto_cfg, base) if auto_cfg is not None and sandbox_stale() else None
    report = run_gate(base, apk, sha256, duration, driver, frida_on)
    if auto_cfg is not None:
        if pre is not None:
            report['auto_pre_reset'] = pre
        if report.get('status') == 'awaiting_reset':
            # vua khoi phuc hong thi khong thu lai: giu dung toi da 2 vong cua budget_s
            res = pre or restore(auto_cfg, base)
            if res['status'] == 'verified':
                report = run_gate(base, apk, sha256, duration, driver, frida_on)
                report['auto_pre_reset'] = res
            else:
                report['reset'] = {'status': 'auto_failed', 'auto': res}
        if retry_enabled():
            report = hook_retry(base, apk, sha256, duration, driver, report, auto_cfg)
        if fallback:
            report = frida_fallback(base, apk, sha256, duration, driver, report, auto_cfg)
        reset = report.get('reset')
        if (isinstance(reset, dict) and reset.get('status') == 'awaiting_external'
                and background_reset()):
            sys.stdout.write(json.dumps(dict(report, reset=dict(reset, status='auto_background')),
                                        ensure_ascii=True))
            if detach():
                return
            res = restore(auto_cfg, base)
            sys.stdout.write('%s rollback ngam %s: %s\n' % (
                time.strftime('%Y-%m-%dT%H:%M:%S'), sha256[:16], json.dumps(res, ensure_ascii=True)))
            sys.stdout.flush()
            os._exit(0)
        if isinstance(reset, dict) and reset.get('status') == 'awaiting_external':
            res = restore(auto_cfg, base)
            report['reset'] = dict(reset, auto=res,
                                   status='auto_verified' if res['status'] == 'verified' else 'auto_failed')
    sys.stdout.write(json.dumps(report, ensure_ascii=True))
    sys.stdout.flush()


# Frida thay app nhung treo khi gan vao, Android tat app sau 10 s
ATTACH_LOST = 'Failed to handle spawn: unable to find process'


def frida_hung(report):
    """Script chua nap vi Frida im lang hoac treo luc gan vao app. Loi co ly do khac (sap, thieu ABI...) khong tinh."""
    frida = report.get('frida')
    return (report.get('status') == 'hooks_failed' and isinstance(frida, dict)
            and frida.get('last') is None
            and (frida.get('state') == 'UNKNOWN' and not frida.get('error')
                 or str(frida.get('error')).startswith(ATTACH_LOST)))


def hook_retry(base, apk, sha256, duration, driver, report, auto_cfg):
    """Khoi phuc roi chay lai mot lan. Khong chay lai duoc thi giu bao cao luot 1."""
    reset = report.get('reset')
    if not frida_hung(report) or not isinstance(reset, dict) or reset.get('status') != 'awaiting_external':
        return report
    res = restore(auto_cfg, base)
    report['reset'] = dict(reset, auto=res,
                           status='auto_verified' if res['status'] == 'verified' else 'auto_failed')
    if res['status'] != 'verified':
        report['hook_retry'] = {'status': 'skipped', 'reason': 'khoi phuc truoc luot chay lai that bai'}
        return report
    try:
        second = run_gate(base, apk, sha256, duration, driver)
    except SystemExit as exc:
        report['hook_retry'] = {'status': 'skipped', 'reason': 'luot chay lai loi (ma %s)' % exc.code}
        return report
    if second.get('status') == 'awaiting_reset':
        report['hook_retry'] = {'status': 'skipped', 'reason': 'sandbox chua sach cho luot chay lai'}
        return report
    if 'auto_pre_reset' in report:
        second['auto_pre_reset'] = report['auto_pre_reset']
    second['hook_retry'] = {'status': 'done', 'first_status': report['status'],
                            'first_frida': report['frida'], 'first_reset': report['reset']}
    return second


def needs_control_run(report):
    """Co dang chay mot luot doi chung khong Frida khong. Bao cao cu (khong co launch) giu quy tac cu."""
    def part(key):
        return report.get(key) if isinstance(report.get(key), dict) else {}

    if report.get('frida_mode', 'on') != 'on':
        return False
    suspected = bool(part('anti_analysis').get('suspected'))
    launch = part('launch')
    if not launch:
        return suspected
    if launch.get('state') in ('MISSING_SPLIT', 'INSTALL_FAILED', 'NO_LAUNCHER'):
        return False
    if re.search(r'ClassNotFoundException|NoClassDefFoundError', str(launch.get('crash') or '')):
        return False                        # loi dong goi: chay lai cung crash nhu the
    if report.get('events') or part('observed').get('net_endpoints') or report.get('dropped_files'):
        return False                        # da co du lieu: giu ket qua mot phan
    return suspected or part('frida').get('state') in FRIDA_BROKEN


def frida_fallback(base, apk, sha256, duration, driver, report, auto_cfg):
    """Du dieu kien (needs_control_run) -> khoi phuc sach roi chay DUNG MOT luot KHONG Frida.
    Loi o luot 2 khong lam mat bao cao luot 1 (ghi vao no_frida_run.status)."""
    if not needs_control_run(report):
        return report
    reset = report.get('reset') if isinstance(report.get('reset'), dict) else None
    if reset is not None and reset.get('status') == 'awaiting_external':
        res = restore(auto_cfg, base)
        report['reset'] = dict(reset, auto=res,
                               status='auto_verified' if res['status'] == 'verified' else 'auto_failed')
        if res['status'] != 'verified':
            report['no_frida_run'] = {'status': 'skipped', 'reason': 'khoi phuc sau luot co Frida that bai'}
            return report
    try:
        second = run_gate(base, apk, sha256, duration, driver, False)
    except SystemExit as exc:
        report['no_frida_run'] = {'status': 'skipped', 'reason': 'luot khong Frida loi (ma %s)' % exc.code}
        return report
    if second.get('status') == 'awaiting_reset':
        report['no_frida_run'] = {'status': 'skipped', 'reason': 'sandbox chua sach cho luot khong Frida'}
        return report
    report['first_run_reset'] = report.get('reset')
    report['reset'] = second.get('reset')        # viec khoi phuc con lai la cua luot 2
    report['no_frida_run'] = second
    return report


def run_gate(base, apk, sha256, duration, driver, frida=True):
    """Mot phien 'run': APK qua stdin, tra report cua bo chay (hoac fail())."""
    request = '%s run %d %s' % (GATE, duration, driver) + ('' if frida else ' nofrida')
    with open(apk, 'rb') as src:
        try:
            p = subprocess.run(base + [request], stdin=src,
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
