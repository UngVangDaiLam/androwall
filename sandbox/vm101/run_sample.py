#!/usr/bin/env python3
"""AndroWall Layer 4 - dynamic runner v0.6 (Monkey / agent / scripted + fixed Frida hooks
+ YARA on files the app drops at run time + isolation check and snapshot reset).

Usage:
  ~/lab-venv/bin/python ~/lab/run_sample.py APK --benign [--duration 60] [--driver monkey] [--no-frida]
  --driver monkey   : random input (v0.1 behaviour, the default)
  --driver scripted : sandbox/agent.py with a fixed script (--script, default ~/lab/agent_script.json)
  --driver agent    : sandbox/agent.py with an OpenAI-style model (--llm or env L4_LLM_URL,
                      --model / L4_LLM_MODEL, --api-key-env / L4_LLM_KEY_ENV). The model sees
                      screen text only, never the APK or the Frida log.
For agent/scripted, --duration is the agent's total deadline (seconds).

Isolation (v0.3). Without --benign (= every sample from the web) the runner only installs
the APK when ALL of these hold, otherwise it writes a report with a refusal status:
  - no ~/lab/.sandbox_dirty flag (a previous reset failed)          else sandbox_dirty
  - no ~/lab/.needs_reset flag (previous sample not yet cleaned
    up and verified; applies to --benign runs too)                  else awaiting_reset
  - from INSIDE Android, every egress probe (L4_EGRESS_PROBES,
    "ip:port,..."; IP literals, no DNS) fails over TCP and ICMP     else isolation_failed
A reset that fails sets ~/lab/.sandbox_dirty: every later run is refused until an
operator restores the snapshot by hand and deletes the flag.
The VM's own default route is only recorded (host_default_route): VM 101 needs a route
for Tailscale; what must be cut is the Android device's way out.

Reset (v0.4), two modes:
  - L4_RESET_COMMAND set (JSON array): run after the sample, then checked (as in v0.3).
  - L4_RESET_COMMAND unset = EXTERNAL reset (VM 101 cannot reach the hypervisor). Before an
    unknown sample is installed, ~/lab/.needs_reset is written (third-party packages before
    install); after the run a random canary file is left in /data/local/tmp on the device.
    Every later run is refused until an operator rolls the Android VM back to its clean
    snapshot and `run_sample.py --verify-reset` (gate: `layer4_gate verify-reset`) checks:
    root adb, no package beyond the pre-install list, canary gone (= the disk really went
    back), egress still blocked. Pass -> flag removed, ~/lab/.last_reset_verified written.
    Definite failure (canary still there, extra package, egress open, unreadable flag) ->
    ~/lab/.sandbox_dirty. Device not reachable / not measurable -> flag kept, retry later.

Anti-Frida (v0.5):
  --no-frida : frida-server is stopped and its port forward removed; the app is launched
               without any hook. Observed: process liveness, sockets owned by the app uid
               (/proc/net/tcp*, udp*), logcat and dropped files (same YARA scan).
  Both modes run the same observer, so a run with Frida and one without can be compared
  (scanner/layer4_compare.py). With Frida, report["anti_analysis"] lists signals that the
  sample noticed it: app not launched / frida session ended / process gone early /
  frida-related lines in logcat. These are SUSPICIONS; a crash looks the same. Only a
  second run without Frida that behaves differently counts as evidence.

Launch, hook milestones, sources (v0.6):
  report["run_id"]   : one random id per run, also printed by hooks.js (MARK lines).
  report["launch"]   : launcher query, launch request and its answer, then a lifecycle watch of
                       up to L4_LAUNCH_WAIT_S seconds (default 15, max 20) on pid AND logcat.
                       NO_LAUNCHER only when the query worked; LAUNCH_TIMEOUT only when both
                       sources still answered at the end, else OBSERVATION_UNKNOWN.
                       Android shows a permission review screen BEFORE it starts an app with
                       target SDK <= 22 installed without -g: "Continue" is tapped once, as a
                       user would, and the watch restarts (launch.permission_review).
                       PERMISSION_REVIEW = still on that screen; not a sign of evasion.
                       execution = confirmed only with launch.evidence (an Activity callback, a
                       drawn window, an API event, a socket, a dropped file, or app code in the
                       crash trace). Sockets count only for a uid no other package shares (else
                       they go to observed.net_unattributed), files only in /data/data/<pkg>.
                       A live process alone proves nothing: status then is
                       execution_unconfirmed, coverage none, dynamic_available 0.
  report["frida"]    : milestones (null = no evidence), state, first error (redacted), exit code.
  report["sources"]  : process / log / network / files / api, each with its own status.
                       events 0 = observed, nothing seen; null = not observed (see error).
  report["coverage"] : full / partial / none. "status" keeps its v0.5 values
                       and adds execution_unconfirmed.

Order of one run (tests/test_run_sample.py checks it):
  [isolation check] -> install (-g only for monkey) -> snapshot BEFORE (installed, not yet opened)
  -> frida (spawn gating) -> launch -> driver -> stop frida -> logcat -> parse hook log
  -> force-stop -> snapshot AFTER -> collect + YARA -> uninstall -> [reset]
Uninstalling deletes /data/data/<pkg>, so the AFTER snapshot and collect() always run
first, also when the app did not launch. Pulled files are only read, hashed and
YARA-scanned; they are never executed. Needs ~/lab/sandbox (copy of the repo's
sandbox/ package) and ~/lab/rules/layer2.yar (copy of scanner/rules/layer2.yar).
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib

LAB = os.environ.get('L4_LAB') or os.path.expanduser('~/lab')
if LAB not in sys.path:
    sys.path.insert(0, LAB)          # ~/lab/sandbox
FRIDA = os.path.expanduser('~/lab-venv/bin/frida')
HOOKS = os.path.join(LAB, 'hooks.js')
RULES = os.path.join(LAB, 'rules', 'layer2.yar')
DEVICE = os.environ.get('L4_DEVICE', '10.10.10.106:5555')
FRIDA_SERVER = '/data/local/tmp/frida-server'
# Step D: Frida 17.26.2 hooks only the first Frida session after a rollback; later sessions in
# the same boot never get READY. Every Frida run leaves this file; the rollback removes it.
FRIDA_MARK = '/data/local/tmp/.l4_frida_used'
VERSION = '0.6'
# one model call must fit in the shared 90 s budget (value used in pilot B6.9 with Ollama qwen2.5:3b)
LLM_TIMEOUT_S = 18
DRIVERS = ('monkey', 'agent', 'scripted')
DIRTY_FLAG_NAME = '.sandbox_dirty'
NEEDS_RESET_NAME = '.needs_reset'
VERIFIED_NAME = '.last_reset_verified'
CANARY_RE = re.compile(r'/data/local/tmp/\.l4_canary_[0-9a-f]{16}')
MAX_FLAG_BYTES = 256 * 1024
# Egress probes from inside Android: public resolvers on ports that are always open, so a
# probe that fails means the path is cut (not that the service is down).
DEFAULT_PROBES = ('1.1.1.1:443', '8.8.8.8:53', '9.9.9.9:443')
PROBE_RE = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})')
MAX_PROBES = 8
RESET_TIMEOUT_S = 300
DEVICE_BACK_TRIES = 20
# Agent: frida must outlive the agent. The deadline is checked between steps, so one step
# that started just before it (model call <= 60 s + a few adb calls <= 30 s each) may overrun.
AGENT_FRIDA_MARGIN_S = 240
COLLECT_BUDGET_S = 150
MAX_EVENTS = 2000
# Split bundle (.apks/.xapk): limits against ZIP bombs.
MAX_SPLITS = 100
MAX_SPLIT_BYTES = 1024 * 1024 * 1024
MAX_SCRIPT_REPLIES = 200
# Observer (v0.5): one adb call every OBS_INTERVAL_S while the driver runs.
OBS_INTERVAL_S = 3
OBS_MAX_SAMPLES = 400
OBS_MAX_ENDPOINTS = 50
NET_MARK = '@@NET'
TCP_STATES = {'01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1',
              '05': 'FIN_WAIT2', '06': 'TIME_WAIT', '07': 'CLOSE', '08': 'CLOSE_WAIT',
              '09': 'LAST_ACK', '0A': 'LISTEN', '0B': 'CLOSING'}
# Frida CLI lines when the target dies under it.
FRIDA_ENDED_RE = re.compile(r'Process terminated|Process crashed|Target process terminated|'
                            r'Failed to (?:spawn|attach)', re.I)
# Words anti-Frida code typically logs or names (threads gum-js-loop / gmain / linjector).
ANTI_LOG_RE = re.compile(r'\b(?:frida|gum-js-loop|gmain|linjector|re\.frida|frida-agent|'
                         r'frida-gadget|27042|xposed|substrate)\b', re.I)
# A process gone before this share of the driver time = 'process_gone_early'.
EARLY_GONE_SHARE = 0.5
# Lifecycle watch (v0.6).
LAUNCH_WAIT_S, LAUNCH_WAIT_MAX_S = 15, 20
# frida prints this once spawn gating is on. Seen 8-22 s after start; an app opened earlier is missed.
GATE_LINE, GATE_WAIT_MAX_S = 'Waiting for spawn', 30
# The first process held after gating is sometimes never reported and stays frozen, so a system
# provider (no window) is started first, until frida reports it.
PRIME_PKG, PRIME_URI = 'com.android.providers.calendar', 'content://com.android.calendar/calendars'
PRIME_TRIES, PRIME_TIMEOUT_S = 3, 8
LAUNCH_POLL_S = 1
SETTLE_S = 5                         # after the start: gone within this time = ended early
LAUNCH_TAGS = ('ActivityManager:I', 'AndroidRuntime:E', 'libc:F', 'DEBUG:F')
REVIEW_RE = re.compile(r'mCurrentFocus=Window\{\S+ u\d+ (com\.(?:google\.)?android\.permissioncontroller)/'
                       r'[\w.]+\.ReviewPermissionsActivity\}')
REJECTED_RE = re.compile(r'No activities found to run|SecurityException|Permission Denial')
EXECUTED = ('STARTED', 'PROCESS_EXITED', 'CRASHED_JAVA', 'CRASHED_NATIVE')
# Proof that the app itself ran. The callback lines are written by the app process (its pid).
EXEC_FILTER = r'[aw]m_on_[a-z_]+_called|Displayed %s/'
CALLBACK_RE = re.compile(r'\b[aw]m_on_[a-z_]+_called\b')
EXEC_MAX_LINES = 400
FRAMEWORK_FRAME_RE = re.compile(r'at (?:android\.(?!support\.|arch\.)|com\.android\.|java\.|javax\.|dalvik\.|'
                                r'libcore\.|sun\.|jdk\.)')
# Frida milestones printed by hooks.js: MARK <NAME> run=<id> t=<device ms> [expected=<n>]
MARK_RE = re.compile(r'MARK (SCRIPT_LOADED|JAVA_READY|JAVA_ERROR|HOOKS_DONE) run=(\w*) t=(\d+)'
                     r'(?: expected=(\d+))?')
# One hooked method per group is enough; a missing group means the API source is not complete.
REQUIRED_HOOKS = {
    'dex_loading': ('dalvik.system.DexClassLoader.$init',),
    'network': ('java.net.URL.openConnection', 'java.net.Socket.connect'),
    'sms': ('android.telephony.SmsManager.sendTextMessage',),
    'shell': ('java.lang.Runtime.exec',),
}
ATTACH_ERR_RE = re.compile(r'Failed to attach', re.I)
SCRIPT_TIMEOUT_RE = re.compile(r'Failed to load script:.*tim(?:e|ed)\s*out', re.I)
SCRIPT_ERR_RE = re.compile(r'Failed to load script|SyntaxError|ReferenceError|TypeError', re.I)
TOOL_ERR_RE = re.compile(r'(?:failed|unable) to (?:connect|start|spawn|find|enumerate)|'
                         r'connection (?:refused|closed)|^Traceback|^usage:', re.I)
ANY_ERR_RE = re.compile(r'\b\w*(?:error|exception)\b|\bfailed\b|\bunable\b|\brefused\b|^Traceback', re.I)


def sh(cmd, timeout=60):
    """Run a command, return (returncode, stdout+stderr). 124 = timeout, 127 = not startable."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, text=True, errors='replace')
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else ''
        return 124, out
    except OSError as e:
        return 127, 'cannot run %s: %s' % (os.path.basename(cmd[0]), type(e).__name__)


def adb(*args, timeout=60):
    return sh(['adb', '-s', DEVICE] + list(args), timeout=timeout)


def make_driver():
    """Device driver for snapshot / pull / agent (device-side arguments are shlex-quoted)."""
    from sandbox.adb import AdbDriver
    return AdbDriver(DEVICE)


def has_default_route():
    for fam in ('-4', '-6'):
        rc, out = sh(['ip', fam, 'route', 'show', 'default'])
        if out.strip():
            return True
    return False


def packages():
    rc, out = adb('shell', 'pm', 'list', 'packages', '-3')
    return set(l.strip()[8:] for l in out.splitlines() if l.startswith('package:'))


def prepare_device(frida=True):
    """Root adb + frida-server (or, frida=False, frida-server stopped and its port forward
    removed). Returns None when ready, else a short reason."""
    sh(['adb', 'connect', DEVICE])
    rc, out = adb('shell', 'id')
    if 'uid=0' not in out:
        adb('root')
        time.sleep(3)
        sh(['adb', 'connect', DEVICE])
        rc, out = adb('shell', 'id')
    if 'uid=0' not in out:
        return 'no root adb shell on %s: %s' % (DEVICE, out.strip()[-200:])
    if not frida:
        adb('forward', '--remove', 'tcp:27042')
        for _ in range(3):
            rc, out = adb('shell', 'pidof frida-server')
            if not out.strip():
                return None
            # never pkill -f: it matches the command line of this sh too and kills it first
            adb('shell', 'kill -9 $(pidof frida-server)')
            time.sleep(1)
        return 'frida-server still running; a run without Frida is not possible'
    rc, out = adb('shell', 'pidof frida-server')
    if not out.strip():
        adb('shell', FRIDA_SERVER + ' -D')
        time.sleep(2)
    adb('forward', 'tcp:27042', 'tcp:27042')
    return None


def egress_probes(raw=None):
    """[(ip, port)] from L4_EGRESS_PROBES or the defaults. Raises ValueError on bad input."""
    raw = os.environ.get('L4_EGRESS_PROBES') if raw is None else raw
    items = [x.strip() for x in raw.split(',')] if raw else list(DEFAULT_PROBES)
    if not items or len(items) > MAX_PROBES:
        raise ValueError('need 1..%d probes' % MAX_PROBES)
    probes = []
    for item in items:
        m = PROBE_RE.fullmatch(item)
        if not m:
            raise ValueError('probe must be ip:port')
        ip = str(ipaddress.IPv4Address(m.group(1)))      # rejects 999.1.1.1
        port = int(m.group(2))
        if not 1 <= port <= 65535:
            raise ValueError('probe port out of range')
        probes.append((ip, port))
    return probes


def _exit_code(out, name):
    m = re.search(r'^%s=(\d+)\s*$' % name, out, re.M)
    return int(m.group(1)) if m else None


def check_egress(probes):
    """Try every probe from INSIDE Android (TCP via toybox nc, then ICMP).
    'open'    : at least one probe got through;
    'blocked' : every probe was really attempted (tool present, adb answered) and failed;
    'unknown' : anything else - never treated as isolated."""
    results = []
    for ip, port in probes:          # ip/port are validated literals, safe in the device shell
        rc, out = adb('shell', 'toybox nc -w 3 %s %d </dev/null >/dev/null 2>&1; echo NC=$?; '
                      'ping -c 1 -W 2 %s >/dev/null 2>&1; echo PING=$?' % (ip, port, ip), timeout=20)
        results.append({'target': '%s:%d' % (ip, port), 'tcp_exit': _exit_code(out, 'NC'),
                        'icmp_exit': _exit_code(out, 'PING')})
    if any(r['tcp_exit'] == 0 or r['icmp_exit'] == 0 for r in results):
        status = 'open'
    elif all(r['tcp_exit'] not in (None, 127) for r in results):
        status = 'blocked'
    else:
        status = 'unknown'
    return {'status': status, 'probes': results}


def reset_command(raw=None):
    """L4_RESET_COMMAND as an argv list, or None when unset. Raises ValueError on bad input."""
    raw = os.environ.get('L4_RESET_COMMAND') if raw is None else raw
    if not raw or not raw.strip():
        return None
    cmd = json.loads(raw)
    if (not isinstance(cmd, list) or not cmd
            or any(not isinstance(x, str) or not x or '\0' in x for x in cmd)):
        raise ValueError('L4_RESET_COMMAND must be a JSON array of strings')
    return cmd


def run_reset(cmd, baseline):
    """Run the reset command, then check the device answers as root and its third-party
    packages are exactly the ones present before install (the sample, and anything it
    installed, is gone)."""
    rc, out = sh(cmd, timeout=RESET_TIMEOUT_S)
    if rc != 0:
        return {'status': 'failed', 'reason': 'reset command exit %d' % rc, 'tail': out[-300:]}
    for _ in range(DEVICE_BACK_TRIES):
        sh(['adb', 'connect', DEVICE])
        rc, out = adb('shell', 'id')
        if 'uid=0' in out:
            break
        time.sleep(3)
    else:
        return {'status': 'failed', 'reason': 'device did not come back as root after reset'}
    if baseline is not None:
        left = sorted(packages() - baseline)
        if left:
            return {'status': 'failed', 'reason': 'packages left after reset: %s'
                    % ', '.join(p[:80] for p in left[:5])}
    return {'status': 'completed'}


# --- external reset (v0.4) ---

def lab_file(name):
    return os.path.join(LAB, name)


def write_json(path, obj):
    """Write via a temp file + rename, so a reader never sees half a file."""
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f, indent=1, ensure_ascii=True)
    os.replace(tmp, path)


def read_json(path):
    """dict from a flag file; raises OSError/ValueError when missing, too big or malformed."""
    if os.path.getsize(path) > MAX_FLAG_BYTES:
        raise ValueError('file too large')
    with open(path) as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise ValueError('not a JSON object')
    return obj


def mark_dirty(reason, sha=None):
    try:
        with open(lab_file(DIRTY_FLAG_NAME), 'w') as f:
            f.write('%s %s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%S%z'), sha or '-', reason))
    except OSError:
        pass


def needs_reset_record(path):
    """Validated content of ~/lab/.needs_reset. Raises ValueError when it cannot be trusted."""
    rec = read_json(path)
    base = rec.get('baseline_packages')
    if not isinstance(base, list) or not all(isinstance(p, str) for p in base):
        raise ValueError('baseline_packages missing')
    canary = rec.get('canary')
    if canary is not None and (not isinstance(canary, str) or not CANARY_RE.fullmatch(canary)):
        raise ValueError('bad canary path')
    pkg = rec.get('package')
    if pkg is not None and not isinstance(pkg, str):
        raise ValueError('bad package')
    return rec


def plant_canary():
    """Leave a random file on the device's /data; a real snapshot rollback removes it.
    Returns its path, or None when it could not be written and read back."""
    nonce = secrets.token_hex(8)
    path = '/data/local/tmp/.l4_canary_' + nonce          # hex only: safe in the device shell
    rc, out = adb('shell', 'echo %s > %s && cat %s' % (nonce, path, path), timeout=30)
    return path if rc == 0 and nonce in out else None


def canary_state(path):
    """'present' | 'gone' | 'unknown' (adb did not answer)."""
    rc, out = adb('shell', 'test -e %s; echo E=$?' % path, timeout=30)
    code = _exit_code(out, 'E')
    return {0: 'present', 1: 'gone'}.get(code, 'unknown')


def verify_reset():
    """After the operator rolled the Android VM back: check, then clear ~/lab/.needs_reset.
    Prints JSON; exit 0 only when verified."""
    result = {'version': VERSION, 'status': None, 'pending_sample': None, 'checks': {}}
    flag = lab_file(NEEDS_RESET_NAME)

    def done(status, reason=None, code=1):
        result['status'] = status
        if reason:
            result['reason'] = reason
        print(json.dumps(result, indent=1, ensure_ascii=True))
        return code

    if os.path.exists(lab_file(DIRTY_FLAG_NAME)):
        return done('sandbox_dirty', 'roll the Android VM back to clean, delete %s by hand, '
                    'then run verify-reset again' % DIRTY_FLAG_NAME)
    rec = None
    if os.path.exists(flag):
        try:
            rec = needs_reset_record(flag)
        except (OSError, ValueError) as exc:
            mark_dirty('needs_reset flag unreadable (%s)' % exc)
            return done('failed', '%s unreadable (%s); sandbox marked dirty' % (NEEDS_RESET_NAME, exc))
        result['pending_sample'] = {k: rec.get(k) for k in ('sha256', 'package', 'since')}
    try:
        probes = egress_probes()
    except ValueError as exc:
        return done('error', 'L4_EGRESS_PROBES invalid: %s' % exc)
    err = prepare_device()
    if err:
        return done('device_unavailable', err + '; the VM may still be starting, retry')
    checks = result['checks']
    checks['root'] = 'ok'
    bad, unsure = [], []

    now = packages()
    checks['packages'] = {'count': len(now)}
    if rec is not None:
        left = sorted(now - set(rec['baseline_packages']))
        checks['packages']['left'] = [p[:80] for p in left[:10]]
        if left:
            bad.append('packages not in the pre-install list: %s' % ', '.join(p[:80] for p in left[:5]))
        if rec.get('canary') is None:
            checks['canary'] = 'not_set'
            bad.append('no canary was left after the run, so the rollback cannot be proven')
        else:
            state = canary_state(rec['canary'])
            checks['canary'] = state
            if state == 'present':
                bad.append('canary file still on the device: the disk was not rolled back')
            elif state != 'gone':
                unsure.append('canary not checkable')
    else:
        checks['canary'] = 'not_applicable'
    # every Frida run leaves this mark; only a rollback removes it (step D)
    rc, out = adb('shell', 'ls ' + FRIDA_MARK)
    checks['frida_mark'] = 'present' if rc == 0 and FRIDA_MARK in out else \
        'gone' if 'No such file' in out else 'unknown'
    if checks['frida_mark'] == 'present':
        unsure.append('Frida mark still on the device: the Android VM was not rolled back')
    elif checks['frida_mark'] == 'unknown':
        unsure.append('Frida mark not checkable')

    iso = check_egress(probes)
    checks['isolation'] = iso
    if iso['status'] == 'open':
        bad.append('egress from Android is open')
    elif iso['status'] != 'blocked':
        unsure.append('egress not measurable')

    if bad:
        reason = '; '.join(bad)
        mark_dirty('verify-reset failed: ' + reason, (rec or {}).get('sha256'))
        return done('failed', reason + '; sandbox marked dirty')
    if unsure:
        return done('retry', '; '.join(unsure) + '; flag kept, nothing may run yet')
    try:
        write_json(lab_file(VERIFIED_NAME), {
            'verified_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
            'sample_sha256': (rec or {}).get('sha256'), 'packages': sorted(now)})
        if rec is not None:
            os.unlink(flag)
    except OSError as exc:
        return done('error', 'cannot update flag files: %s' % exc)
    return done('verified', None if rec is not None else 'no sample was pending; state recorded', 0)


def unpack_splits(path, dest):
    """APKs of a split bundle written to dest: ([{name, sha256, size, path}], has_obb).
    ([], False) = not a bundle, install the file as one APK. ValueError = bundle refused.
    File names on disk are ours: member names come from an untrusted ZIP."""
    try:
        z = zipfile.ZipFile(path)
    except (OSError, ValueError, NotImplementedError, zipfile.BadZipFile):
        return [], False                   # malformed on purpose or not: let Android decide
    with z:
        names = z.namelist()
        apks = [i for i in z.infolist() if i.filename.lower().endswith('.apk')]
        if 'AndroidManifest.xml' in names or not apks:
            return [], False
        if 'toc.pb' in names:
            raise ValueError('bundletool .apks holds alternative APK sets; send only the splits for one device')
        if len(apks) > MAX_SPLITS:
            raise ValueError('more than %d APKs in the bundle' % MAX_SPLITS)
        files, total = [], 0
        try:
            for n, info in enumerate(apks):
                out, digest, size = os.path.join(dest, 'split_%03d.apk' % n), hashlib.sha256(), 0
                with z.open(info) as src, open(out, 'wb') as dst:
                    for chunk in iter(lambda: src.read(1024 * 1024), b''):
                        size += len(chunk)
                        if total + size > MAX_SPLIT_BYTES:
                            raise ValueError('bundle unpacks to more than %d bytes' % MAX_SPLIT_BYTES)
                        digest.update(chunk)
                        dst.write(chunk)
                total += size
                files.append({'name': info.filename[:200], 'sha256': digest.hexdigest(),
                              'size': size, 'path': out})
        except (OSError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
            raise ValueError('cannot unpack the bundle (%s)' % type(exc).__name__)
    return files, any(n.lower().endswith('.obb') for n in names)


def monkey_summary(rc, out, requested):
    m = re.search(r'Events injected:\s*(\d+)', out)
    injected = int(m.group(1)) if m else None
    return {'exit': rc, 'requested_events': requested, 'events_injected': injected,
            'crashed': '// CRASH' in out, 'anr': '// NOT RESPONDING' in out,
            'aborted': 'Monkey aborted' in out, 'timed_out': rc == 124}


def file_sha256(path):
    try:
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def parse_log(text):
    hooked, skipped, events, ready, seen = [], [], [], False, set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('HOOKED '):
            hooked.append(line[7:])
        elif line.startswith('SKIP '):
            skipped.append(line[5:])
        elif line == 'READY':
            ready = True
        elif line.startswith('EVT '):
            try:
                e = json.loads(line[4:])
                key = (e.get('t'), e.get('api'), e.get('detail'))
            except (ValueError, AttributeError):
                continue
            if key in seen:
                continue
            seen.add(key)
            events.append(e)
    return hooked, skipped, events, ready


def hooks_version(text):
    for line in text.splitlines():
        if line.startswith('VERSION '):
            return line[8:].strip()[:20]
    return None


def redact(text):
    """Error text for the report: no credentials, e-mail, user paths or URL details."""
    text = re.sub(r'(\w+://)[^\s/]+(?:/\S*)?', r'\1<host>', text)
    text = re.sub(r'(?i)\b(token|key|password|passwd|secret|authorization)(\s*[=:]\s*)\S+', r'\1\2<hidden>', text)
    text = re.sub(r'[\w.+-]+@[\w-]+\.[\w.]+', '<email>', text)
    return re.sub(r'/(?:home|Users)/[^/\s]+', '~', text).strip()[:300]


def frida_status(frida_on, raw_text, run_id, process_seen, exit_code, origin_s, elapsed_s):
    """Milestones and result of the Frida session. A milestone without evidence stays None.
    Times are seconds after the launch request (device clock, so +-1 s)."""
    res = {'state': 'NOT_USED', 'last': None, 'waited_s': None, 'error': None, 'exit_code': exit_code,
           'milestones': dict.fromkeys(('script_loaded_s', 'java_ready_s', 'ready_s')),
           'hooks': {'expected': None, 'ok': 0, 'failed': 0, 'missing_required': []}}
    if not frida_on:
        return res
    hooked, skipped, _, ready = parse_log(raw_text)
    hooks, marks = res['hooks'], {}
    hooks.update(ok=len(hooked), failed=len(skipped))
    plain = []
    for line in raw_text.splitlines():
        line = line.strip()
        m = MARK_RE.fullmatch(line)
        if m and m.group(2) == run_id:
            t = None if origin_s is None else round(max(0.0, int(m.group(3)) / 1000.0 - origin_s), 1)
            marks.setdefault(m.group(1), t)
            if m.group(4):
                hooks['expected'] = int(m.group(4))
        elif line and not line.startswith(('MARK ', 'EVT ', 'HOOKED ', 'SKIP ')):
            plain.append(line)
    res['milestones'].update(script_loaded_s=marks.get('SCRIPT_LOADED'), java_ready_s=marks.get('JAVA_READY'),
                             ready_s=marks.get('HOOKS_DONE') if ready else None)
    for name, seen in (('ready', ready), ('java_ready', 'JAVA_READY' in marks),
                       ('script_loaded', 'SCRIPT_LOADED' in marks)):
        if seen:
            res['last'] = name
            break
    errors = [l for l in plain if ANY_ERR_RE.search(l)]
    res['error'] = redact(errors[0]) if errors else None
    if ready or 'JAVA_READY' in marks:
        methods = set(h.split(' ')[0] for h in hooked)
        hooks['missing_required'] = sorted(g for g, ms in REQUIRED_HOOKS.items() if not methods & set(ms))
    if any(SCRIPT_TIMEOUT_RE.search(line) for line in plain):
        res['state'] = 'SCRIPT_LOAD_TIMEOUT'
        return res
    if 'JAVA_ERROR' in marks:
        res['state'] = 'JAVA_ERROR'
        return res
    if ready and hooked:
        # READY only with every declared hook set once, none skipped, and all three milestones
        full = (hooks['expected'] is not None and len(hooked) == len(methods) == hooks['expected']
                and not skipped and {'SCRIPT_LOADED', 'JAVA_READY', 'HOOKS_DONE'} <= marks.keys())
        res['state'] = 'READY' if full and not hooks['missing_required'] else 'HOOKS_INCOMPLETE'
        return res
    if res['last'] or process_seen:
        res['waited_s'] = round(max(0.0, elapsed_s - (res['milestones'].get('%s_s' % res['last']) or 0.0)), 1)
    if ready or 'JAVA_READY' in marks:
        res['state'] = 'HOOKS_INCOMPLETE'
    elif 'SCRIPT_LOADED' in marks:
        res['state'] = 'JAVA_NOT_READY'
    elif any(ATTACH_ERR_RE.search(l) for l in plain):
        res['state'] = 'ATTACH_FAILED'
    elif any(SCRIPT_ERR_RE.search(l) for l in plain):
        res['state'] = 'SCRIPT_ERROR'
    elif any(TOOL_ERR_RE.search(l) for l in plain):
        res['state'] = 'TOOL_ERROR'
    else:
        res['state'] = 'UNKNOWN' if process_seen else 'NOT_ATTEMPTED'
    return res


def hooks_for_run(run_id, out_dir):
    """Copy of hooks.js that carries the run id, so old or foreign output is never counted."""
    path = os.path.join(out_dir, 'hooks_run.js')
    try:
        with open(HOOKS, encoding='ascii') as f:
            src = f.read()
        with open(path, 'w', encoding='ascii') as f:
            f.write("'use strict'; var L4_RUN_ID = '%s';\n" % run_id + src)
    except (OSError, ValueError):
        return HOOKS                       # frida itself reports the missing file
    return path


def load_model(a):
    """Model for agent/scripted. Raises ValueError/OSError before anything is installed."""
    from sandbox.agent import ScriptedModel
    if a.driver == 'scripted':
        with open(a.script, encoding='utf-8') as f:
            replies = json.load(f)
        if (not isinstance(replies, list) or not replies or len(replies) > MAX_SCRIPT_REPLIES
                or not all(isinstance(r, str) for r in replies)):
            raise ValueError('script must be a JSON list of 1..%d strings' % MAX_SCRIPT_REPLIES)
        return ScriptedModel(replies)
    if not a.llm:
        raise ValueError('agent driver needs --llm or L4_LLM_URL')
    from sandbox.models import openai_compatible
    return openai_compatible(a.llm, a.model, a.api_key_env, timeout=LLM_TIMEOUT_S)


def wait_gating(fr, raw_path):
    """Wait until frida holds new processes, or it exits, or GATE_WAIT_MAX_S. Seconds waited, None if not seen."""
    start = time.monotonic()
    while time.monotonic() - start < GATE_WAIT_MAX_S:
        with open(raw_path, errors='replace') as f:
            if GATE_LINE in f.read():
                return round(time.monotonic() - start, 1)
        if fr.poll() is not None:
            return None
        time.sleep(0.5)
    return None


def prime_gating(raw_path):
    """Start PRIME_PKG until frida reports it. Tries used, None if frida never did."""
    for n in range(1, PRIME_TRIES + 1):
        adb('shell', 'am', 'force-stop', PRIME_PKG)
        adb('shell', 'content', 'query', '--uri', PRIME_URI, timeout=PRIME_TIMEOUT_S)
        time.sleep(0.5)
        with open(raw_path, errors='replace') as f:
            if "identifier='%s'" % PRIME_PKG in f.read():
                return n
    return None


def stop_frida(fr, grace=10):
    """Ask frida to quit (SIGINT, flushes the log); kill if it does not. True if it quit by itself."""
    if fr.poll() is not None:
        return True
    try:
        fr.send_signal(signal.SIGINT)
    except OSError:
        pass
    try:
        fr.wait(timeout=grace)
        return True
    except subprocess.TimeoutExpired:
        fr.kill()
        fr.wait()
        return False


def design(a):
    """The configured design: agent_only, agent_plus_monkey (Monkey allowed when the Agent is stuck)
    or monkey_only (random input, no Agent). agent_plus_monkey does not mean Monkey ran: see
    agent_trace.monkey_rounds. control_app/grade.py groups the B6.9 runs by this value."""
    return 'monkey_only' if a.driver == 'monkey' else 'agent_plus_monkey' if a.monkey_fallback else 'agent_only'


def ui_result(tr):
    """What the Agent's taps did on screen (B6.9). Information only: it never changes the status."""
    if tr.get('error'):
        return 'agent_error'
    if not tr.get('model_calls'):
        return 'no_model_call'
    if not tr.get('taps'):
        return 'no_tap'
    if tr.get('stop_reason') == 'external_limit':
        return 'external_limit'
    if tr.get('stop_reason') == 'no_alternative':
        return 'external_targets_exhausted'
    if tr.get('external') in ('detected', 'back_sent', 'relaunched', 'returned'):
        return 'external_' + tr['external']
    if not tr.get('after_tap', {}).get('changed'):
        return 'no_change_confirmed'
    if tr.get('stop_reason') not in ('done', 'deadline', 'max_steps'):
        return 'change_then_stop'
    return 'change_observed'


# Agent + Monkey statistics (B6.9): per-phase times, Monkey rounds and why Monkey ran or not
STATS = ('agent_steps', 'monkey_enabled', 'monkey_rounds', 'monkey_events_requested', 'monkey_events_injected',
         'monkey_events_unknown_rounds', 'monkey_trigger_reason', 'monkey_not_triggered_reason', 'agent_time',
         'monkey_time', 'adb_time', 'ui_dump_time', 'llm_time', 'total_elapsed_time', 'over_budget_s',
         'screens_at_launch', 'screens_discovered_by_agent', 'screens_discovered_by_monkey', 'screens_unattributed')


def run_agent(dev, pkg, model, a, out_dir):
    """Run sandbox/agent.py with --duration as total deadline (Agent + Monkey rounds share it).
    Full trace -> agent_trace.json; returns the summary that goes into report.json."""
    from sandbox.agent import Agent
    try:
        trace = Agent(dev, pkg, model, max_steps=a.steps, min_steps=a.min_steps, seed=a.seed,
                      sleep=time.sleep, deadline_s=a.duration,
                      monkey=getattr(a, 'monkey_fallback', False)).run()
    except Exception as exc:          # the run must still be cleaned up and reported
        trace = {'steps': [], 'step_count': 0, 'stop_reason': 'error', 'error': type(exc).__name__}
    trace['driver'] = a.driver
    with open(os.path.join(out_dir, 'agent_trace.json'), 'w') as f:
        json.dump(trace, f, indent=1, ensure_ascii=True)
    keys = ('driver', 'step_count', 'distinct_screens', 'stop_reason', 'rejected', 'fallback_steps',
            'injection_suspects', 'elapsed_s', 'deadline_s', 'checklist', 'error',
            'external', 'external_backs', 'external_returns', 'relaunches', 'app_backs', 'late_effects',
            'choices', 'forced_choices', 'taps', 'after_tap', 'model_calls', 'ui_states', 'suspect_count',
            'model_steps', 'policy_steps', 'blind_steps', 'app_readable_screens', *STATS)
    summary = {k: trace[k] for k in keys if k in trace}
    summary['trace_file'] = 'agent_trace.json'
    summary['model'] = str(getattr(a, 'model', '') or '')[:80]
    return summary


# --- observer without Frida (v0.5) ---

def _hex_ip(h):
    """Address of /proc/net/{tcp,udp}[6] (little-endian 32-bit words) -> text, or None."""
    try:
        raw = bytes.fromhex(h)
    except ValueError:
        return None
    if len(raw) not in (4, 16):
        return None
    raw = b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    ip = ipaddress.ip_address(raw)
    if getattr(ip, 'ipv4_mapped', None):
        ip = ip.ipv4_mapped
    return str(ip)


def parse_net(text, uid):
    """[(proto, remote_ip, port, state)] of sockets owned by uid with a real remote peer."""
    found, proto = set(), None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(NET_MARK):
            proto = line[len(NET_MARK):].strip()[:5] or None
            continue
        parts = line.split()
        if proto is None or len(parts) < 8 or not parts[0].endswith(':') or parts[7] != str(uid):
            continue
        rem = parts[2].split(':')
        if len(rem) != 2:
            continue
        ip = _hex_ip(rem[0])
        try:
            port = int(rem[1], 16)
        except ValueError:
            continue
        if not ip or port == 0:
            continue
        addr = ipaddress.ip_address(ip)
        if addr.is_unspecified or addr.is_loopback:
            continue
        state = TCP_STATES.get(parts[3].upper(), parts[3][:4]) if proto.startswith('tcp') else 'UDP'
        found.add((proto, ip, port, state))
    return sorted(found)


def app_uid(pkg):
    """Linux uid of the installed package (pkg is validated by PACKAGE_RE), or None."""
    rc, out = adb('shell', 'stat -c %%u /data/data/%s' % pkg, timeout=30)
    out = out.strip()
    return int(out) if out.isdigit() else None


def uid_problem(uid, pkg):
    """None when only `pkg` owns this uid, else why its sockets and files prove nothing."""
    rc, out = adb('shell', 'pm list packages -U', timeout=30)
    owners = set(name for name, uids in re.findall(r'^package:(\S+) uid:([\d,]+)\s*$', out, re.M)
                 if str(uid) in uids.split(','))
    if pkg not in owners:
        return 'owner of the app uid unknown'
    return 'app uid shared with %d other package(s)' % (len(owners) - 1) if len(owners) > 1 else None


def launch_wait_s():
    """L4_LAUNCH_WAIT_S, 1..20 seconds; anything unreadable = the default 15."""
    raw = os.environ.get('L4_LAUNCH_WAIT_S', '').strip()
    return max(1, min(LAUNCH_WAIT_MAX_S, int(raw))) if raw.isdigit() else LAUNCH_WAIT_S


def find_launcher(pkg):
    """Enabled launcher entries (activity-alias included). 'none' only if the query worked."""
    rc, out = adb('shell', 'cmd package query-activities --brief -a android.intent.action.MAIN '
                  '-c android.intent.category.LAUNCHER %s' % pkg, timeout=20)
    found = sorted(set(re.findall(r'%s/[\w.$]+' % re.escape(pkg), out)))
    if rc == 0 and found:
        return {'state': 'found', 'activities': found[:5], 'error': None}
    if rc == 0 and 'No activities found' in out:
        return {'state': 'none', 'activities': [], 'error': None}
    return {'state': 'unknown', 'activities': [], 'error': redact(out) or 'no answer (rc=%s)' % rc}


def app_pids(pkg, uid, known=()):
    """Live pids of the app: named pkg and owned by uid, or already known from logcat (a
    process held by Frida may not carry its name yet). None = the device did not answer."""
    rc, out = adb('shell', 'for p in $(pidof %s) %s; do [ -d /proc/$p ] && echo $p $(stat -c %%u /proc/$p); '
                  'done; echo @@END' % (pkg, ' '.join(sorted(known))), timeout=10)
    if '@@END' not in out:
        return None
    pids = []
    for parts in (l.split() for l in out.splitlines()):
        if parts and parts[0].isdigit() and parts[0] not in pids and (
                parts[0] in known or uid is None or parts[1:] in ([], [str(uid)])):
            pids.append(parts[0])
    return pids


def read_logcat(since=None, *tags):
    """Logcat text from device time `since` on, or None when it cannot be read."""
    tail = (['-s'] + list(tags)) if tags else []
    for start in ([['-T', '%d.000' % since]] if since else []) + [[]]:
        rc, out = adb('logcat', '-d', *(start + tail), timeout=10 if tags else 60)
        if rc == 0:
            return out
    return None


def ended_state(crash):
    if not crash:
        return 'PROCESS_EXITED'
    return 'CRASHED_NATIVE' if crash.startswith('Fatal signal') else 'CRASHED_JAVA'


def review_package():
    """Permission controller package when its review screen has the focus, else None."""
    m = REVIEW_RE.search(adb('shell', 'dumpsys window', timeout=10)[1])
    return m.group(1) if m else None


def accept_review(dev, owner):
    """Tap "Continue" on the review screen; None when tapped, else why not. The screen does not
    name the app, but only our launch request can open it: the device was just rolled back."""
    from sandbox.ui_tree import parse
    try:
        found = [e for e in parse(dev.dump_ui())['elements'] if e['safe_click'] and e['pkg'] == owner
                 and e['id'] == owner + ':id/continue_button']
        if len(found) != 1:
            return '%d Continue buttons found' % len(found)
        dev.tap(found[0]['x'], found[0]['y'])
    except Exception as exc:              # the next poll tries again
        return type(exc).__name__
    return None


def watch_launch(pkg, uid, wait_s, since, rejected=False, dev=None):
    """Follow pid and logcat until the app process is confirmed, at most wait_s seconds
    (monotonic clock), then SETTLE_S more to catch an app that dies right away. Accepting the
    permission review screen restarts wait_s, once."""
    t0, limit = time.monotonic(), wait_s
    res = {'state': None, 'reason': None, 'started_s': None, 'waited_s': None, 'pids': [], 'crash': None,
           'permission_review': None}

    def elapsed():
        return round(time.monotonic() - t0, 1)

    while True:
        text = read_logcat(since, *LAUNCH_TAGS)
        known = start_pids(text, pkg, uid)
        pids = app_pids(pkg, uid, known)
        t = res['waited_s'] = elapsed()
        if pids:
            res.update(state='STARTED', started_s=t, pids=pids)
            break
        started, crash = early_exit(text, pkg, known)
        if started and (crash or pids is not None):
            res.update(state=ended_state(crash), started_s=t, pids=sorted(known), crash=crash)
            break
        if rejected and pids is not None:
            res.update(state='LAUNCH_REJECTED', reason='the system refused the launch request')
            break
        owner, review = review_package() if dev else None, res['permission_review']
        if owner and review is None:
            review = res['permission_review'] = {'seen_s': t, 'tapped_s': None, 'error': None}
        if owner and review['tapped_s'] is None:
            review['error'] = accept_review(dev, owner)
            if review['error'] is None:
                review['tapped_s'] = elapsed()
                limit = review['tapped_s'] + wait_s
        if t >= limit:
            lost = [n for n, v in (('pid query', pids), ('logcat', text)) if v is None]
            if lost:
                res.update(state='OBSERVATION_UNKNOWN', reason='no answer from: ' + ', '.join(lost))
            elif owner:
                res.update(state='PERMISSION_REVIEW', reason='still on the Android permission review screen')
            else:
                res.update(state='LAUNCH_TIMEOUT', reason='no process of the app within %d s' % wait_s)
            break
        time.sleep(LAUNCH_POLL_S)
    until = time.monotonic() + SETTLE_S
    while res['state'] == 'STARTED' and time.monotonic() < until:
        time.sleep(LAUNCH_POLL_S)
        if app_pids(pkg, uid, res['pids']) == []:
            text = read_logcat(since, *LAUNCH_TAGS)
            _, crash = early_exit(text, pkg, set(res['pids']) | start_pids(text, pkg, uid))
            res.update(state=ended_state(crash), crash=crash, ended_s=elapsed())
    if res['reason'] is None and res['state'] != 'STARTED':
        res['reason'] = res['crash'] or 'the process ended, no crash in logcat'
    return res


class Observer:
    """Polls the app process and its sockets while the driver runs. Same in both modes, so a
    run with Frida and one without are comparable. Never raises."""

    def __init__(self, pkg, uid, interval=None, since=None, uid_note=None):
        self.pkg, self.uid = pkg, uid
        self.since, self.uid_note = since, uid_note      # uid_note: see uid_problem()
        self.interval = OBS_INTERVAL_S if interval is None else interval
        self.samples, self.alive, self.first_gone = 0, 0, None
        self.errors, self.net_samples, self.net_errors = 0, 0, 0
        self.seen_alive = False
        self.pids = set()
        self.endpoints = {}
        self.exec_lines = []               # candidates; the pids are checked again at the end
        self.t0 = None
        self._stop = threading.Event()
        self._thread = None

    def sample(self):
        cmd = 'pidof %s; for f in tcp tcp6 udp udp6; do echo %s $f; cat /proc/net/$f 2>/dev/null || echo @@ERR; done' % (
            self.pkg, NET_MARK)
        try:
            rc, out = adb('shell', cmd, timeout=20)
        except Exception:
            out = ''
        if NET_MARK not in out:            # adb did not answer: says nothing about the app
            self.errors += 1
            return
        head = out.split(NET_MARK, 1)[0].strip()
        alive = bool(head) and all(tok.isdigit() for tok in head.split())
        self.samples += 1
        t = round(time.monotonic() - self.t0, 1)
        if alive:
            self.alive += 1
            self.seen_alive = True
            if len(self.pids) < 20:
                self.pids.update(head.split())
        elif self.seen_alive and self.first_gone is None:
            self.first_gone = t
        if out.count('@@ERR') >= 4:
            self.net_errors += 1
        else:
            self.net_samples += 1
        if self.uid is not None:
            for proto, ip, port, state in parse_net(out, self.uid):
                key = '%s %s:%d' % (proto, ip, port)
                if key not in self.endpoints and len(self.endpoints) < OBS_MAX_ENDPOINTS:
                    self.endpoints[key] = {'proto': proto, 'ip': ip, 'port': port,
                                           'state': state, 'first_s': t}
        self.read_exec_lines()

    def read_exec_lines(self):
        """Activity log lines, read while running (the buffer may wrap) until one proves execution.
        BlissOS (Android 13) writes no wm_on_*_called events and puts "Displayed" in main."""
        if log_evidence(self.exec_lines, self.pids, self.pkg):
            return
        try:
            rc, out = adb('shell', "logcat -d -v threadtime %s-b events -b system -b main | grep -E '%s' | tail -n 40"
                          % ('-T %d.000 ' % self.since if self.since else '',
                             EXEC_FILTER % re.escape(self.pkg)), timeout=20)
        except Exception:
            return
        new = [line for line in out.splitlines() if line not in self.exec_lines]
        self.exec_lines = (self.exec_lines + new)[-EXEC_MAX_LINES:]

    def _loop(self):
        while self.samples + self.errors < OBS_MAX_SAMPLES:
            self.sample()
            if self._stop.wait(self.interval):
                break

    def start(self):
        self.t0 = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True, name='l4-observer')
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=30)
        self.sample()                      # last state, after the driver ended
        return self.summary()

    def summary(self):
        return {'uid': self.uid, 'samples': self.samples, 'alive_samples': self.alive,
                'alive_ratio': round(self.alive / self.samples, 3) if self.samples else None,
                'first_gone_s': self.first_gone, 'interval_s': self.interval, 'errors': self.errors,
                'net_samples': self.net_samples, 'net_errors': self.net_errors,
                'window_s': None if self.t0 is None else round(time.monotonic() - self.t0, 1),
                'pids': sorted(self.pids, key=int)[:20],
                'uid_note': self.uid_note,
                'net_endpoints': [] if self.uid_note else list(self.endpoints.values()),
                # seen on the uid, but maybe opened by another package: never used as evidence
                'net_unattributed': list(self.endpoints.values()) if self.uid_note else []}


def app_log_lines(logcat_text, pids, pkg):
    """Logcat lines written by the app: by pid (threadtime format: date time PID TID ...),
    else lines naming the package. SELinux denials (avc:) are never counted: frida-server
    itself causes many of them."""
    pids = set(str(p) for p in (pids or ()))
    out = []
    for line in (logcat_text or '').splitlines():
        if 'avc:' in line:
            continue
        parts = line.split(None, 3)
        if pids:
            if len(parts) >= 3 and parts[2] in pids:
                out.append(line)
        elif pkg and pkg in line:
            out.append(line)
    return out


def log_evidence(lines, pids, pkg):
    """Which Activity log lines prove that app `pkg` (processes `pids`) ran."""
    found = set()
    for line in lines:
        parts = line.split(None, 3)
        if CALLBACK_RE.search(line):
            if len(parts) == 4 and parts[2] in pids:
                found.add('activity_callback')
        elif re.search(r'Activity(?:Task)?Manager\s*: Displayed %s/' % re.escape(pkg), line):
            found.add('window_displayed')
    return found


def execution_evidence(exec_lines, logcat_text, pids, pkg, observed, events, dropped):
    """Proof that code of the app ran, sorted. A live process, a ready Frida session or a crash
    without any app frame (class not found, native loader) is no proof. Sockets and files count
    only when nothing but the app can have made them: a uid of its own and, for files, its private
    directory (/sdcard and /data/local/tmp are written by others too)."""
    pids = set(pids) - other_pids(logcat_text, pkg)
    found = log_evidence(exec_lines, pids, pkg)
    observed = observed or {}
    own_files = [f for f in dropped if f.get('source') == 'new_or_changed'
                 and f['path'].startswith('/data/data/%s/' % pkg)]
    if pids and any(
            ' AndroidRuntime: ' in line and line.split(' AndroidRuntime: ', 1)[1].strip().startswith('at ')
            and not FRAMEWORK_FRAME_RE.match(line.split(' AndroidRuntime: ', 1)[1].strip())
            for line in app_log_lines(logcat_text, pids, pkg)):
        found.add('app_code_in_crash')
    for name, seen in (('api_event', events), ('network', pids and observed.get('net_endpoints')),
                       ('dropped_file', own_files if not observed.get('uid_note') else None)):
        if seen:
            found.add(name)
    return sorted(found)


def start_pids(logcat_text, pkg, uid=None):
    """Pids of "Start proc" lines for exactly this package (and uid, when both are known)."""
    found = re.findall(r'ActivityManager: Start proc (\d+):%s/(?:u0a(\d+))?' % re.escape(pkg), logcat_text or '')
    return set(pid for pid, app in found if uid is None or not app or int(app) + 10000 == uid)


def other_pids(logcat_text, pkg):
    """Pids that "Start proc" gives to other packages: a number reused after the app died."""
    found = re.findall(r'ActivityManager: Start proc (\d+):([^/\s]+)/', logcat_text or '')
    return set(pid for pid, name in found if name != pkg and not name.startswith(pkg + ':'))


def early_exit(logcat_text, pkg, pids):
    """(started, crash line) of the app processes `pids`. crash is None when there is no
    Java/native crash of theirs in logcat."""
    if not pids:
        return False, None
    first = cause = None
    for line in app_log_lines(logcat_text, pids, pkg):
        if ' AndroidRuntime: ' in line:
            msg = line.split(' AndroidRuntime: ', 1)[1].strip()
            if msg.startswith('Caused by: '):
                cause = msg[len('Caused by: '):]        # the last one is the root cause
            elif first is None and not msg.startswith(('FATAL EXCEPTION', 'Process: ', 'at ')) \
                    and re.match(r'[\w.$]+(:|$)', msg):
                first = msg
        elif first is None and 'Fatal signal' in line:
            first = line[line.index('Fatal signal'):].strip()
    return True, (cause or first or '').split(' on path: ')[0][:300] or None


def anti_analysis(frida_on, launched, raw_text, logcat_text, observed, driver_s, pkg=None):
    """Signals that the sample noticed Frida. Only computed for runs WITH Frida; suspicion,
    not proof (a crash looks the same). Lines are cut and limited."""
    if not frida_on:
        return {'checked': False, 'suspected': False, 'signals': []}
    signals = []
    if not launched:
        signals.append('not_launched')
    ended = [l.strip()[:200] for l in raw_text.splitlines() if FRIDA_ENDED_RE.search(l)]
    if ended:
        signals.append('frida_session_ended')
    gone = (observed or {}).get('first_gone_s')
    if gone is not None and gone < max(5.0, driver_s * EARLY_GONE_SHARE):
        signals.append('process_gone_early')
    app_lines = app_log_lines(logcat_text, (observed or {}).get('pids'), pkg)
    hits = [l.strip()[:200] for l in app_lines if ANTI_LOG_RE.search(l)]
    if hits:
        signals.append('frida_words_in_logcat')
    return {'checked': True, 'suspected': bool(signals), 'signals': signals,
            'frida_lines': ended[:5], 'logcat_hits': len(hits), 'logcat_samples': hits[:5],
            'first_gone_s': gone}


def source_states(observed, log_text, app_lines, scan, dropped, before_err, frida, events, window_s):
    """One record per source. events: 0 = observed and nothing seen, None = not observed."""
    def rec(status, count, error=None):
        return {'status': status, 'events': count, 'window_s': window_s, 'error': error}

    out, obs, scan = {}, observed or {}, scan or {}
    if observed is None:
        out['process'] = out['network'] = rec('not_run', None, 'the app was not launched')
    else:
        lost = '%d of %d polls failed' % (obs['errors'], obs['errors'] + obs['samples'])
        out['process'] = (rec('error', None, lost) if not obs['samples'] else
                          rec('partial' if obs['errors'] else 'ok', obs['alive_samples'], lost if obs['errors'] else None))
        if obs['uid'] is None or not obs['net_samples']:
            out['network'] = rec('error', None, 'app uid unknown' if obs['uid'] is None else 'socket tables not readable')
        else:
            bad = obs['errors'] + obs['net_errors']
            out['network'] = rec('partial' if bad or obs['uid_note'] else 'ok', len(obs['net_endpoints']),
                                 obs['uid_note'] or (lost if bad else None))
    out['log'] = rec('error', None, 'logcat not readable') if log_text is None else rec('ok', len(app_lines))
    err = scan.get('error') or (before_err and 'snapshot before the run failed: %s' % before_err)
    out['files'] = rec(('partial' if dropped else 'error') if err else 'ok',
                       len(dropped) or (None if err else 0), err or None)
    if frida['state'] == 'NOT_USED':
        out['api'] = rec('not_run', None, 'run without Frida')
    elif frida['state'] == 'READY':
        out['api'] = rec('ok', len(events))
    else:
        why = frida['error'] or frida['state']
        # hooks partly ready: 0 events is a real 0 only for the hooks that were set
        out['api'] = rec('partial', len(events), why) if events or frida['last'] == 'ready' else rec('error', None, why)
    return out


def coverage_of(launch, sources):
    if launch.get('execution') != 'confirmed':
        return 'none'
    full = launch['state'] == 'STARTED' and all(s['status'] == 'ok' for s in sources.values())
    return 'full' if full else 'partial'


def take_snapshot(dev, pkg):
    from sandbox import dropped_files as dfm
    try:
        return dfm.snapshot(dev, pkg), None
    except Exception as exc:
        return None, type(exc).__name__


def scan_dropped(dev, pkg, before, before_err, events, report, out_dir):
    """AFTER snapshot + candidates + collect/YARA. Never raises (cleanup must follow)."""
    from sandbox import dropped_files as dfm
    t0 = time.monotonic()
    scan = {'before_files': None if before is None else len(before)}
    try:
        if before is None:
            # no BEFORE list: a diff would flag every file; use only paths the hooks reported
            report['limitations'].append('dropped files: BEFORE snapshot failed (%s); only '
                                         'hook-reported paths were checked' % before_err)
            after = {}
        else:
            after = dfm.snapshot(dev, pkg)
        cands = dfm.candidates(before or {}, after, events)
        res = dfm.collect(dev, cands, RULES, workdir=out_dir, budget_s=COLLECT_BUDGET_S)
        report['dropped_files'] = res['dropped_files']
        scan.update(after_files=len(after), candidates=len(cands), files_checked=res['files_checked'],
                    yara_status=res['yara_status'], skipped=res['skipped'])
    except Exception as exc:
        scan['error'] = type(exc).__name__
        report['limitations'].append('dropped-file scan failed (%s)' % type(exc).__name__)
    scan['seconds'] = round(time.monotonic() - t0, 1)
    report['dropped_scan'] = scan


def last_verified():
    try:
        rec = read_json(lab_file(VERIFIED_NAME))
    except (OSError, ValueError):
        return None
    return {'verified_at': str(rec.get('verified_at'))[:40],
            'sample_sha256': str(rec.get('sample_sha256'))[:64]}


def self_test():
    """Checks everything an unknown sample needs, without installing any APK.
    With L4_RESET_COMMAND: the egress check runs again after the reset (a snapshot revert
    may also restore a network setting that the isolation depends on).
    External reset: no reset is run here; ready needs no pending reset and a recorded
    verify-reset (which itself checked egress after the rollback) plus egress blocked now."""
    result = {'version': VERSION, 'host_default_route': has_default_route(),
              'sandbox_dirty': os.path.exists(lab_file(DIRTY_FLAG_NAME)),
              'needs_reset': os.path.exists(lab_file(NEEDS_RESET_NAME)),
              'last_reset_verified': last_verified(), 'reset_mode': None,
              'isolation': None, 'reset': None, 'isolation_after_reset': None}
    try:
        probes = egress_probes()
    except ValueError as exc:
        probes, result['isolation'] = None, {'status': 'invalid', 'error': str(exc)}
    try:
        cmd = reset_command()
        result['reset_mode'] = 'command' if cmd else 'external'
    except ValueError as exc:
        cmd, result['reset'] = None, {'status': 'invalid', 'error': str(exc)}
    err = prepare_device()
    if err:
        result['device'] = err
    else:
        if probes:
            result['isolation'] = check_egress(probes)
        if cmd and not result['needs_reset']:
            result['reset'] = run_reset(cmd, packages())
            if probes:
                result['isolation_after_reset'] = check_egress(probes)
        elif result['reset_mode'] == 'external':
            result['reset'] = {'status': 'external' if result['last_reset_verified']
                               else 'never_verified'}
    blocked = (result['isolation'] or {}).get('status') == 'blocked'
    if result['reset_mode'] == 'command':
        reset_ok = ((result['reset'] or {}).get('status') == 'completed'
                    and (result['isolation_after_reset'] or {}).get('status') == 'blocked')
    else:
        reset_ok = result['reset_mode'] == 'external' and result['last_reset_verified'] is not None
    ready = (not err and not result['sandbox_dirty'] and not result['needs_reset']
             and blocked and reset_ok)
    result['ready_for_unknown_samples'] = ready
    print(json.dumps(result, indent=1, ensure_ascii=True))
    return 0 if ready else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('apk', nargs='?')
    ap.add_argument('--benign', action='store_true',
                    help='sample is known clean; allow running while online')
    ap.add_argument('--duration', type=int, default=60,
                    help='seconds of Monkey input; total deadline of agent/scripted')
    ap.add_argument('--driver', choices=DRIVERS, default='monkey')
    ap.add_argument('--monkey-fallback', action='store_true',
                    help='driver agent/scripted: short Monkey rounds only when the Agent is stuck; '
                         'they share the --duration budget')
    ap.add_argument('--script', default=os.path.join(LAB, 'agent_script.json'))
    ap.add_argument('--llm', default=os.environ.get('L4_LLM_URL'))
    ap.add_argument('--model', default=os.environ.get('L4_LLM_MODEL', 'local'))
    ap.add_argument('--api-key-env', default=os.environ.get('L4_LLM_KEY_ENV'))
    ap.add_argument('--steps', type=int, default=40)
    ap.add_argument('--min-steps', type=int, default=15)
    ap.add_argument('--package', default=None)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--keep', action='store_true', help='do not uninstall afterwards')
    ap.add_argument('--no-frida', action='store_true',
                    help='stop frida-server and run without hooks (for samples that detect Frida)')
    ap.add_argument('--self-test', action='store_true',
                    help='no APK: check Android egress, run the snapshot reset, check egress again; '
                         'print JSON; exit 0 only if unknown samples would be allowed')
    ap.add_argument('--verify-reset', action='store_true',
                    help='no APK: after the Android VM was rolled back by hand, check it and '
                         'clear %s; exit 0 only if verified' % NEEDS_RESET_NAME)
    a = ap.parse_args(argv)
    if a.self_test:
        sys.exit(self_test())
    if a.verify_reset:
        sys.exit(verify_reset())
    if not a.apk:
        ap.error('the APK path is required (or use --self-test / --verify-reset)')
    if a.monkey_fallback and a.driver == 'monkey':
        ap.error('--monkey-fallback needs --driver agent or scripted')
    if not 1 <= a.min_steps <= a.steps <= 200:
        ap.error('need 1 <= --min-steps <= --steps <= 200')
    if a.duration < 1:
        ap.error('--duration must be >= 1')
    if a.keep and not a.benign:
        ap.error('--keep is only allowed with --benign (an unknown sample must be reset)')

    if not os.path.isfile(a.apk):
        sys.exit('ERROR: no such file: ' + a.apk)

    with open(a.apk, 'rb') as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    out_dir = os.path.join(LAB, 'reports', '%s_%s_%d' % (
        sha[:16], time.strftime('%Y%m%d_%H%M%S'), os.getpid()))
    os.makedirs(out_dir)
    frida_on = not a.no_frida
    report = {'layer': 4, 'version': VERSION, 'evidence_family': 'dynamic_behavior',
              'driver': a.driver, 'mode': design(a), 'frida_mode': 'on' if frida_on else 'off', 'sha256': sha, 'apk': os.path.basename(a.apk),
              'benign_flag': a.benign, 'duration_s': a.duration, 'seed': a.seed,
              'host_start': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'status': 'error',
              'dynamic_available': 0, 'hooks_ready': False, 'events': [], 'event_count': 0,
              'truncated': False, 'dropped_files': [], 'dropped_scan': None,
              'agent_trace': None, 'monkey': None, 'isolation': None, 'reset': None,
              'observed': None, 'anti_analysis': None, 'run_id': secrets.token_hex(8),
              'split_apks': None, 'launch': None, 'frida': None, 'sources': None, 'coverage': 'none',
              'host_default_route': has_default_route(),
              'yara_rules_sha256': file_sha256(RULES), 'limitations': []}
    # touched: the APK may be on the device -> finish() must reset (when configured)
    # external: unknown sample without L4_RESET_COMMAND -> an operator rolls back, verify-reset
    state = {'touched': False, 'baseline': None, 'reset_cmd': None, 'external': False,
             'record': None}
    dirty_flag = lab_file(DIRTY_FLAG_NAME)
    needs_flag = lab_file(NEEDS_RESET_NAME)

    split_dir = tempfile.TemporaryDirectory(prefix='l4_split_')

    def finish(status, note=None):
        split_dir.cleanup()
        if note:
            report['limitations'].append(note)
        if state['touched'] and not a.keep:
            if state['external']:
                # the flag already exists (written before install); add what verify-reset checks
                canary = plant_canary()
                state['record'].update(package=report.get('package'), canary=canary,
                                       run_status=status)
                try:
                    write_json(needs_flag, state['record'])
                except OSError:
                    canary = None          # flag keeps canary=null -> verify-reset fails closed
                report['reset'] = {'status': 'awaiting_external', 'canary_set': canary is not None}
                report['limitations'].append(
                    'sandbox not reset yet: roll the Android VM back to its clean snapshot, then '
                    'run layer4_gate verify-reset; every run is refused until it passes')
            elif state['reset_cmd'] is None:
                report['reset'] = {'status': 'not_configured'}
            else:
                res = run_reset(state['reset_cmd'], state['baseline'])
                report['reset'] = res
                if res['status'] != 'completed':
                    mark_dirty(res.get('reason'), sha)
                    report['limitations'].append(
                        'sandbox reset failed (%s): later runs are refused until an operator '
                        'restores the snapshot and deletes %s' % (res.get('reason'), DIRTY_FLAG_NAME))
        report['status'] = status
        with open(os.path.join(out_dir, 'report.json'), 'w') as f:
            json.dump(report, f, indent=1, ensure_ascii=True)
        print('STATUS', status, '| dynamic_available', report['dynamic_available'])
        print('REPORT', os.path.join(out_dir, 'report.json'))
        sys.exit(0 if status == 'completed' else 1)

    if os.path.exists(dirty_flag):
        finish('sandbox_dirty', 'a previous reset failed; restore the snapshot by hand, then '
               'delete %s' % DIRTY_FLAG_NAME)
    if os.path.exists(needs_flag):
        finish('awaiting_reset', 'the previous unknown sample is not cleaned up yet: roll the '
               'Android VM back to its clean snapshot, then run layer4_gate verify-reset')
    try:
        state['reset_cmd'] = reset_command()
    except ValueError as exc:
        if not a.benign:
            finish('reset_unavailable', 'L4_RESET_COMMAND invalid: %s' % exc)
        report['limitations'].append('L4_RESET_COMMAND invalid, no reset: %s' % exc)
    state['external'] = not a.benign and state['reset_cmd'] is None
    try:
        probes = egress_probes()
    except ValueError as exc:
        probes = None
        if not a.benign:
            finish('isolation_failed', 'L4_EGRESS_PROBES invalid: %s' % exc)

    try:                                   # fail before installing anything
        import sandbox.adb, sandbox.agent, sandbox.dropped_files  # noqa: F401
    except ImportError as exc:
        finish('error', 'sandbox package missing in %s (%s)' % (LAB, type(exc).__name__))
    model = None
    if a.driver != 'monkey':
        try:
            model = load_model(a)
        except (OSError, ValueError) as exc:
            finish('driver_unavailable', '%s driver not usable: %s' % (a.driver, type(exc).__name__))

    try:
        splits, has_obb = unpack_splits(a.apk, split_dir.name)
    except ValueError as exc:
        report['launch'] = {'state': 'INSTALL_FAILED', 'reason': str(exc)}
        finish('install_failed', 'split bundle refused: %s' % exc)
    if splits:
        report['split_apks'] = [{k: f[k] for k in ('name', 'sha256', 'size')} for f in splits]
        if has_obb:
            report['limitations'].append('OBB files in the bundle are not installed')

    err = prepare_device(frida=frida_on)
    if not err and (frida_on or not a.benign):
        # Frida 17.26.2 hooks only the first session after a rollback, and a used device is not
        # the clean snapshot an unknown sample needs: refuse before install, never drop Frida
        rc, out = adb('shell', 'ls ' + FRIDA_MARK)
        if rc == 0 and FRIDA_MARK in out:
            report['frida'] = {'state': 'DEVICE_NOT_RESET', 'error': 'Frida already used since the '
                               'last rollback; the device is not on its clean snapshot'}
            finish('awaiting_reset', 'device not reset since the last Frida run: roll the Android VM '
                   'back to its clean snapshot (rollback), then run the sample again; the APK was '
                   'not installed')
        if 'No such file' not in out:
            err = 'cannot tell whether the device was reset (%s unreadable): %s' % (
                FRIDA_MARK, out.strip()[-200:])
    if err:
        finish('device_unavailable', err)
    if probes:
        report['isolation'] = check_egress(probes)
    if not a.benign and (report['isolation'] or {}).get('status') != 'blocked':
        finish('isolation_failed', 'unknown sample refused: egress from Android is %s '
               '(must be blocked for every probe)' % (report['isolation'] or {}).get('status'))
    if a.benign and (report['isolation'] or {}).get('status') != 'blocked':
        report['limitations'].append('run with --benign while Android egress is %s'
                                     % (report['isolation'] or {}).get('status'))
    before_pkgs = packages()
    if state['external']:
        # written BEFORE install: a crash or kill from here on still blocks the next run
        state['record'] = {'version': VERSION, 'since': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                           'sha256': sha, 'package': None, 'canary': None,
                           'baseline_packages': sorted(before_pkgs)}
        try:
            write_json(needs_flag, state['record'])
        except OSError as exc:
            finish('reset_unavailable', 'cannot write %s (%s); unknown sample refused'
                   % (NEEDS_RESET_NAME, type(exc).__name__))
    state['baseline'], state['touched'] = before_pkgs, True
    # -g pre-grants every runtime permission: fine for Monkey (it cannot answer dialogs);
    # the agent must meet the permission dialogs and grant them like a user would.
    install = (['install-multiple' if splits else 'install', '-r'] + (['-g'] if a.driver == 'monkey' else [])
               + ([f['path'] for f in splits] or [a.apk]))
    rc, out = adb(*install, timeout=180)
    if 'Success' not in out:
        split = 'INSTALL_FAILED_MISSING_SPLIT' in out
        report['launch'] = {'state': 'MISSING_SPLIT' if split else 'INSTALL_FAILED', 'reason': redact(out[-300:])}
        finish('install_failed', out.strip()[-300:])
    if a.driver == 'monkey':
        report['limitations'].append('installed with -g: all runtime permissions pre-granted, '
                                     'permission dialogs never shown')
    else:
        report['limitations'].append('installed without -g: runtime permissions only if the '
                                     'agent granted them in the system dialogs')
    new = sorted(packages() - before_pkgs)
    pkg = a.package or (new[0] if len(new) == 1 else None)
    from sandbox.adb import PACKAGE_RE
    if not pkg or not PACKAGE_RE.fullmatch(pkg):
        finish('package_unknown', 'installed but package not identified (new=%s); '
               'rerun with --package' % [n[:80] for n in new[:5]])
    report['package'] = pkg

    adb('shell', 'am', 'force-stop', pkg)
    adb('logcat', '-c')
    adb('logcat', '-b', 'events', '-c')
    rc, out = adb('shell', 'date', '+%s')
    report['device_start_s'] = int(out.strip()) if out.strip().isdigit() else None

    dev = make_driver()
    before, before_err = take_snapshot(dev, pkg)      # installed, not yet opened

    raw_path = os.path.join(out_dir, 'frida_raw.log')
    env = dict(os.environ, PYTHONUNBUFFERED='1')
    frida_t = (a.duration + GATE_WAIT_MAX_S + PRIME_TRIES * PRIME_TIMEOUT_S + LAUNCH_WAIT_MAX_S
               + (15 if a.driver == 'monkey' else AGENT_FRIDA_MARGIN_S))
    report['frida_timeout_s'] = frida_t if frida_on else None
    fr = None
    uid = app_uid(pkg)
    observer = Observer(pkg, uid, since=report['device_start_s'],
                        uid_note=None if uid is None else uid_problem(uid, pkg))
    launch = report['launch'] = {'state': None, 'reason': None, 'wait_s': launch_wait_s(),
                                 'launcher': find_launcher(pkg), 'request': None}
    if launch['launcher']['state'] == 'none':
        launch.update(state='NO_LAUNCHER', reason='no enabled launcher activity or alias')
    t_driver = time.monotonic()
    with open(raw_path, 'w') as raw:
        if frida_on and not launch['state']:
            adb('shell', 'touch ' + FRIDA_MARK)
            try:
                fr = subprocess.Popen([FRIDA, '-R', '-W', pkg, '-q', '-t', str(frida_t),
                                       '-l', hooks_for_run(report['run_id'], out_dir)],
                                      stdout=raw, stderr=subprocess.STDOUT, env=env)
            except OSError as exc:         # tool missing: the other sources still work
                raw.write('Failed to start frida: %s\n' % type(exc).__name__)
                raw.flush()
            time.sleep(6)
            if fr is not None:
                report['frida_gate_wait_s'] = wait_gating(fr, raw_path)
                if report['frida_gate_wait_s'] is not None:
                    report['frida_prime_tries'] = prime_gating(raw_path)
        if not launch['state']:
            rc, out = adb('shell', 'date', '+%s')
            launch['request'] = {'device_s': int(out.strip()) if out.strip().isdigit() else None,
                                 'rc': None, 'out': None}
            t_driver = time.monotonic()
            rc, out = adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
            launch['request'].update(rc=rc, out=redact(out[-300:]))
            observer.start()
            rejected = bool(REJECTED_RE.search(out)) and '// CRASH' not in out
            launch.update(watch_launch(pkg, uid, launch['wait_s'], report['device_start_s'], rejected, dev))
            if (launch['permission_review'] or {}).get('tapped_s') is not None:
                report['limitations'].append('Continue tapped on the permission review screen: the permissions '
                                             'switched on there were granted before the app started')
        launched = launch['state'] == 'STARTED'
        if not launched:
            if fr is not None:
                stop_frida(fr)
        elif a.driver == 'monkey':
            count = max(10, a.duration * 1000 // 400)
            rc, out = adb('shell', 'monkey', '-p', pkg, '--throttle', '400', '--pct-syskeys', '0',
                          '--ignore-crashes', '--ignore-timeouts', '--ignore-security-exceptions',
                          '-s', str(a.seed), str(count), timeout=a.duration + 5)
            report['monkey'] = monkey_summary(rc, out, count)
            if report['monkey']['crashed'] or report['monkey']['anr']:
                report['limitations'].append('the app crashed or stopped responding under Monkey; '
                                             'behaviour after that point was not observed')
            injected = report['monkey']['events_injected']
            if injected is None or injected < count:
                report['limitations'].append('Monkey injected %s of %d planned events (cut by the '
                                             'time limit or aborted)' % (injected, count))
        else:
            report['agent_trace'] = run_agent(dev, pkg, model, a, out_dir)
            report['ui_result'] = ui_result(report['agent_trace'])
        if launched:
            time.sleep(3)                  # let the last hook events reach the log
            report['observed'] = observer.stop()
            if fr is not None and not stop_frida(fr):
                report['limitations'].append('frida did not stop on SIGINT; killed')
        if report['observed'] is None and launch['request']:
            report['observed'] = observer.stop()
    driver_s = time.monotonic() - t_driver

    log_read = read_logcat(report['device_start_s'])      # also when not launched: why it died
    logcat_text = log_read or ''
    with open(os.path.join(out_dir, 'logcat.txt'), 'w') as f:
        f.write(logcat_text)
    with open(raw_path, errors='replace') as f:
        raw_text = f.read()
    hooked, skipped, events, ready = parse_log(raw_text)
    app_pid_set = (set(launch.get('pids') or ()) | set((report['observed'] or {}).get('pids') or ())
                   | start_pids(logcat_text, pkg, uid))
    if launched:
        launch['later_crash'] = early_exit(logcat_text, pkg, app_pid_set)[1]
    report['frida'] = frida_status(frida_on, raw_text, report['run_id'], launch['state'] in EXECUTED,
                                   fr.returncode if fr else None,
                                   (launch['request'] or {}).get('device_s'), driver_s)
    # no launch request = Frida was never in play
    # a permission review screen explains by itself why the app did not start
    report['anti_analysis'] = anti_analysis(frida_on and launch['request'] is not None,
                                            launched or launch['state'] == 'PERMISSION_REVIEW', raw_text, logcat_text,
                                            report['observed'], max(driver_s, float(a.duration)), pkg)

    # Uninstalling deletes /data/data/<pkg>: AFTER snapshot + collect first, always.
    if not a.keep:
        adb('shell', 'am', 'force-stop', pkg)
    scan_dropped(dev, pkg, before, before_err, events, report, out_dir)
    if not a.keep:
        adb('uninstall', pkg)

    counts = {}
    for e in events:
        counts[e.get('capability', '?')] = counts.get(e.get('capability', '?'), 0) + 1
    report.update({'hooks_installed': len(hooked), 'hooks_skipped': skipped,
                   'hooks_version': hooks_version(raw_text),
                   'hooks_ready': ready, 'event_count': len(events),
                   'capability_counts': counts, 'events': events[:MAX_EVENTS],
                   'truncated': len(events) > MAX_EVENTS})
    report['sources'] = source_states(
        report['observed'], log_read, app_log_lines(logcat_text, app_pid_set, pkg), report['dropped_scan'],
        report['dropped_files'], before_err, report['frida'], events, round(driver_s, 1))
    launch['evidence'] = execution_evidence(observer.exec_lines, logcat_text, app_pid_set, pkg,
                                            report['observed'], events, report['dropped_files'])
    launch['execution'] = ('not_attempted' if launch['request'] is None else
                           'confirmed' if launch['state'] in EXECUTED and launch['evidence'] else 'unconfirmed')
    report['coverage'] = coverage_of(launch, report['sources'])
    report['evidence_available'] = launch['execution'] == 'confirmed' and bool(launch['evidence'])
    if launch['state'] in EXECUTED and not launch['evidence']:
        report['limitations'].append('a process of the app was seen, but nothing proves that app code ran')
    if report['anti_analysis'].get('suspected'):
        report['limitations'].append('the sample may have detected Frida (%s); rerun with '
                                     '--no-frida and compare' % ', '.join(report['anti_analysis']['signals']))
    if not launched:
        report['crash'] = launch.get('crash')
        if launch['state'] in EXECUTED:
            finish('crashed_early', 'the app process started, then ended early (%s); events '
                   'are partial' % (report['crash'] or 'no crash in logcat'))
        finish('not_launched', 'app not confirmed running: %s (%s)' % (launch['state'], launch['reason']))
    if design(a) == 'agent_plus_monkey' and (report.get('agent_trace') or {}).get('monkey_rounds'):
        report['limitations'].append('Monkey touches at random: the Agent filter for risky controls '
                                     'does not apply to it')
    if a.driver == 'monkey':
        report['limitations'].append('Monkey random input; '
                                     + ('Java-level hooks only; ' if frida_on else '')
                                     + 'native code and direct syscalls are not observed')
    else:
        report['limitations'].append('%s driver: taps and waits only, no text is typed into forms; %snative code '
                                     'and direct syscalls are not observed'
                                     % (a.driver, 'Java-level hooks only; ' if frida_on else ''))
    if not frida_on:
        report['limitations'].append(
            'run WITHOUT Frida: no API hooks; only process liveness, sockets of the app uid, '
            'logcat and dropped files were observed. The frida-server binary stays on the '
            'device disk (stopped)')
    elif not ready or not hooked:
        finish('hooks_failed', 'hooks did not report READY (%s); the other sources were kept, see '
               'frida_raw.log' % report['frida']['state'])
    if launch['execution'] != 'confirmed':
        finish('execution_unconfirmed')
    report['dynamic_available'] = 1
    for k in sorted(counts):
        print('  %-24s %d' % (k, counts[k]))
    finish('completed')


if __name__ == '__main__':
    main()
