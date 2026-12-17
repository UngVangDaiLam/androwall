#!/usr/bin/env python3
"""AndroWall Layer 4 - dynamic runner v0.5 (Monkey / agent / scripted + fixed Frida hooks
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
import threading
import time

LAB = os.environ.get('L4_LAB') or os.path.expanduser('~/lab')
if LAB not in sys.path:
    sys.path.insert(0, LAB)          # ~/lab/sandbox
FRIDA = os.path.expanduser('~/lab-venv/bin/frida')
HOOKS = os.path.join(LAB, 'hooks.js')
RULES = os.path.join(LAB, 'rules', 'layer2.yar')
DEVICE = os.environ.get('L4_DEVICE', '10.10.10.106:5555')
FRIDA_SERVER = '/data/local/tmp/frida-server'
VERSION = '0.5'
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


def sh(cmd, timeout=60):
    """Run a command, return (returncode, stdout+stderr). Never raises on timeout."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, text=True, errors='replace')
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else ''
        return 124, out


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
            adb('shell', 'pkill -9 -f frida-server; killall -9 frida-server')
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
    return openai_compatible(a.llm, a.model, a.api_key_env)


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


def run_agent(dev, pkg, model, a, out_dir):
    """Run sandbox/agent.py with --duration as total deadline. Full trace -> agent_trace.json;
    returns the summary that goes into report.json."""
    from sandbox.agent import Agent
    try:
        trace = Agent(dev, pkg, model, max_steps=a.steps, min_steps=a.min_steps, seed=a.seed,
                      sleep=time.sleep, deadline_s=a.duration).run()
    except Exception as exc:          # the run must still be cleaned up and reported
        trace = {'steps': [], 'step_count': 0, 'stop_reason': 'error', 'error': type(exc).__name__}
    trace['driver'] = a.driver
    with open(os.path.join(out_dir, 'agent_trace.json'), 'w') as f:
        json.dump(trace, f, indent=1, ensure_ascii=True)
    keys = ('driver', 'step_count', 'distinct_screens', 'stop_reason', 'rejected', 'fallback_steps',
            'injection_suspects', 'elapsed_s', 'deadline_s', 'checklist', 'error')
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


class Observer:
    """Polls the app process and its sockets while the driver runs. Same in both modes, so a
    run with Frida and one without are comparable. Never raises."""

    def __init__(self, pkg, uid, interval=None):
        self.pkg, self.uid = pkg, uid
        self.interval = OBS_INTERVAL_S if interval is None else interval
        self.samples, self.alive, self.first_gone = 0, 0, None
        self.seen_alive = False
        self.pids = set()
        self.endpoints = {}
        self.t0 = None
        self._stop = threading.Event()
        self._thread = None

    def sample(self):
        cmd = 'pidof %s; for f in tcp tcp6 udp udp6; do echo %s $f; cat /proc/net/$f 2>/dev/null; done' % (
            self.pkg, NET_MARK)
        try:
            rc, out = adb('shell', cmd, timeout=20)
        except Exception:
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
        if self.uid is not None and NET_MARK in out:
            for proto, ip, port, state in parse_net(out, self.uid):
                key = '%s %s:%d' % (proto, ip, port)
                if key not in self.endpoints and len(self.endpoints) < OBS_MAX_ENDPOINTS:
                    self.endpoints[key] = {'proto': proto, 'ip': ip, 'port': port,
                                           'state': state, 'first_s': t}

    def _loop(self):
        while self.samples < OBS_MAX_SAMPLES:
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
                'first_gone_s': self.first_gone, 'interval_s': self.interval,
                'pids': sorted(self.pids, key=int)[:20],
                'net_endpoints': list(self.endpoints.values())}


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


def early_exit(logcat_text, pkg):
    """(started, crash line) for an app that has no process left after the launcher intent.
    crash is None when the process ended without a Java/native crash in logcat."""
    pids = set(re.findall(r'ActivityManager: Start proc (\d+):%s/' % re.escape(pkg), logcat_text or ''))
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
              'driver': a.driver, 'frida_mode': 'on' if frida_on else 'off', 'sha256': sha, 'apk': os.path.basename(a.apk),
              'benign_flag': a.benign, 'duration_s': a.duration, 'seed': a.seed,
              'host_start': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'status': 'error',
              'dynamic_available': 0, 'hooks_ready': False, 'events': [], 'event_count': 0,
              'truncated': False, 'dropped_files': [], 'dropped_scan': None,
              'agent_trace': None, 'monkey': None, 'isolation': None, 'reset': None,
              'observed': None, 'anti_analysis': None,
              'host_default_route': has_default_route(),
              'yara_rules_sha256': file_sha256(RULES), 'limitations': []}
    # touched: the APK may be on the device -> finish() must reset (when configured)
    # external: unknown sample without L4_RESET_COMMAND -> an operator rolls back, verify-reset
    state = {'touched': False, 'baseline': None, 'reset_cmd': None, 'external': False,
             'record': None}
    dirty_flag = lab_file(DIRTY_FLAG_NAME)
    needs_flag = lab_file(NEEDS_RESET_NAME)

    def finish(status, note=None):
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

    err = prepare_device(frida=frida_on)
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
    install = ['install', '-r'] + (['-g'] if a.driver == 'monkey' else []) + [a.apk]
    rc, out = adb(*install, timeout=180)
    if 'Success' not in out:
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
    rc, out = adb('shell', 'date', '+%s')
    report['device_start_s'] = int(out.strip()) if out.strip().isdigit() else None

    dev = make_driver()
    before, before_err = take_snapshot(dev, pkg)      # installed, not yet opened

    raw_path = os.path.join(out_dir, 'frida_raw.log')
    env = dict(os.environ, PYTHONUNBUFFERED='1')
    frida_t = a.duration + (15 if a.driver == 'monkey' else AGENT_FRIDA_MARGIN_S)
    report['frida_timeout_s'] = frida_t if frida_on else None
    launched = True
    fr = None
    observer = Observer(pkg, app_uid(pkg))
    t_driver = time.monotonic()
    with open(raw_path, 'w') as raw:
        if frida_on:
            fr = subprocess.Popen([FRIDA, '-R', '-W', pkg, '-q', '-t', str(frida_t),
                                   '-l', HOOKS], stdout=raw, stderr=subprocess.STDOUT, env=env)
            time.sleep(6)
        adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
        observer.start()
        time.sleep(5)
        rc, out = adb('shell', 'pidof', pkg)
        if not out.strip():
            launched = False
            if fr is not None:
                fr.kill()
                fr.wait()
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
            report['observed'] = observer.stop()
            if fr is not None:
                try:
                    fr.wait(timeout=a.duration + 60)
                except subprocess.TimeoutExpired:
                    fr.kill()
                    fr.wait()
                    report['limitations'].append('frida did not exit by itself; killed')
        else:
            report['agent_trace'] = run_agent(dev, pkg, model, a, out_dir)
            time.sleep(3)                  # let the last hook events reach the log
            report['observed'] = observer.stop()
            if fr is not None and not stop_frida(fr):
                report['limitations'].append('frida did not stop on SIGINT; killed')
        if report['observed'] is None:
            report['observed'] = observer.stop()
    driver_s = time.monotonic() - t_driver

    rc, out = adb('logcat', '-d', timeout=60)      # also when not launched: why it died
    logcat_text = out
    with open(os.path.join(out_dir, 'logcat.txt'), 'w') as f:
        f.write(out)
    with open(raw_path, errors='replace') as f:
        raw_text = f.read()
    hooked, skipped, events, ready = parse_log(raw_text)
    report['anti_analysis'] = anti_analysis(frida_on, launched, raw_text, logcat_text,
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
    if report['anti_analysis'].get('suspected'):
        report['limitations'].append('the sample may have detected Frida (%s); rerun with '
                                     '--no-frida and compare' % ', '.join(report['anti_analysis']['signals']))
    if not launched:
        started, report['crash'] = early_exit(logcat_text, pkg)
        if started:
            finish('crashed_early', 'the app process started, then ended within 5 s (%s); events '
                   'are partial' % (report['crash'] or 'no crash in logcat'))
        finish('not_launched', 'no process after launcher intent (no launcher '
               'activity, or the app could not start)')
    if a.driver == 'monkey':
        report['limitations'].append('Monkey random input; '
                                     + ('Java-level hooks only; ' if frida_on else '')
                                     + 'native code and direct syscalls are not observed')
    else:
        report['limitations'].append('%s driver: fixed action set, fake data only; %snative code '
                                     'and direct syscalls are not observed'
                                     % (a.driver, 'Java-level hooks only; ' if frida_on else ''))
    if not frida_on:
        report['limitations'].append(
            'run WITHOUT Frida: no API hooks; only process liveness, sockets of the app uid, '
            'logcat and dropped files were observed. The frida-server binary stays on the '
            'device disk (stopped)')
    elif not ready or not hooked:
        finish('hooks_failed', 'hooks did not report READY; see frida_raw.log')
    report['dynamic_available'] = 1
    for k in sorted(counts):
        print('  %-24s %d' % (k, counts[k]))
    finish('completed')


if __name__ == '__main__':
    main()
