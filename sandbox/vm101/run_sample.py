#!/usr/bin/env python3
"""AndroWall Layer 4 - dynamic runner v0.2 (Monkey / agent / scripted + fixed Frida hooks
+ YARA on files the app drops at run time).

Usage:
  ~/lab-venv/bin/python ~/lab/run_sample.py APK --benign [--duration 60] [--driver monkey]
  --driver monkey   : random input (v0.1 behaviour, the default)
  --driver scripted : sandbox/agent.py with a fixed script (--script, default ~/lab/agent_script.json)
  --driver agent    : sandbox/agent.py with an OpenAI-style model (--llm or env L4_LLM_URL,
                      --model / L4_LLM_MODEL, --api-key-env / L4_LLM_KEY_ENV). The model sees
                      screen text only, never the APK or the Frida log.
For agent/scripted, --duration is the agent's total deadline (seconds).
Without --benign the runner refuses to start while this machine has a default
route (a way out to the Internet / LAN).

Order of one run (tests/test_run_sample.py checks it):
  install (-g only for monkey) -> snapshot BEFORE (installed, not yet opened)
  -> frida (spawn gating) -> launch -> driver -> stop frida -> logcat -> parse hook log
  -> force-stop -> snapshot AFTER -> collect + YARA -> uninstall
Uninstalling deletes /data/data/<pkg>, so the AFTER snapshot and collect() always run
first, also when the app did not launch. Pulled files are only read, hashed and
YARA-scanned; they are never executed. Needs ~/lab/sandbox (copy of the repo's
sandbox/ package) and ~/lab/rules/layer2.yar (copy of scanner/rules/layer2.yar).
"""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

LAB = os.environ.get('L4_LAB') or os.path.expanduser('~/lab')
if LAB not in sys.path:
    sys.path.insert(0, LAB)          # ~/lab/sandbox
FRIDA = os.path.expanduser('~/lab-venv/bin/frida')
HOOKS = os.path.join(LAB, 'hooks.js')
RULES = os.path.join(LAB, 'rules', 'layer2.yar')
DEVICE = os.environ.get('L4_DEVICE', '10.10.10.106:5555')
FRIDA_SERVER = '/data/local/tmp/frida-server'
VERSION = '0.2'
DRIVERS = ('monkey', 'agent', 'scripted')
# Agent: frida must outlive the agent. The deadline is checked between steps, so one step
# that started just before it (model call <= 60 s + a few adb calls <= 30 s each) may overrun.
AGENT_FRIDA_MARGIN_S = 240
COLLECT_BUDGET_S = 150
MAX_EVENTS = 2000
MAX_SCRIPT_REPLIES = 200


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


def prepare_device():
    sh(['adb', 'connect', DEVICE])
    rc, out = adb('shell', 'id')
    if 'uid=0' not in out:
        adb('root')
        time.sleep(3)
        sh(['adb', 'connect', DEVICE])
        rc, out = adb('shell', 'id')
    if 'uid=0' not in out:
        sys.exit('ERROR: no root adb shell on ' + DEVICE + ': ' + out.strip())
    rc, out = adb('shell', 'pidof frida-server')
    if not out.strip():
        adb('shell', FRIDA_SERVER + ' -D')
        time.sleep(2)
    adb('forward', 'tcp:27042', 'tcp:27042')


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
    return summary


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


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('apk')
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
    a = ap.parse_args(argv)
    if not 1 <= a.min_steps <= a.steps <= 200:
        ap.error('need 1 <= --min-steps <= --steps <= 200')
    if a.duration < 1:
        ap.error('--duration must be >= 1')

    if not os.path.isfile(a.apk):
        sys.exit('ERROR: no such file: ' + a.apk)
    if not a.benign and has_default_route():
        sys.exit('REFUSED: this machine still has a default route. Cut the outside '
                 'network first, or pass --benign for a known-clean app.')

    with open(a.apk, 'rb') as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    out_dir = os.path.join(LAB, 'reports', '%s_%s_%d' % (
        sha[:16], time.strftime('%Y%m%d_%H%M%S'), os.getpid()))
    os.makedirs(out_dir)
    report = {'layer': 4, 'version': VERSION, 'evidence_family': 'dynamic_behavior',
              'driver': a.driver, 'sha256': sha, 'apk': os.path.basename(a.apk),
              'benign_flag': a.benign, 'duration_s': a.duration, 'seed': a.seed,
              'host_start': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'status': 'error',
              'dynamic_available': 0, 'hooks_ready': False, 'events': [], 'event_count': 0,
              'truncated': False, 'dropped_files': [], 'dropped_scan': None,
              'agent_trace': None, 'limitations': []}

    def finish(status, note=None):
        report['status'] = status
        if note:
            report['limitations'].append(note)
        with open(os.path.join(out_dir, 'report.json'), 'w') as f:
            json.dump(report, f, indent=1, ensure_ascii=True)
        print('STATUS', status, '| dynamic_available', report['dynamic_available'])
        print('REPORT', os.path.join(out_dir, 'report.json'))
        sys.exit(0 if status == 'completed' else 1)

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

    prepare_device()
    before_pkgs = packages()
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
    report['frida_timeout_s'] = frida_t
    launched = True
    with open(raw_path, 'w') as raw:
        fr = subprocess.Popen([FRIDA, '-R', '-W', pkg, '-q', '-t', str(frida_t),
                               '-l', HOOKS], stdout=raw, stderr=subprocess.STDOUT, env=env)
        time.sleep(6)
        adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
        time.sleep(5)
        rc, out = adb('shell', 'pidof', pkg)
        if not out.strip():
            launched = False
            fr.kill()
            fr.wait()
        elif a.driver == 'monkey':
            count = max(10, a.duration * 1000 // 400)
            adb('shell', 'monkey', '-p', pkg, '--throttle', '400', '--pct-syskeys', '0',
                '--ignore-crashes', '--ignore-timeouts', '--ignore-security-exceptions',
                '-s', str(a.seed), str(count), timeout=a.duration + 5)
            try:
                fr.wait(timeout=a.duration + 60)
            except subprocess.TimeoutExpired:
                fr.kill()
                fr.wait()
                report['limitations'].append('frida did not exit by itself; killed')
        else:
            report['agent_trace'] = run_agent(dev, pkg, model, a, out_dir)
            time.sleep(3)                  # let the last hook events reach the log
            if not stop_frida(fr):
                report['limitations'].append('frida did not stop on SIGINT; killed')

    if launched:
        rc, out = adb('logcat', '-d', timeout=60)
        with open(os.path.join(out_dir, 'logcat.txt'), 'w') as f:
            f.write(out)
    with open(raw_path, errors='replace') as f:
        raw_text = f.read()
    hooked, skipped, events, ready = parse_log(raw_text)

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
    if not launched:
        finish('not_launched', 'no process after launcher intent (no launcher '
               'activity, or crash at start)')
    if a.driver == 'monkey':
        report['limitations'].append('Monkey random input; Java-level hooks only; '
                                     'native code and direct syscalls are not observed')
    else:
        report['limitations'].append('%s driver: fixed action set, fake data only; Java-level '
                                     'hooks only; native code and direct syscalls are not '
                                     'observed' % a.driver)
    if not ready or not hooked:
        finish('hooks_failed', 'hooks did not report READY; see frida_raw.log')
    report['dynamic_available'] = 1
    for k in sorted(counts):
        print('  %-24s %d' % (k, counts[k]))
    finish('completed')


if __name__ == '__main__':
    main()
