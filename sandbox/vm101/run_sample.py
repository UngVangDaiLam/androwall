#!/usr/bin/env python3
"""AndroWall Layer 4 - baseline dynamic runner v0.1 (Monkey + fixed Frida hooks).

Usage:
  ~/lab-venv/bin/python ~/lab/run_sample.py APK --benign [--duration 60]
Without --benign the runner refuses to start while this machine has a default
route (a way out to the Internet / LAN).
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

LAB = os.path.expanduser('~/lab')
FRIDA = os.path.expanduser('~/lab-venv/bin/frida')
HOOKS = os.path.join(LAB, 'hooks.js')
DEVICE = os.environ.get('L4_DEVICE', '10.10.10.106:5555')
FRIDA_SERVER = '/data/local/tmp/frida-server'
VERSION = '0.1'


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('apk')
    ap.add_argument('--benign', action='store_true',
                    help='sample is known clean; allow running while online')
    ap.add_argument('--duration', type=int, default=60, help='seconds of Monkey input')
    ap.add_argument('--package', default=None)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--keep', action='store_true', help='do not uninstall afterwards')
    a = ap.parse_args()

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
              'driver': 'monkey', 'sha256': sha, 'apk': os.path.basename(a.apk),
              'benign_flag': a.benign, 'duration_s': a.duration, 'seed': a.seed,
              'host_start': time.strftime('%Y-%m-%dT%H:%M:%S%z'), 'status': 'error',
              'dynamic_available': 0, 'limitations': []}

    def finish(status, note=None):
        report['status'] = status
        if note:
            report['limitations'].append(note)
        with open(os.path.join(out_dir, 'report.json'), 'w') as f:
            json.dump(report, f, indent=1, ensure_ascii=True)
        print('STATUS', status, '| dynamic_available', report['dynamic_available'])
        print('REPORT', os.path.join(out_dir, 'report.json'))
        sys.exit(0 if status == 'completed' else 1)

    prepare_device()
    before = packages()
    rc, out = adb('install', '-r', '-g', a.apk, timeout=180)
    if 'Success' not in out:
        finish('install_failed', out.strip()[-300:])
    new = sorted(packages() - before)
    pkg = a.package or (new[0] if len(new) == 1 else None)
    if not pkg:
        finish('package_unknown', 'installed but package not identified (new=%s); '
               'rerun with --package' % new)
    report['package'] = pkg

    adb('shell', 'am', 'force-stop', pkg)
    adb('logcat', '-c')
    rc, out = adb('shell', 'date', '+%s')
    report['device_start_s'] = int(out.strip()) if out.strip().isdigit() else None

    raw_path = os.path.join(out_dir, 'frida_raw.log')
    env = dict(os.environ, PYTHONUNBUFFERED='1')
    with open(raw_path, 'w') as raw:
        fr = subprocess.Popen([FRIDA, '-R', '-W', pkg, '-q', '-t', str(a.duration + 15),
                               '-l', HOOKS], stdout=raw, stderr=subprocess.STDOUT, env=env)
        time.sleep(6)
        adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
        time.sleep(5)
        rc, out = adb('shell', 'pidof', pkg)
        if not out.strip():
            fr.kill()
            fr.wait()
            if not a.keep:
                adb('uninstall', pkg)
            finish('not_launched', 'no process after launcher intent (no launcher '
                   'activity, or crash at start)')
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

    rc, out = adb('logcat', '-d', timeout=60)
    with open(os.path.join(out_dir, 'logcat.txt'), 'w') as f:
        f.write(out)
    if not a.keep:
        adb('shell', 'am', 'force-stop', pkg)
        adb('uninstall', pkg)

    with open(raw_path, errors='replace') as f:
        hooked, skipped, events, ready = parse_log(f.read())
    counts = {}
    for e in events:
        counts[e.get('capability', '?')] = counts.get(e.get('capability', '?'), 0) + 1
    report.update({'hooks_installed': len(hooked), 'hooks_skipped': skipped,
                   'hooks_ready': ready, 'event_count': len(events),
                   'capability_counts': counts, 'events': events[:2000],
                   'truncated': len(events) > 2000})
    report['limitations'].append('Monkey random input; Java-level hooks only; '
                                 'native code and direct syscalls are not observed')
    if not ready or not hooked:
        finish('hooks_failed', 'hooks did not report READY; see frida_raw.log')
    report['dynamic_available'] = 1
    for k in sorted(counts):
        print('  %-24s %d' % (k, counts[k]))
    finish('completed')


if __name__ == '__main__':
    main()
