"""Tong hop nhieu luot chay app doi chung thanh CSV cho bao cao.

  python -X utf8 summarize.py <thu muc xuat> <goi ket qua .tar.gz | thu muc bao cao>...

runs.csv : moi luot mot dong, ke ca luot that bai hoac khong cham duoc (cot grade_error).
stats.csv: theo ban Agent va bien the: n, trung binh, nho nhat, lon nhat, do lech chuan mau (n-1).
Luot khong cham duoc khong vao trung binh, nhung van dem o cot runs. Ma thoat 1 = cau hinh lech nhau.
"""
import csv
import json
import os
import statistics
import sys
import tarfile
from collections import Counter

import grade

CONFIG = ('model', 'budget_s', 'frida_mode', 'runner_version')
COLUMNS = ('file', 'build', 'variant', 'mode', 'host_start', 'status', 'ui_result', 'stop_reason', 'screens',
           'screens_total', 'screen_coverage_pct', 'taps', 'correct', 'wrong', 'not_observed', 'recognition_pct',
           'repeated', 'repeat_pct', 'repeat_useful', 'repeat_wasted', 'repeat_unclear', 'app_backs', 'forced_taps', 'budget_s', 'elapsed_s',
           'steps', 'model_calls', 'isolation', 'model', 'driver', 'frida_mode', 'seed', 'runner_version',
           'apk_sha256', 'grade_error', 'session_taps', 'session_repeated', 'session_repeat_pct', 'session_useful',
           'session_wasted', 'session_unclear', 'touches', 'log_screens_at_launch', 'log_screens_by_agent',
           'log_screens_by_monkey', 'log_screens_unattributed')
# Chep nguyen tu trace; goi truoc B6.9 khong co thi de trong.
TRACE = ('agent_steps', 'model_steps', 'policy_steps', 'monkey_rounds', 'monkey_events_requested', 'monkey_events_injected',
         'monkey_events_unknown_rounds', 'monkey_trigger_reason', 'monkey_not_triggered_reason', 'agent_time', 'monkey_time',
         'adb_time', 'ui_dump_time', 'llm_time', 'total_elapsed_time', 'over_budget_s', 'screens_at_launch',
         'screens_discovered_by_agent', 'screens_discovered_by_monkey', 'screens_unattributed')
COLUMNS += TRACE
METRICS = ('screens', 'screen_coverage_pct', 'taps', 'recognition_pct', 'not_observed', 'repeat_pct', 'repeat_useful',
           'repeat_wasted', 'repeat_unclear', 'app_backs', 'forced_taps', 'elapsed_s', 'steps', 'session_taps', 'session_repeat_pct',
           'session_useful', 'session_wasted', 'session_unclear', 'touches', 'log_screens_at_launch', 'log_screens_by_agent',
           'log_screens_by_monkey', 'log_screens_unattributed', *(k for k in TRACE if not k.endswith('_reason')))


def pct(pair):
    return round(100 * pair[0] / pair[1], 1) if pair and pair[1] else ''


def row(path, expected):
    r = dict.fromkeys(COLUMNS, '')
    r['file'] = os.path.basename(os.path.normpath(path))
    try:
        rep, tr, text = grade.load(path)
        r.update(build=rep.get('build'), variant=str(rep.get('apk') or '').replace('control_', '').replace('.apk', ''),
                 mode=grade.mode_of(rep), host_start=rep.get('host_start'), status=rep.get('status'),
                 ui_result=rep.get('ui_result'), stop_reason=tr.get('stop_reason'), steps=tr.get('step_count'),
                 model_calls=tr.get('model_calls'), budget_s=rep.get('duration_s'), elapsed_s=tr.get('elapsed_s'),
                 isolation=(rep.get('isolation') or {}).get('status'), model=(rep.get('agent_trace') or {}).get('model'),
                 driver=rep.get('driver'), frida_mode=rep.get('frida_mode'), seed=rep.get('seed'),
                 runner_version=rep.get('version'), apk_sha256=rep.get('sha256'),
                 **{k: tr.get(k) for k in TRACE})
        g = grade.grade(rep, tr, text, expected)
        m = g['metrics']
        r.update(variant=g['variant'], screens=m['screen_coverage'][0], screens_total=m['screen_coverage'][1],
                 screen_coverage_pct=pct(m['screen_coverage']))
        s = g['session']
        r.update(session_taps=s['repeated_taps'][1], session_repeated=s['repeated_taps'][0], touches=g['touches_received'],
                 session_repeat_pct=pct(s['repeated_taps']), **{'session_' + k: s[k] for k in ('useful', 'wasted', 'unclear')})
        if g['origin']:
            r.update({'log_screens_' + ('at_' if k == 'launch' else '' if k == 'unattributed' else 'by_') + k: n
                      for k, n in g['origin'].items()})
        if g['agent']:
            r.update(taps=g['agent']['taps'], recognition_pct=pct(m['recognition']), repeated=m['repeated_taps'][0],
                     repeat_pct=pct(m['repeated_taps']), app_backs=m['app_backs'], forced_taps=m['forced_taps'][0],
                     **{k: g['agent'][k] for k in ('correct', 'wrong', 'not_observed')},
                     **{k: m[k] for k in ('repeat_useful', 'repeat_wasted', 'repeat_unclear')})
    except (OSError, EOFError, ValueError, tarfile.TarError) as exc:
        r['grade_error'] = '%s: %s' % (type(exc).__name__, exc)
    return {k: '' if v is None else v for k, v in r.items()}


def rows(paths, expected):
    return [row(p, expected) for p in paths]


def stats(table):
    out = []
    for key in sorted({(r['build'], r['variant'], r['mode']) for r in table if not r['grade_error']}):
        group = [r for r in table if (r['build'], r['variant'], r['mode']) == key]
        for metric in METRICS:
            values = [r[metric] for r in group if not r['grade_error'] and r[metric] != '']
            if values:
                out.append({'build': key[0], 'variant': key[1], 'mode': key[2], 'metric': metric, 'runs': len(group),
                            'n': len(values), 'mean': round(statistics.mean(values), 2), 'min': min(values),
                            'max': max(values), 'sd': round(statistics.stdev(values), 2) if len(values) > 1 else ''})
    return out


def config_drift(table):
    """Cau hinh phai giong nhau giua moi luot; SHA-256 phai giong nhau trong cung bien the.

    Seed: nhom chi co Agent dung mot seed; nhom co Monkey dung cac seed khac nhau, seed trung la chay lap."""
    out = []
    for key in CONFIG:
        values = sorted({str(r[key]) for r in table if r[key] != ''})
        if len(values) > 1:
            out.append('%s: %s' % (key, ' | '.join(values)))
    values = sorted({str(r['seed']) for r in table if r['mode'] == 'agent_only' and r['seed'] != ''})
    if len(values) > 1:
        out.append('seed agent_only: ' + ' | '.join(values))
    used = Counter((r['build'], r['mode'], r['variant'], r['seed']) for r in table
                   if r['mode'] not in ('', 'agent_only') and r['seed'] != '' and not r['grade_error'])
    out += ['seed used twice %s %s: %s' % key[1:] for key, n in used.items() if n > 1]
    for variant in sorted({r['variant'] for r in table if r['variant']}):
        values = sorted({r['apk_sha256'] for r in table if r['variant'] == variant and r['apk_sha256']})
        if len(values) > 1:
            out.append('apk_sha256 %s: %s' % (variant, ' | '.join(values)))
    return out


def write(path, columns, table):
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:     # BOM: Excel doc dung tieng Viet
        w = csv.DictWriter(f, columns)
        w.writeheader()
        w.writerows(table)


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'expected.json'), encoding='utf-8') as f:
        expected = json.load(f)
    table = sorted(rows(argv[2:], expected), key=lambda r: (r['build'], r['variant'], r['host_start'], r['file']))
    os.makedirs(argv[1], exist_ok=True)
    write(os.path.join(argv[1], 'runs.csv'), COLUMNS, table)
    st = stats(table)
    write(os.path.join(argv[1], 'stats.csv'), ('build', 'variant', 'mode', 'metric', 'runs', 'n', 'mean', 'min', 'max', 'sd'), st)
    for r in table:
        print('RUN %(file)s %(build)s %(variant)s %(mode)s seed=%(seed)s %(status)s/%(stop_reason)s screens=%(screens)s/%(screens_total)s '
              'recognition=%(recognition_pct)s%% repeat=%(repeat_pct)s%% (useful=%(repeat_useful)s wasted=%(repeat_wasted)s '
              'unclear=%(repeat_unclear)s) session_repeat=%(session_repeat_pct)s%% rounds=%(monkey_rounds)s actual=%(elapsed_s)ss budget=%(budget_s)ss %(grade_error)s' % r)
    for s in st:
        print('STAT %(build)s %(mode)s %(variant)-6s %(metric)-20s n=%(n)d/%(runs)d mean=%(mean)s min=%(min)s max=%(max)s sd=%(sd)s' % s)
    drift = config_drift(table)
    print('CONFIG', 'same' if not drift else 'MISMATCH ' + '; '.join(drift))
    return 1 if drift else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
