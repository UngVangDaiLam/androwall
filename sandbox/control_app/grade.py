"""Cham mot lan chay app doi chung: so dieu Agent bao cao voi dieu app that su nhan duoc.

  python -X utf8 grade.py <report dir | B6x_*.tar.gz>

Logcat (the AWControl) CHI duoc doc o day, sau khi Agent da chay xong. Bo cham khong dat tieu chi
PASS moi: no chep lai ket luan cua runner va them so lieu doi chung. Ma thoat 2 = khong cham duoc.
"""
import json
import os
import re
import sys
import tarfile

LINE_RE = re.compile(r'\bI (?:AWControl\s*: (tap|menu_item|touch|screen) ([A-Za-z_]+)|AWMonkey\s*: round_(start|end) (\d+))\s*$')
FILES = ('report.json', 'agent_trace.json', 'control_log.txt')


def mode_of(report):
    if report.get('mode'):                 # tu B6.9; goi cu hon suy ra tu hai truong duoi
        return report['mode']
    if report.get('driver') == 'monkey':
        return 'monkey_only'
    return 'agent_plus_monkey' if report.get('monkey') else 'agent_only'


def split_rounds(events):
    """(su kien cua rieng Agent, so dot Monkey). So dot la None neu moc mo/dong khong khop.

    Moi dot de lai moc ('monkey', n) va cac lan doi man hinh: Agent lam tiep tu man hinh do."""
    outside, current, count = [], None, 0
    for event, name in events:
        if event in ('start', 'end'):
            if (event == 'start') != (current is None) or event == 'end' and name != current:
                return events, None
            current = name if event == 'start' else None
            count += event == 'start'
            if event == 'start':
                outside.append(('monkey', name))
        elif event == 'screen' or current is None:
            outside.append((event, name))
    return (events, None) if current is not None else (outside, count)


def origins(events, agent='agent'):
    """Ai mo ra moi man hinh, theo log. Mot thao tac chi duoc tinh cho man hinh moi dau tien ngay sau no.

    agent: nguoi lam ngoai dot Monkey. Luot Monkey doc lap truyen 'monkey': log app ghi tre hon moc round_end."""
    out = dict(launch=0, agent=0, monkey=0, unattributed=0)
    cause, who, seen = 'launch', agent, set()
    for event, name in events:
        if event == 'screen':
            if name not in seen:
                seen.add(name)
                out[cause] += 1
                cause = 'unattributed'
        elif event == 'start':             # man hinh hien ra truoc cu cham dau cua dot: khong ro do ai
            cause, who = 'unattributed', 'monkey'
        elif event == 'end':
            who = agent
        else:
            cause = who
    return out


def repeats(events, backs=None):
    """Phan loai cu cham vao nut da cham tren cung man hinh, chi dua vao log cua app.

    useful : chuyen man hinh, roi dan toi mot nut hoac man hinh chua thay
    wasted : khong chuyen man hinh, hoac chi di vong ve man hinh da xuat phat
    unclear: chuyen man hinh nhung luot chay ket thuc truoc khi co gi moi

    backs[i] = so lan bo luat bam Back trong app sau cu cham thu i: man hinh do Back mo ra khong tinh cho cu cham.
    """
    out = dict(useful=0, wasted=0, unclear=0)
    screen, tapped, visited = None, set(), set()
    nth = -1
    trail = []                             # man hinh xuat phat cua cac cu lap dang cho ket luan
    for i, (event, name) in enumerate(events):
        if event == 'screen':
            if name not in visited:
                out['useful'] += len(trail)
                trail = []
            visited.add(name)
            screen = name
        elif event == 'monkey':            # tu day co the la cong cua Monkey
            out['unclear'] += len(trail)
            trail = []
        elif event == 'tap':
            nth += 1
            if (screen, name) not in tapped:
                tapped.add((screen, name))
                out['useful'] += len(trail)
                trail = []
                continue
            shown = []
            for e, n in events[i + 1:]:
                if e in ('tap', 'monkey'):
                    break
                if e == 'screen':
                    shown.append(n)
            by_rules = backs[nth] if backs else 0
            if len(shown) <= by_rules or shown[0] == screen:
                out['wasted'] += 1
                continue
            trail.append(screen)
            if shown[0] in trail:          # di vong: cac cu tu man hinh do den day la thua
                k = trail.index(shown[0])
                out['wasted'] += len(trail) - k
                del trail[k:]
    out['unclear'] += len(trail)
    return out


def grade(report, trace, log_text, expected):
    name = next((n for n, v in expected.items() if v['package'] == report.get('package')), None)
    if name is None:
        raise ValueError('khong phai app doi chung: %r' % report.get('package'))
    want = expected[name]
    marked = [(m[1] or m[3], m[2] or m[4]) for m in map(LINE_RE.search, log_text.splitlines()) if m]
    events = [x for x in marked if x[0] not in ('start', 'end')]
    if not events:
        raise ValueError('khong co dong AWControl nao: thieu bang chung, khong phai 0 thao tac')
    taps = [n for e, n in events if e == 'tap']
    unknown = sorted(set(taps) - set(want['controls']))
    if unknown:
        raise ValueError('nut chua co trong expected.json: %s' % unknown)
    visited = sorted({n for e, n in events if e == 'screen'})
    out = {'variant': name, 'mode': mode_of(report),
           'runner': {'status': report.get('status'), 'ui_result': report.get('ui_result'),
                      'stop_reason': trace.get('stop_reason')},
           'screens_visited': visited, 'screens_total': len(want['screens']),
           'taps_received': len(taps), 'touches_received': sum(e == 'touch' for e, _ in events),
           'menu_items_received': sum(e == 'menu_item' for e, _ in events),
           'agent_screens': trace.get('distinct_screens'), 'agent': None, 'taps': []}
    out['metrics'] = {'screen_coverage': [len(visited), len(want['screens'])]}
    again = repeats(events)                # ca phien: cung mot dinh nghia cho moi nhom
    out['session'] = dict(repeated_taps=[sum(again.values()), len(taps)], **again)
    own, rounds = split_rounds(marked)
    if out['mode'] == 'agent_only':
        if len(marked) != len(events):
            raise ValueError('luot chi co Agent nhung log co dot Monkey')
        rounds = trace_rounds = 0
    else:
        trace_rounds = trace.get('monkey_rounds')
    separable = rounds is not None and rounds == trace_rounds
    out['origin'] = origins(marked, 'monkey' if out['mode'] == 'monkey_only' else 'agent') if separable else None
    if out['mode'] == 'monkey_only' or not separable:  # khong tach duoc thi khong quy gi cho Agent
        return out
    events = own
    taps = [n for e, n in events if e == 'tap']
    steps = trace.get('steps', [])
    seen = [s['after_tap'] for s in steps if 'after_tap' in s]
    backs, all_backs, tied = [], 0, False  # tied: chua co dot Monkey nao sau cu cham cuoi
    for s in steps:
        if 'after_tap' in s:
            backs.append(0)
            tied = True
        elif s.get('source') == 'monkey':
            tied = False
        elif s.get('action') == {'action': 'back', 'scope': 'app'}:
            all_backs += 1
            if tied:
                backs[-1] += 1
    out['agent'] = {'taps': len(seen), 'correct': None, 'wrong': None, 'not_observed': None,
                    'paired': len(seen) == len(taps)}
    again = repeats(events, backs if out['agent']['paired'] else None)
    total = sum(again.values())
    if all_backs and not out['agent']['paired']:      # khong biet Back nam sau cu cham nao
        again = dict.fromkeys(again)
    out['metrics'].update(recognition=None, repeated_taps=[total, len(taps)], app_backs=all_backs,
                          forced_taps=[sum('after_tap' in s and len(s.get('allowed_targets', ())) == 1 for s in steps), len(seen)],
                          **{'repeat_' + k: n for k, n in again.items()},
                          elapsed_s=trace.get('elapsed_s'), deadline_s=trace.get('deadline_s'))
    if all_backs:                          # Back khong co trong log: chi phan loai duoc khi biet no nam sau cu nao
        out['session'].update(again if out['mode'] == 'agent_only' else dict.fromkeys(again))
    if not out['agent']['paired']:         # mot cu cham bi mat hoac thua: ghep theo thu tu se sai
        return out
    for control, got in zip(taps, seen):
        truth = want['controls'][control]
        result = 'not_observed' if got == 'unobserved' else 'correct' if got == truth else 'wrong'
        out['taps'].append({'control': control, 'expected': truth, 'agent': got, 'result': result})
    for key in ('correct', 'wrong', 'not_observed'):
        out['agent'][key] = sum(t['result'] == key for t in out['taps'])
    out['metrics']['recognition'] = [out['agent']['correct'], out['agent']['correct'] + out['agent']['wrong']]
    return out


def ratio(pair):
    """[tu, mau] -> '3/5 (60%)'. Khong co mau thi 'n/a', khong phai 0%."""
    return '%d/%d (%.0f%%)' % (*pair, 100 * pair[0] / pair[1]) if pair and pair[1] else 'n/a'


def load(path):
    """Ba tep cua mot lan chay, tu thu muc bao cao hoac goi ket qua. Khong giai nen ra dia."""
    texts = dict.fromkeys(FILES, '')
    if os.path.isdir(path):
        for name in FILES:
            if os.path.isfile(os.path.join(path, name)):
                with open(os.path.join(path, name), encoding='utf-8', errors='replace') as f:
                    texts[name] = f.read()
    else:
        with tarfile.open(path) as t:
            for name in FILES:
                if name in t.getnames():
                    texts[name] = t.extractfile(name).read().decode('utf-8', 'replace')
    return json.loads(texts['report.json']), json.loads(texts['agent_trace.json'] or '{}'), texts['control_log.txt']


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, 'expected.json'), encoding='utf-8') as f:
        expected = json.load(f)
    try:
        g = grade(*load(argv[1]), expected)
    except (OSError, ValueError, tarfile.TarError) as exc:
        print('GRADE_ERROR', exc)
        return 2
    print('GRADE', g['variant'], 'mode=' + g['mode'], 'runner=%(status)s/%(ui_result)s/%(stop_reason)s' % g['runner'])
    print('SCREENS app=%d/%d %s agent_distinct=%s' % (len(g['screens_visited']), g['screens_total'],
                                                     ','.join(g['screens_visited']), g['agent_screens']))
    print('RECEIVED taps=%(taps_received)d menu_items=%(menu_items_received)d touches=%(touches_received)d' % g)
    print('AGENT_VS_TRUTH', json.dumps(g['agent']))
    for t in g['taps']:
        print('  %(control)-14s expected=%(expected)-9s agent=%(agent)-10s %(result)s' % t)
    m = g['metrics']
    print('METRIC screen_coverage', ratio(m['screen_coverage']))
    print('METRIC session_repeat ', ratio(g['session']['repeated_taps']),
          'useful=%(useful)s wasted=%(wasted)s unclear=%(unclear)s' % g['session'])
    print('METRIC screen_origin  ', json.dumps(g['origin']))
    if g['agent']:
        print('METRIC recognition    ', ratio(m['recognition']), 'not_observed=%s' % g['agent']['not_observed'])
        print('METRIC repeated_taps  ', ratio(m['repeated_taps']),
              'useful=%(repeat_useful)s wasted=%(repeat_wasted)s unclear=%(repeat_unclear)s' % m)
        print('METRIC policy_backs   ', m['app_backs'], '| taps with a single allowed target', ratio(m['forced_taps']))
        print('METRIC explore_time    actual=%ss budget=%ss' % (m['elapsed_s'], m['deadline_s']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
