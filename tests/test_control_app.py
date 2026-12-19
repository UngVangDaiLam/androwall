"""App doi chung Tang 4: bo cham (grade.py) va su khop giua expected.json voi ma nguon app.
Chi la test ngoai tuyen, khong chung minh gi ve Agent tren VM that."""
import csv
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / 'sandbox' / 'control_app'
sys.path.insert(0, str(APP))
import grade  # noqa: E402
import summarize  # noqa: E402

EXPECTED = json.loads((APP / 'expected.json').read_text(encoding='utf-8'))


def log(*events):
    return '\n'.join('12-17 13:00:%02d.000  4242  4242 I %s: %s' % (i, 'AWMonkey' if e.startswith('round_') else 'AWControl', e)
                     for i, e in enumerate(events))


def report(**kw):
    return dict({'package': 'com.androwall.control.nav', 'driver': 'agent', 'monkey': None,
                 'status': 'completed', 'ui_result': 'change_observed'}, **kw)


def trace(*after, screens=1):
    steps = [{'step': i, 'after_tap': a} for i, a in enumerate(after)] + [{'step': 99, 'action': {'action': 'wait'}}]
    return {'steps': steps, 'distinct_screens': screens, 'stop_reason': 'deadline'}


class GradeTests(unittest.TestCase):
    def grade(self, rep, tr, text):
        return grade.grade(rep, tr, text, EXPECTED)

    def test_every_observation_right(self):
        g = self.grade(report(), trace('changed', 'unchanged', 'changed', screens=2), log(
            'screen HomeScreen', 'tap open_detail', 'screen DetailScreen', 'tap refresh', 'tap favourite'))
        self.assertEqual(g['mode'], 'agent_only')
        self.assertEqual(g['agent'], {'taps': 3, 'correct': 3, 'wrong': 0, 'not_observed': 0, 'paired': True})
        self.assertEqual((g['screens_visited'], g['screens_total'], g['agent_screens']),
                         (['DetailScreen', 'HomeScreen'], 5, 2))

    def test_false_change_is_wrong(self):
        g = self.grade(report(), trace('changed'), log('screen DetailScreen', 'tap refresh'))
        self.assertEqual(g['agent']['wrong'], 1)
        self.assertEqual(g['taps'], [{'control': 'refresh', 'expected': 'unchanged', 'agent': 'changed',
                                      'result': 'wrong'}])

    def test_unobserved_is_not_counted_as_correct(self):
        g = self.grade(report(), trace('unobserved'), log('screen HomeScreen', 'tap open_report'))
        self.assertEqual((g['agent']['correct'], g['agent']['not_observed']), (0, 1))

    def test_lost_tap_is_never_paired(self):
        """Trace 2 cham, app chi nhan 1: khong doan cu nao bi mat."""
        g = self.grade(report(), trace('unchanged', 'changed'), log('screen HomeScreen', 'tap open_detail'))
        self.assertEqual((g['agent']['paired'], g['agent']['correct'], g['taps_received']), (False, None, 1))

    def test_monkey_never_scores_the_agent(self):
        text = log('screen CanvasScreen', 'touch canvas', 'touch canvas', 'touch canvas', 'screen DetailScreen')
        for rep, mode in ((report(monkey={'events_injected': 50}), 'agent_plus_monkey'),
                          (report(driver='monkey', monkey={'events_injected': 50}), 'monkey_only')):
            g = self.grade(dict(rep, package='com.androwall.control.canvas'), trace('changed'), text)
            self.assertEqual((g['mode'], g['agent']), (mode, None))
            self.assertEqual(g['touches_received'], 3)

    def test_runner_verdict_is_only_copied(self):
        g = self.grade(report(status='agent_incomplete', ui_result='change_then_stop'),
                       trace('changed'), log('tap open_detail'))
        self.assertEqual(g['runner'], {'status': 'agent_incomplete', 'ui_result': 'change_then_stop',
                                       'stop_reason': 'deadline'})

    def test_metrics_of_the_nav_baseline(self):
        """So lieu tu luot nav that 17/12: 7 cham, quay lai Options mot lan."""
        g = self.grade(report(), dict(trace(*['changed'] * 6, 'unchanged', screens=3), elapsed_s=91.6, deadline_s=90), log(
            'screen HomeScreen', 'tap open_options', 'screen OptionsScreen', 'tap home', 'screen HomeScreen',
            'tap open_options', 'screen OptionsScreen', 'tap night_mode', 'tap home', 'screen HomeScreen',
            'tap open_detail', 'screen DetailScreen', 'tap refresh'))
        self.assertEqual(g['metrics'], {
            'screen_coverage': [3, 5], 'recognition': [7, 7], 'repeated_taps': [2, 7],
            'repeat_useful': 2, 'repeat_wasted': 0, 'repeat_unclear': 0, 'app_backs': 0, 'forced_taps': [0, 7],
            'elapsed_s': 91.6, 'deadline_s': 90})

    def test_same_name_on_another_screen_is_not_a_repeat(self):
        g = self.grade(report(), trace('changed', 'changed'), log(
            'screen DetailScreen', 'tap home', 'screen HomeScreen', 'screen OptionsScreen', 'tap home'))
        self.assertEqual(g['metrics']['repeated_taps'], [0, 2])

    def test_metrics_keep_unknown_apart_from_zero(self):
        g = self.grade(report(), trace('changed'), log('screen HomeScreen', 'tap open_detail', 'tap open_detail'))
        self.assertIsNone(g['metrics']['recognition'])              # khong ghep duoc
        g = self.grade(report(), trace('unobserved'), log('screen HomeScreen', 'tap open_report'))
        self.assertEqual(g['metrics']['recognition'], [0, 0])       # chua quan sat duoc cu nao
        g = self.grade(report(monkey={'events_injected': 5}), trace(), log('screen HomeScreen', 'tap open_detail'))
        self.assertIsNone(g['agent'])                               # khong tach duoc Monkey khoi Agent
        self.assertNotIn('recognition', g['metrics'])

    def test_no_evidence_is_an_error_not_a_zero(self):
        for text in ('', '12-17 13:00:00.000  1  1 I Other: tap refresh'):
            with self.assertRaises(ValueError):
                self.grade(report(), trace(), text)
        with self.assertRaises(ValueError):
            self.grade(report(package='com.example.other'), trace(), log('screen HomeScreen'))
        with self.assertRaises(ValueError):
            self.grade(report(), trace('changed'), log('tap something_new'))


class HybridTests(unittest.TestCase):
    """Cu cham cua Monkey nam giua round_start va round_end: khong tinh cho Agent."""
    ROUND = ('round_start 1', 'tap open_options', 'screen OptionsScreen', 'round_end 1')

    def grade(self, text, after=(), rounds=1, mode='agent_plus_monkey', steps=None, **kw):
        tr = dict(trace(*after), monkey_rounds=rounds)
        if steps is not None:
            tr['steps'] = steps
        return grade.grade(report(mode=mode, **kw), tr, text, EXPECTED)

    def test_agent_is_scored_on_its_own_taps(self):
        g = self.grade(log('screen HomeScreen', 'tap open_detail', 'screen DetailScreen', *self.ROUND, 'tap night_mode'),
                       ('changed', 'changed'))
        self.assertEqual((g['mode'], g['agent']), ('agent_plus_monkey', dict(taps=2, correct=2, wrong=0, not_observed=0, paired=True)))
        self.assertEqual([t['control'] for t in g['taps']], ['open_detail', 'night_mode'])
        self.assertEqual(g['origin'], dict(launch=1, agent=1, monkey=1, unattributed=0))

    def test_rounds_that_do_not_match_are_not_scored(self):
        for text, rounds in ((log('screen HomeScreen', 'tap open_detail'), 1),
                             (log('screen HomeScreen', 'round_start 1', 'tap open_detail'), 1),
                             (log('screen HomeScreen', *self.ROUND), 2)):
            g = self.grade(text, ('changed',), rounds)
            self.assertIsNone(g['agent'], text)
            self.assertEqual(g['origin'], None)

    def test_marks_in_an_agent_only_run_are_refused(self):
        with self.assertRaises(ValueError):
            self.grade(log('screen HomeScreen', *self.ROUND), mode='agent_only', rounds=None)

    def test_late_screen_after_a_touch_is_monkey_and_only_one(self):
        g = self.grade(log('screen HomeScreen', 'round_start 1', 'tap open_report', 'round_end 1', 'screen ReportScreen',
                           'screen DetailScreen'))
        self.assertEqual(g['origin'], dict(launch=1, agent=0, monkey=1, unattributed=1))

    def test_screen_without_a_touch_in_the_round_is_unattributed(self):
        g = self.grade(log('screen HomeScreen', 'tap open_report', 'round_start 1', 'screen ReportScreen', 'round_end 1'), ('unobserved',))
        self.assertEqual(g['origin'], dict(launch=1, agent=0, monkey=0, unattributed=1))

    def test_monkey_gets_no_credit_for_the_agents_repeat(self):
        """Agent lap open_detail, roi Monkey tim ra man hinh moi: cu lap chua ro ich, khong phai co ich."""
        g = self.grade(log('screen HomeScreen', 'tap open_detail', 'screen DetailScreen', 'tap home', 'screen HomeScreen',
                           'tap open_detail', 'screen DetailScreen', *self.ROUND), ('changed',) * 3)
        m = g['metrics']
        self.assertEqual((m['repeated_taps'], m['repeat_useful'], m['repeat_wasted'], m['repeat_unclear']), ([1, 3], 0, 0, 1))
        self.assertEqual(g['session']['repeated_taps'], [1, 4])

    def test_back_after_a_round_is_not_tied_to_an_older_tap(self):
        steps = [{'after_tap': 'changed'}, {'after_tap': 'changed'}, {'after_tap': 'changed'}, {'source': 'monkey', 'action': {'action': 'monkey'}},
                 {'action': {'action': 'back', 'scope': 'app'}}]
        g = self.grade(log('screen HomeScreen', 'tap open_detail', 'screen DetailScreen', 'tap home', 'screen HomeScreen',
                           'tap open_detail', 'screen DetailScreen', *self.ROUND, 'screen DetailScreen'), steps=steps)
        self.assertEqual((g['metrics']['app_backs'], g['metrics']['repeat_unclear'], g['metrics']['repeat_wasted']), (1, 1, 0))
        self.assertIsNone(g['session']['useful'])          # Back nam dau trong log chung thi khong biet

    def test_monkey_only_has_the_same_session_metrics_and_no_recognition(self):
        g = self.grade(log('screen HomeScreen', 'round_start 1', 'tap refresh', 'tap refresh', 'tap open_detail', 'screen DetailScreen', 'round_end 1'),
                       mode='monkey_only', driver='monkey', steps=[])
        self.assertEqual(g['agent'], None)
        self.assertEqual(g['session'], dict(repeated_taps=[1, 3], useful=0, wasted=1, unclear=0))
        self.assertEqual(g['metrics'], {'screen_coverage': [2, 5]})
        self.assertEqual(g['origin'], dict(launch=1, agent=0, monkey=1, unattributed=0))

    def test_monkey_only_never_credits_the_agent(self):
        """Log cua app ghi tre hon moc round_end: cu cham do van la cua Monkey vi luot khong co Agent."""
        g = self.grade(log('screen HomeScreen', 'round_start 1', 'round_end 1', 'tap open_detail', 'screen DetailScreen',
                           'round_start 2', 'tap home', 'screen HomeScreen', 'round_end 2', 'screen OptionsScreen'),
                       mode='monkey_only', driver='monkey', steps=[], rounds=2)
        self.assertEqual(g['origin'], dict(launch=1, agent=0, monkey=2, unattributed=0))

    def test_hybrid_still_credits_the_agent_after_a_round(self):
        g = self.grade(log('screen HomeScreen', *self.ROUND, 'tap open_detail', 'screen DetailScreen'), ('changed',))
        self.assertEqual(g['origin'], dict(launch=1, agent=1, monkey=1, unattributed=0))


class RepeatTests(unittest.TestCase):
    """Lap co ich: dan toi nut hoac man hinh chua thay. Thieu bang chung thi la unclear."""

    def check(self, want, *events):
        self.assertEqual(grade.repeats([tuple(e.split()) for e in events]), dict(zip(('useful', 'wasted', 'unclear'), want)))

    def test_repeat_without_a_new_screen_is_wasted(self):
        self.check((0, 2, 0), 'screen A', 'tap x', 'tap x', 'tap x')

    def test_way_back_to_a_new_control_is_useful(self):
        self.check((1, 0, 0), 'screen A', 'tap b', 'screen B', 'tap home', 'screen A', 'tap b', 'screen B', 'tap new')

    def test_running_in_circles_is_wasted_even_if_something_new_follows(self):
        loop = ['tap b', 'screen B', 'tap home', 'screen A']
        self.check((0, 2, 0), 'screen A', *loop, *loop, 'tap new')

    def test_back_by_the_rules_is_not_credited_to_the_tap_before_it(self):
        ev = [tuple(e.split()) for e in ('screen A', 'tap go', 'screen B', 'tap dead', 'tap dead', 'screen A', 'tap new')]
        self.assertEqual(grade.repeats(ev), dict(useful=1, wasted=0, unclear=0))
        self.assertEqual(grade.repeats(ev, [0, 0, 1, 0]), dict(useful=0, wasted=1, unclear=0))

    def test_backs_and_forced_taps_come_from_the_trace(self):
        tr = trace('changed', 'unchanged')
        tr['steps'][0]['allowed_targets'] = [0, 1]
        tr['steps'][1]['allowed_targets'] = [1]
        tr['steps'].append({'action': {'action': 'back', 'scope': 'app'}})
        tr['steps'].append({'action': {'action': 'back'}})          # leaving another app is not an app Back
        m = grade.grade(report(), tr, log('screen HomeScreen', 'tap open_detail', 'screen DetailScreen', 'tap refresh',
                                          'screen HomeScreen'), EXPECTED)['metrics']
        self.assertEqual((m['app_backs'], m['forced_taps']), (1, [1, 2]))

    def test_navigation_cut_off_by_the_end_is_unclear(self):
        self.check((0, 0, 1), 'screen A', 'tap b', 'screen B', 'tap home', 'screen A', 'tap b', 'screen B')


class SummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def pack(self, name, rep, tr=None, text=''):
        path = self.dir / name
        with tarfile.open(path, 'w:gz') as t:
            for n, data in (('report.json', json.dumps(rep)), ('agent_trace.json', json.dumps(tr or {})), ('control_log.txt', text)):
                raw = data.encode()
                info = tarfile.TarInfo(n)
                info.size = len(raw)
                t.addfile(info, io.BytesIO(raw))
        return str(path)

    def run_ok(self, name, elapsed, extra=(), **kw):
        rep = report(build='b67', sha256='aa', apk='control_nav.apk', duration_s=90, frida_mode='off',
                     agent_trace={'model': 'm'}, **kw)
        return self.pack(name, rep, dict(trace('changed'), elapsed_s=elapsed, deadline_s=90),
                         log('screen HomeScreen', 'tap open_detail', *extra))

    def test_stats_and_budget_apart_from_elapsed(self):
        rows = summarize.rows([self.run_ok('1.tar.gz', 80.0), self.run_ok('2.tar.gz', 90.0, ('screen DetailScreen',)),
                               self.run_ok('3.tar.gz', 100.0)], EXPECTED)
        self.assertEqual((rows[0]['budget_s'], rows[0]['elapsed_s']), (90, 80.0))
        st = {s['metric']: s for s in summarize.stats(rows)}
        self.assertEqual({k: st['elapsed_s'][k] for k in ('n', 'mean', 'min', 'max', 'sd')},
                         {'n': 3, 'mean': 90.0, 'min': 80.0, 'max': 100.0, 'sd': 10.0})
        self.assertEqual(st['screen_coverage_pct']['max'], 40.0)

    def test_failed_run_stays_in_the_table_but_not_in_the_mean(self):
        bad = self.pack('bad.tar.gz', report(build='b67', status='isolation_failed', package=None, apk='control_nav.apk'))
        (self.dir / 'broken.tar.gz').write_bytes(b'x')
        rows = summarize.rows([self.run_ok('1.tar.gz', 80.0), bad, str(self.dir / 'broken.tar.gz')], EXPECTED)
        self.assertEqual(len(rows), 3)
        self.assertEqual((rows[1]['variant'], rows[1]['status'], rows[1]['screens']), ('nav', 'isolation_failed', ''))
        self.assertTrue(rows[1]['grade_error'] and rows[2]['grade_error'])
        self.assertEqual({s['n'] for s in summarize.stats(rows)}, {1})
        self.assertEqual({s['sd'] for s in summarize.stats(rows)}, {''})       # 1 luot: khong co do lech chuan

    def test_config_change_is_reported(self):
        a, b = self.run_ok('1.tar.gz', 80.0), self.run_ok('2.tar.gz', 80.0)
        rows = summarize.rows([a, b], EXPECTED)
        self.assertEqual(summarize.config_drift(rows), [])
        rows[1]['apk_sha256'] = 'bb'
        rows[1]['model'] = 'other'
        self.assertEqual([d.split(':')[0] for d in summarize.config_drift(rows)], ['model', 'apk_sha256 nav'])

    def test_groups_may_differ_in_driver_and_seed_only(self):
        a, b, c = (self.run_ok(n + '.tar.gz', 80.0, mode=m, driver=d, seed=s) for n, m, d, s in
                   (('1', 'agent_only', 'agent', 42), ('2', 'agent_plus_monkey', 'agent', 1), ('3', 'monkey_only', 'monkey', 1)))
        self.assertEqual(summarize.config_drift(summarize.rows([a, b, c], EXPECTED)), [])
        d = self.run_ok('4.tar.gz', 80.0, mode='agent_only', seed=7)
        self.assertEqual([x.split(':')[0] for x in summarize.config_drift(summarize.rows([a, d], EXPECTED))], ['seed agent_only'])
        e = self.run_ok('5.tar.gz', 80.0, mode='agent_plus_monkey', seed=1)
        self.assertEqual([x.split(':')[0] for x in summarize.config_drift(summarize.rows([b, e], EXPECTED))],
                         ['seed used twice agent_plus_monkey nav'])

    def test_counters_of_the_run_reach_the_table(self):
        path = self.pack('m.tar.gz', report(build='b69', mode='monkey_only', driver='monkey', seed=1, apk='control_nav.apk'),
                         dict(trace(), monkey_rounds=1, monkey_events_injected=25, monkey_time=8.5, over_budget_s=0.0,
                              monkey_trigger_reason='control_group'),
                         log('screen HomeScreen', 'round_start 1', 'tap refresh', 'tap refresh', 'round_end 1'))
        r = summarize.rows([path], EXPECTED)[0]
        self.assertEqual([r[k] for k in ('monkey_events_injected', 'monkey_time', 'over_budget_s', 'monkey_trigger_reason', 'session_taps',
                                         'session_repeat_pct', 'recognition_pct', 'log_screens_by_monkey')], [25, 8.5, 0.0, 'control_group', 2, 50.0, '', 0])
        self.assertIn('session_repeat_pct', {s['metric'] for s in summarize.stats([r])})

    def test_csv_files(self):
        out = self.dir / 'out'
        self.assertEqual(summarize.main(['summarize.py', str(out), self.run_ok('1.tar.gz', 80.0)]), 0)
        with open(out / 'runs.csv', encoding='utf-8-sig', newline='') as f:
            self.assertEqual(next(csv.DictReader(f))['file'], '1.tar.gz')
        self.assertTrue((out / 'stats.csv').is_file())


class SourceTests(unittest.TestCase):
    def test_expected_covers_the_source(self):
        java = {p.stem: p.read_text(encoding='utf-8') for p in (APP / 'src').rglob('*.java')}
        ids = {m for text in java.values() for m in re.findall(r'R\.id\.(\w+)', text)}
        self.assertEqual(ids, {c for v in EXPECTED.values() for c in v['controls']})
        self.assertEqual({n for n in java if n != 'Screen'}, {s for v in EXPECTED.values() for s in v['screens']})

    def test_app_asks_for_nothing(self):
        for p in [APP / 'AndroidManifest.xml', *(APP / 'src').rglob('*.java')]:
            text = p.read_text(encoding='utf-8')
            for word in ('uses-permission', 'java.net', 'android.net', 'android.telephony', 'android.location',
                         'ContentResolver', 'android.accounts'):
                self.assertNotIn(word, text, p.name)


if __name__ == '__main__':
    unittest.main()
