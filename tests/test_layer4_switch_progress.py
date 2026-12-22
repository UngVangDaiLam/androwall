r"""Cong tac Tang 4 (mac dinh tat) va dong thoi gian tien trinh.

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_switch_progress
"""
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from scanner import progress
from scanner.pipeline_runner import _drain_progress, _running_node, failed_result, run_apk_analysis
from web.layer4_jobs import Layer4Jobs, layer4_setting

CMD = '["python","/app/web/layer4_connector.py"]'
T5 = {'label': 'x', 'p_malicious': 0.1, 'layers_present': ['L1'], 'reason': None, 'error': None}


class Layer4SwitchTests(unittest.TestCase):
    def test_default_is_off_even_with_command(self):
        self.assertEqual(layer4_setting({'ANDROWALL_LAYER4_COMMAND': CMD}), (None, 'disabled'))
        self.assertEqual(layer4_setting({}), (None, 'disabled'))

    def test_only_exact_one_turns_on(self):
        for value in ('0', 'true', 'yes', 'on', '2', '1 #', '', ' '):
            with self.subTest(value=value):
                self.assertEqual(layer4_setting({'ANDROWALL_LAYER4_ENABLED': value,
                                                 'ANDROWALL_LAYER4_COMMAND': CMD})[1], 'disabled')
        self.assertEqual(layer4_setting({'ANDROWALL_LAYER4_ENABLED': ' 1 ',
                                         'ANDROWALL_LAYER4_COMMAND': CMD}), (CMD, 'enabled'))

    def test_enabled_without_command_sends_nothing(self):
        for command in (None, '', '   '):
            env = {'ANDROWALL_LAYER4_ENABLED': '1'}
            if command is not None:
                env['ANDROWALL_LAYER4_COMMAND'] = command
            self.assertEqual(layer4_setting(env), (None, 'not_configured'))

    def test_disabled_jobs_never_start_a_process(self):
        command, _ = layer4_setting({'ANDROWALL_LAYER4_COMMAND': CMD})
        with patch('web.layer4_jobs.subprocess.run') as run, \
             patch('web.layer4_jobs.threading.Thread') as thread:
            jobs = Layer4Jobs(command, {})
            self.assertIsNone(jobs.submit('/x.apk', 'a' * 64))
        run.assert_not_called()
        thread.assert_not_called()


class ProgressEventTests(unittest.TestCase):
    def test_make_event_sanitizes(self):
        e = progress.make_event('s\nx', 'm\x00' + 'y' * 999, node='bogus', step='a\tb', state='weird',
                                data={'ok': 1, 'f': float('nan'), 'inf': float('inf'), 'obj': object(),
                                      's': 'z\r' * 500, 'b': True, 'n': None, 'l': [1]})
        self.assertEqual(e['stage'], 's x')
        self.assertNotIn('\x00', e['message'])
        self.assertLessEqual(len(e['message']), progress.MAX_MESSAGE)
        self.assertIsNone(e['node'])
        self.assertEqual(e['state'], 'info')
        self.assertEqual(e['step'], 'a b')
        self.assertEqual(set(e['data']), {'ok', 's', 'b', 'n'})
        self.assertNotIn('\r', e['data']['s'])
        self.assertLessEqual(len(e['data']['s']), progress.MAX_TEXT)
        json.dumps(e, allow_nan=False)

    def test_data_key_limit(self):
        e = progress.make_event('s', data={f'k{i}': i for i in range(50)})
        self.assertEqual(len(e['data']), progress.MAX_DATA_KEYS)

    def test_emit_without_env_is_noop_and_never_raises(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(progress.PROGRESS_ENV, None)
            progress.emit('x', 'y')
        with patch.dict(os.environ, {progress.PROGRESS_ENV: '/khong/ton/tai/thu_muc/a.jsonl'}):
            progress.emit('x', 'y')   # thu muc khong ton tai: bo qua, khong nem loi

    def test_timeline_caps_and_relative_time(self):
        t = progress.Timeline()
        for i in range(progress.MAX_EVENTS + 5):
            t.mark('s', node='layer1', state='started')
        self.assertEqual(len(t.events), progress.MAX_EVENTS)
        self.assertEqual(t.dropped, 5)
        self.assertTrue(all(e['t'] >= 0 for e in t.events))
        self.assertEqual([e['seq'] for e in t.events[:3]], [0, 1, 2])
        self.assertIsNone(t.add({'no_stage': 1}))
        self.assertIsNone(t.add('not a dict'))

    def test_drain_skips_bad_lines_and_keeps_partial_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'p.jsonl'
            path.write_bytes(b'{"stage":"a","node":"layer1","state":"started"}\nnot json\n'
                             b'{"stage":"b"}\n{"stage":"c"')        # dong cuoi chua ghi xong
            got, t = [], progress.Timeline()
            offset = _drain_progress(path, lambda s, m: got.append(s), 0, t)
            self.assertEqual(got, ['a', 'b'])
            with path.open('ab') as f:
                f.write(b',"state":"completed"}\n')
            _drain_progress(path, lambda s, m: got.append(s), offset, t)
            self.assertEqual(got, ['a', 'b', 'c'])
            self.assertEqual([e['stage'] for e in t.events], ['a', 'b', 'c'])
            self.assertEqual(t.events[2]['state'], 'completed')

    def test_drain_callback_error_does_not_stop(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'p.jsonl'
            path.write_text('{"stage":"a"}\n{"stage":"b"}\n', encoding='utf-8')
            t = progress.Timeline()
            _drain_progress(path, lambda s, m: 1 / 0, 0, t)
            self.assertEqual(len(t.events), 2)

    def test_drain_missing_file(self):
        self.assertEqual(_drain_progress('/khong/co.jsonl', None, 7), 7)

    def test_running_node(self):
        t = progress.Timeline()
        self.assertEqual(_running_node(t), 'receive')
        t.mark('a', node='layer1', state='started')
        t.mark('a', node='layer1', step='model', state='started')
        self.assertEqual(_running_node(t), 'layer1')
        t.mark('b', node='layer1', state='completed')
        t.mark('c', node='layer2', state='started')
        self.assertEqual(_running_node(t), 'layer2')


class PipelineTimelineTests(unittest.TestCase):
    def test_timeout_marks_running_node_failed(self):
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / 'x.apk'
            apk.write_bytes(b'PK')
            r = run_apk_analysis(apk, timeout=0.001)
        self.assertEqual(r['analysis_status'], 'timeout')
        self.assertTrue(r['timeline'])
        self.assertEqual(r['timeline'][-1]['state'], 'failed')
        self.assertEqual(r['timeline'][-1]['stage'], 'worker_timeout')

    def test_oversize_rejected_has_timeline(self):
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / 'x.apk'
            apk.write_bytes(b'PK')
            real_stat = Path.stat
            class Big:
                st_size = 600 * 1024 * 1024
            with patch.object(Path, 'stat', lambda self, *a, **k: Big() if self.name == 'x.apk' else real_stat(self, *a, **k)):
                r = run_apk_analysis(apk, timeout=5)
        self.assertEqual(r['http_status'], 413)
        self.assertEqual(r['timeline'][-1]['stage'], 'rejected_size')

    def test_parent_env_progress_file_is_not_inherited(self):
        # Bien moi truong cua tien trinh cha khong duoc lam worker ghi vao file la.
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / 'x.apk'
            apk.write_bytes(b'PK')
            stray = Path(d) / 'stray.jsonl'
            with patch.dict(os.environ, {progress.PROGRESS_ENV: str(stray)}):
                run_apk_analysis(apk, timeout=20)
            self.assertFalse(stray.exists() and stray.read_text())


class WebProgressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.boot = tempfile.TemporaryDirectory()
        cls.environment = patch.dict(os.environ, {'SCAN_FOLDER': cls.boot.name, 'MOBSF_API_KEY': '',
                                                       # .env tren may co the bat Tang 4; load_dotenv khong ghi de bien da co
                                                       'ANDROWALL_LAYER4_ENABLED': ''})
        cls.environment.start()
        import web.app as webapp
        cls.webapp = webapp

    @classmethod
    def tearDownClass(cls):
        cls.environment.stop()
        cls.boot.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.webapp.app.config.update(SCAN_FOLDER=self.temp.name, TESTING=True, APK_ANALYSIS_TIMEOUT=5)
        # Cac test gui cung mot APK gia: tat bo nho ket qua de moi lan deu chay pipeline (da gia lap).
        from web.scan_cache import ScanCache
        patcher = patch.object(self.webapp, 'scan_cache', ScanCache(max_items=0))
        patcher.start(); self.addCleanup(patcher.stop)
        for name in ('apk', 'csv', 'uploads', 'other'):
            (Path(self.temp.name) / name).mkdir()
        self.client = self.webapp.app.test_client()
        self.webapp.live_scans.clear()

    def test_cached_scan_still_marks_static_steps(self):
        from web.scan_cache import ScanCache
        nodes = ('preflight', 'layer1', 'layer2', 'layer3')
        old = progress.Timeline()
        for node in nodes:
            old.mark(node + '_started', 'bắt đầu', node, None, 'started')
            old.mark(node + '_x', 'bước con', node, 'model', 'completed')
            old.mark(node + '_completed', 'xong', node, None, 'skipped' if node == 'layer2' else 'completed', n=1)
        layer = {'finding_count': 0, 'status': 'completed'}
        cache = ScanCache(max_items=1)
        cache.get = lambda sha: {'success': True, 'timeline': old.export(), 'deep': {'layer2': layer, 'layer3': layer}}
        with patch.object(self.webapp, 'scan_cache', cache), \
             patch.object(self.webapp, 'attach_tang5', return_value=T5), \
             patch.object(self.webapp, 'analyze_apk_pipeline') as pipeline, \
             patch.object(self.webapp.layer4_jobs, 'submit', return_value=None):
            r = self.client.post('/scan/apk', data={'file': (io.BytesIO(b'PK'), 'a.apk')})
        pipeline.assert_not_called()
        self.assertEqual(r.status_code, 200, r.get_json())
        events = [e for e in r.get_json()['ai_result']['timeline'] if e['node'] in nodes]
        self.assertEqual([(e['node'], e['state']) for e in events],
                         [(n, 'skipped' if n == 'layer2' else 'completed') for n in nodes])
        self.assertTrue(all('lần quét trước' in e['message'] and e['data'] == {'n': 1} for e in events))

    def test_file_manager_cannot_reach_layer4_jobs(self):
        store = os.path.join(self.temp.name, 'layer4_jobs')
        for d in ('layer4_jobs', 'apk', 'csv', 'other'):
            os.makedirs(os.path.join(self.temp.name, d), exist_ok=True)
        job = os.path.join(store, 'job123.json')
        with open(job, 'w') as f:
            f.write('{}')
        self.assertNotIn('job123', self.client.get('/file-manager').get_data(as_text=True))
        for path in ('layer4_jobs/job123.json', 'apk/../layer4_jobs/job123.json',
                     'apk/..%2Flayer4_jobs%2Fjob123.json', 'apk/..%5Clayer4_jobs%5Cjob123.json',
                     'apk/' + job.replace(os.sep, '/')):
            # Linux: duong dan tuyet doi tao '//' -> Werkzeug tra 308; di theo redirect van phai bi chan.
            self.assertIn(self.client.delete('/file-manager/delete/' + path, follow_redirects=True).status_code,
                          (400, 404), path)
            self.assertIn(self.client.get('/file-manager/scan/' + path, follow_redirects=True).status_code,
                          (400, 404), path)
        self.assertTrue(os.path.isfile(job))

    def fake_ok(self, path, filename, timeout, progress, timeline):
        timeline.mark('layer1_completed', 'xong', 'layer1', None, 'completed', label='Benign')
        layer = {'status': 'completed', 'finding_count': 0, 'findings': []}
        return {'success': True, 'type': 'apk', 'filename': filename, 'analysis_status': 'completed',
                'analysis_incomplete': False, 'deep': {'layer2': layer, 'layer3': layer},
                'timeline': timeline.export()}

    def post(self, scan_id='scan-abcdef12', body=b'PK bytes'):
        data = {'file': (io.BytesIO(body), 'sample.apk')}
        if scan_id is not None:
            data['scan_id'] = scan_id
        return self.client.post('/scan/apk', data=data)

    def test_layer4_disabled_by_default_nothing_submitted(self):
        self.assertEqual(self.webapp.LAYER4_STATE, 'disabled')
        with patch('web.app.analyze_apk_pipeline', side_effect=self.fake_ok), \
             patch('web.app.attach_tang5', return_value=T5), \
             patch.object(self.webapp.layer4_jobs, 'run') as run:
            r = self.post()
        body = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(body['layer4_task_id'])
        self.assertEqual(body['layer4']['state'], 'disabled')
        self.assertIn('chưa đưa vào sử dụng', body['layer4']['message'])
        run.assert_not_called()
        l4 = [e for e in body['ai_result']['timeline'] if e['node'] == 'layer4']
        self.assertEqual(l4[-1]['state'], 'skipped')

    def test_layer5_chi_xong_khi_khong_con_cho_tang4(self):
        for job, last in ((None, ('layer5_completed', 'completed')), ('job1', ('layer5_preliminary', 'started'))):
            with patch('web.app.analyze_apk_pipeline', side_effect=self.fake_ok), \
                 patch('web.app.attach_tang5', return_value=T5), \
                 patch.object(self.webapp.layer4_jobs, 'submit', return_value=job):
                events = self.post().get_json()['ai_result']['timeline']
            node = [e for e in events if e['node'] == 'layer5' and not e.get('step')]
            self.assertEqual([(e['stage'], e['state']) for e in node], [last])
            report = [e for e in events if e['node'] == 'report'][-1]
            self.assertEqual(report['state'], 'started' if job else 'completed')

    def test_progress_endpoint(self):
        with patch('web.app.analyze_apk_pipeline', side_effect=self.fake_ok), \
             patch('web.app.attach_tang5', return_value=T5):
            self.post('scan-abcdef12')
        r = self.client.get('/api/scan-progress/scan-abcdef12')
        d = r.get_json()
        self.assertTrue(d['done'])
        nodes = [e['node'] for e in d['events']]
        for node in ('file', 'receive', 'layer1', 'layer5', 'layer4', 'report'):
            self.assertIn(node, nodes)
        part = self.client.get('/api/scan-progress/scan-abcdef12?since=2').get_json()
        self.assertEqual(part['events'][0]['seq'], 2)
        self.assertEqual(self.client.get('/api/scan-progress/scan-abcdef12?since=abc').get_json()['next'], d['next'])
        self.assertEqual(self.client.get('/api/scan-progress/khongco-12345').status_code, 404)
        self.assertEqual(self.client.get('/api/scan-progress/..%2F..').status_code, 404)

    def test_bad_or_duplicate_scan_id_not_registered(self):
        with patch('web.app.analyze_apk_pipeline', side_effect=self.fake_ok), \
             patch('web.app.attach_tang5', return_value=T5):
            self.assertEqual(self.post('<script>').status_code, 200)
            self.assertEqual(self.post(None).status_code, 200)
            self.post('scan-dup-0001')
            first = self.webapp.live_scans['scan-dup-0001']['timeline']
            self.post('scan-dup-0001')
        self.assertEqual(list(self.webapp.live_scans), ['scan-dup-0001'])
        self.assertIs(self.webapp.live_scans['scan-dup-0001']['timeline'], first)

    def test_live_scans_bounded(self):
        with patch('web.app.analyze_apk_pipeline', side_effect=self.fake_ok), \
             patch('web.app.attach_tang5', return_value=T5):
            for i in range(self.webapp.MAX_LIVE_SCANS + 4):
                self.post(f'scan-bound-{i:04d}')
        self.assertEqual(len(self.webapp.live_scans), self.webapp.MAX_LIVE_SCANS)
        self.assertNotIn('scan-bound-0000', self.webapp.live_scans)

    def test_failed_worker_still_returns_timeline(self):
        def fail(path, filename, timeout, progress, timeline):
            r = failed_result('timeout', filename, 'timeout', 504)
            r['timeline'] = timeline.export()
            return r
        with patch('web.app.analyze_apk_pipeline', side_effect=fail):
            r = self.post('scan-fail-0001')
        self.assertEqual(r.status_code, 504)
        tl = r.get_json()['ai_result']['timeline']
        self.assertEqual(tl[-1]['stage'], 'report_failed')
        self.assertTrue(self.webapp.live_scans['scan-fail-0001']['done'])

    def test_crash_marks_done(self):
        with patch('web.app.analyze_apk_pipeline', side_effect=RuntimeError('x')):
            r = self.post('scan-crash-001')
        self.assertEqual(r.status_code, 500)
        self.assertTrue(self.webapp.live_scans['scan-crash-001']['done'])
        self.assertEqual(self.webapp.live_scans['scan-crash-001']['timeline'].events[-1]['state'], 'failed')

    def test_concurrent_reads_while_writing(self):
        t = progress.Timeline()
        self.webapp._register_scan('scan-conc-0001', t)
        stop = threading.Event()
        def writer():
            while not stop.is_set() and len(t.events) < progress.MAX_EVENTS:
                t.mark('x', node='layer2', state='info')
        th = threading.Thread(target=writer); th.start()
        try:
            for _ in range(30):
                self.assertEqual(self.client.get('/api/scan-progress/scan-conc-0001').status_code, 200)
        finally:
            stop.set(); th.join()


if __name__ == '__main__':
    unittest.main()
