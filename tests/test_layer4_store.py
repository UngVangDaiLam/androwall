r"""Trang thai Tang 4 con nguyen khi Flask khoi dong lai (JSON trong SCAN_FOLDER/layer4_jobs).

Chay: .\venv\Scripts\python.exe -m unittest tests.test_layer4_store
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_layer4_preliminary import BAD, CLEAN, Base, launched, sources, static_result  # noqa: E402
from web import layer4_jobs as lj  # noqa: E402


class StoreTests(Base):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "layer4_jobs"

    def boot(self, command='["connector"]'):
        """Mot lan khoi dong Flask: bo nho trong, chi con thu muc luu."""
        self.statuses = {}
        with mock.patch("web.layer4_jobs.threading.Thread"):
            return lj.Layer4Jobs(command, self.statuses, environ={}, store_dir=str(self.dir))

    def submit(self, jobs, layer1=CLEAN):
        result = static_result(layer1)
        return jobs.submit(self.path, self.sha, lj.rearbitrate_callback(result), result)

    def run_job(self, jobs, report):
        done = subprocess.CompletedProcess([], 0, json.dumps(report), "")
        with mock.patch.object(lj.subprocess, "run", return_value=done), \
                mock.patch.object(jobs.pending, "task_done", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                jobs.work()

    def test_final_state_survives_a_restart(self):
        jobs = self.boot()
        tid = self.submit(jobs)
        self.run_job(jobs, self.report(launch=dict(launched("STARTED"), execution="confirmed"), coverage="full",
                                       sources=sources(), frida={"state": "READY"}))
        before = self.statuses[tid]
        self.assertEqual((before["status"], before["verdict_stage"]), ("completed", "final"))
        self.boot()
        self.assertEqual(self.statuses[tid], json.loads(json.dumps(before)))
        self.assertFalse([p for p in self.dir.iterdir() if p.suffix != ".json"])      # khong sot tep tam

    def test_interrupted_job_ends_with_a_reason_and_is_not_rerun(self):
        for running, execution in ((False, "not_attempted"), (True, "unknown")):
            jobs = self.boot()
            tid = self.submit(jobs, BAD)
            if running:
                with mock.patch.object(jobs, "run", side_effect=KeyboardInterrupt):    # web chet giua luot chay
                    with self.assertRaises(KeyboardInterrupt):
                        jobs.work()
            before = self.statuses[tid]
            again = self.boot()
            st = self.statuses[tid]
            self.assertEqual((st["status"], st["verdict_stage"], st["revision"], st["job_id"]), ("error", "final", 2, tid))
            self.assertEqual((st["dynamic"]["reason"], st["dynamic"]["execution"], st["dynamic"]["coverage"]),
                             ("WEB_RESTARTED", execution, "none"))
            self.assertIn("khởi động lại", st["message"])
            self.assertEqual(st["tang5"]["label"], before["tang5"]["label"])           # ket luan tinh giu nguyen
            self.assertEqual(st["arbiter"]["level"], before["arbiter"]["level"])
            self.assertFalse(st["arbiter"]["layer4_included"])
            self.assertTrue(again.pending.empty())

    def test_broken_and_foreign_files_are_ignored(self):
        tid = self.submit(self.boot())
        for name, text in (("0" * 8 + "-0000-4000-8000-" + "0" * 12 + ".json", "{hong"),
                           ("1" * 8 + "-0000-4000-8000-" + "0" * 12 + ".json", "[]"), ("ghi_chu.json", "{}")):
            (self.dir / name).write_text(text, encoding="utf-8")
        self.boot()
        self.assertEqual(list(self.statuses), [tid])

    def test_unwritable_store_does_not_break_the_job(self):
        self.dir.write_text("khong phai thu muc")
        jobs = self.boot()
        tid = self.submit(jobs)
        self.assertEqual(self.statuses[tid]["status"], "queued")

    def test_numpy_values_and_bad_objects(self):
        jobs = self.boot()
        tid = "2" * 8 + "-0000-4000-8000-" + "0" * 12
        jobs.publish(tid, {"status": "completed", "verdict_stage": "final", "a": np.float32(0.5), "b": np.bool_(True),
                           "c": np.array([1, 2]), "d": object()})
        self.boot()
        self.assertEqual([self.statuses[tid][k] for k in "abc"], [0.5, True, [1, 2]])

    def test_only_the_newest_files_are_kept(self):
        with mock.patch.object(lj, "MAX_STORED_JOBS", 3):
            jobs = self.boot()
            ids = []
            for i in range(5):
                tid = "%08d-0000-4000-8000-%012d" % (i, i)
                jobs.publish(tid, {"status": "completed", "verdict_stage": "final"})
                if (self.dir / (tid + ".json")).exists():
                    os.utime(self.dir / (tid + ".json"), (1000 + i, 1000 + i))
                ids.append(tid)
            self.assertEqual(sorted(p.stem for p in self.dir.glob("*.json")), ids[-3:])

    def test_without_store_nothing_is_written(self):
        self.submit(self.jobs())
        self.assertFalse(self.dir.exists())

    def test_disabled_layer4_still_shows_old_results(self):
        tid = self.submit(self.boot())
        self.boot(None)
        self.assertIn(tid, self.statuses)

    def test_app_uses_the_scan_folder(self):
        src = (ROOT / "web" / "app.py").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"Layer4Jobs\([^)]*store_dir=LAYER4_STORE\)", src)), 2)
        self.assertLess(src.index("LAYER4_STORE ="), src.index("Layer4Jobs(_layer4_command"))


if __name__ == "__main__":
    unittest.main()
