"""Offline boundary tests. Signature and EICAR integration runs in scanner-health."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scanner import worker

class Receipt(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name) / "db"
        self.root.mkdir()
        self.now = 1800000000
        for part in worker.OFFICIAL_DATABASES:
            self.put(part)
            (self.root / (part+"-101.cvd.sign")).write_bytes(b"test")
    def put(self, part="daily", age=10, rev=101):
        line = f"ClamAV-VDB:fixture:{rev}:1:1:dummy:dummy:dummy:{self.now-age}"
        (self.root / (part+".cvd")).write_bytes(line.encode().ljust(512))

    def test_boundary_and_revision(self):
        with patch.object(worker.time,"time",return_value=self.now):
            for age in [-1,172800,172801]:
                self.put(age=age)
                with self.assertRaises(worker.WorkerError):
                    worker.confirmed_daily_time(self.root,"101")
            self.put(age=172799)
            self.assertEqual(worker.confirmed_daily_time(self.root,"101"),self.now-172799)
            with self.assertRaises(worker.WorkerError):
                worker.confirmed_daily_time(self.root,"102")
            (self.root/"daily.cld").touch()
            with self.assertRaises(worker.WorkerError):
                worker.confirmed_daily_time(self.root,"101")

    def test_truncated_header(self):
        f=self.root/"daily.cvd"
        f.write_bytes(f.read_bytes().strip())
        self.assertIsNone(worker._daily_signature_header(f))

    def test_recovery_reverifies_and_never_downgrades(self):
        @contextmanager
        def gate(folder):
            calls.append(folder)
            if folder == self.root:
                raise worker.WorkerError("synthetic","CLAMAV_DATABASE_MISSING")
            yield folder
        with patch.object(worker.time,"time",return_value=self.now), patch.object(worker,"verified_scan_database",side_effect=gate):
            calls=[]
            with patch.object(worker,"update_signatures",return_value=self.root):
                with worker.checked_refresh(self.root) as accepted:
                    self.assertNotEqual(accepted,self.root)
                self.assertEqual(len(calls),2)
            calls=[]
            def new_revision(folder):
                self.put(rev=102)
                return folder
            with patch.object(worker,"update_signatures",side_effect=new_revision):
                with self.assertRaises(worker.WorkerError), worker.checked_refresh(self.root):
                    self.fail("refuse older database")
                self.assertEqual(len(calls),1)

    def test_no_retry_after_entering_scan(self):
        from contextlib import nullcontext
        with patch.object(worker.time,"time",return_value=self.now), patch.object(worker,"update_signatures",return_value=self.root), patch.object(worker,"verified_scan_database",return_value=nullcontext(self.root)) as check:
            with self.assertRaises(worker.WorkerError),worker.checked_refresh(self.root):
                raise worker.WorkerError("scan failed","CLAMAV_DATABASE_MISSING")
            check.assert_called_once()

    def test_state_matches_database_without_changing_cooldown(self):
        import json
        folder=self.root.parent/".cvdupdate"
        folder.mkdir()
        path=folder/"state.json"
        state={"dbs":{part+".cvd":{"url":"https://database.clamav.net/"+part+".cvd", "local version":102,"retry after":self.now+5000,"last checked":91,"last modified":90} for part in worker.OFFICIAL_DATABASES}}
        path.write_text(json.dumps(state))
        worker.reconcile_cache(self.root, self.root.parent)
        fixed=json.loads(path.read_bytes())
        for record in fixed["dbs"].values():
            self.assertEqual(record["local version"],101)
            self.assertEqual(record["last modified"],0)
            self.assertEqual(record["retry after"],self.now+5000)
        state["dbs"]["daily.cvd"]["url"]="https://example.invalid/"
        path.write_text(json.dumps(state))
        with self.assertRaises(worker.WorkerError):
            worker.reconcile_cache(self.root, self.root.parent)
