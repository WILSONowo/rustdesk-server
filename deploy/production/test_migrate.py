"""Offline regression tests. Run: python3 -B -m unittest -v test_migrate"""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import migrate as m


class SwitchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "users.db"
        self.file = self.root / "private.env"
        self.file.write_text("test-only\n")
        self.target = self.root / "override.json"
        self.plan = {
            "format": m.RELEASE, "old": {}, "config": {"driver": "systemd", "role": "hbbr",
            "service": "lab.service"}, "files": {str(self.file): m.digest(self.file)},
            "target": str(self.target), "overlay": "new\n"
        }

    def transaction(self):
        # Only the temporary tree is permitted. No subprocess or service runs.
        real_path = m.path

        def local(p, *, trusted=False, new=False):
            p = real_path(p, new=new)
            self.assertTrue(p.is_relative_to(self.root))
            return p

        for mocked in [patch.object(m, "path", local), patch.object(m, "BACKUPS", self.root / "backups"),
                       patch.object(m, "stage"), patch.object(m, "prepare", return_value=self.plan),
                       patch.object(m, "run", side_effect=AssertionError("external command"))]:
            mocked.start()
            self.addCleanup(mocked.stop)
        restart = patch.object(m, "restart")
        self.addCleanup(restart.stop)
        return restart.start()

    def receipt(self):
        root, = (self.root / "backups").glob("*/*")
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)
        return root

    def test_incompatible_image_refused_before_switch(self):
        plan = {"binary": str(self.file), "old": {"image": "local:fixture"},
                "config": {"sha256": m.digest(self.file), "role": "hbbs", "driver": "compose",
                           "installed": "/usr/local/bin/hbbs"}}
        with patch.object(m, "make_dir"), patch.object(m, "restart") as restart, \
                patch.object(m, "run", side_effect=m.Refused("failed")) as run:
            with self.assertRaisesRegex(m.Refused, "bin-static"):
                m.stage(plan)
            args = run.call_args.args
            self.assertIn("--network=none", args)
            self.assertIn("--read-only", args)
            self.assertEqual(args[-2:], ("local:fixture", "--version"))
            restart.assert_not_called()

    def test_wal_snapshot_with_uncommitted_change(self):
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE prefs(id INT)")
        db.execute("INSERT INTO prefs VALUES(1)")
        db.commit()
        db.execute("INSERT INTO prefs VALUES(2)")
        dest = self.root / "copy.db"
        m.snapshot(self.db, dest)
        snapshot = sqlite3.connect(dest)
        self.addCleanup(snapshot.close)
        self.assertEqual(snapshot.execute("SELECT * FROM prefs").fetchall(), [(1,)])

    def test_refuse_symlinks_and_aliases(self):
        link = self.root / "linked"
        link.symlink_to(self.file)
        for name in (link, "/var/lib/../etc", "relative", "/"):
            with self.assertRaises(m.Refused):
                m.path(name)
        with self.assertRaises(m.Refused):
            m.path(self.file, trusted=True)  # world-writable /tmp

    def test_atomic_write_refuses_to_clobber(self):
        with self.assertRaises(FileExistsError):
            m.write(self.file, b"overwritten")
        self.assertEqual(self.file.read_text(), "test-only\n")

    def test_never_copy_live_db_as_regular_file(self):
        self.db.touch()
        with self.assertRaises(m.Refused):
            m.inputs({"role": "api", "driver": "compose", "files": [], "preserve": [self.db]})

    def test_bad_database_prevents_service_change(self):
        restart = self.transaction()
        self.db.write_bytes(b"this is not a sqlite database")
        self.plan["config"]["databases"] = [str(self.db)]
        with self.assertRaises(sqlite3.DatabaseError):
            m.apply(self.plan)
        self.assertFalse(self.target.exists())
        restart.assert_not_called()

    def test_rollback_does_not_overwrite_recent_data(self):
        restart = self.transaction()
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE device(n INT)")
        db.commit()
        self.plan["config"]["databases"] = [str(self.db)]
        m.apply(self.plan)
        root = self.receipt()
        db.execute("INSERT INTO device VALUES(1)")
        db.commit()
        self.assertEqual((root / "receipt.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((root / "status").read_text().strip(), "active")
        m.rollback(root)
        self.assertFalse(self.target.exists())
        self.assertEqual(db.execute("SELECT n FROM device").fetchone(), (1,))
        self.assertEqual([c.args[1] for c in restart.call_args_list], [True, False])
        with self.assertRaises(m.Refused):
            m.rollback(root)

    def test_interrupt_and_failed_rollback_are_resumable(self):
        restart = self.transaction()
        restart.side_effect = [KeyboardInterrupt(), m.Refused("rollback interrupted"), None]
        with self.assertRaises(m.Refused):
            m.apply(self.plan)
        root = self.receipt()
        self.assertEqual((root / "status").read_text().strip(), "restoring")
        m.rollback(root)
        self.assertEqual((root / "status").read_text().strip(), "restored")

    def test_modified_override_preserved(self):
        self.transaction()
        m.apply(self.plan)
        self.target.write_text("manual-change")
        with self.assertRaises(m.Refused):
            m.rollback(self.receipt())
        self.assertEqual(self.target.read_text(), "manual-change")

    def test_config_drift_blocks_rollback(self):
        self.transaction()
        m.apply(self.plan)
        self.file.write_text("manual-change")
        with self.assertRaises(m.Refused):
            m.rollback(self.receipt())
        self.assertTrue(self.target.exists())


if __name__ == "__main__":
    unittest.main()
