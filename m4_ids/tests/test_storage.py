"""Unit tests for SQLite persistence (TC-VOL-01) in Module 4 Detection Engine."""

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from m4_ids.m4_ids_engine.detection_engine.auto_block.blocker import AutoBlocker
from m4_ids.m4_ids_engine.detection_engine.storage import IDSStateStore


def _default_stats():
    return {
        "total_requests": 0,
        "total_attacks": 0,
        "attacks_by_type": {
            "SQL_INJECTION": 0,
            "XSS": 0,
            "PATH_TRAVERSAL": 0,
            "BRUTE_FORCE": 0,
            "RATE_ANOMALY": 0,
        },
        "attacks_by_severity": {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
        },
    }


class TestSQLiteStorage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "ids_state.db")

    def test_init_creates_tables_and_wal_mode(self):
        store = IDSStateStore(self.db_path)
        self.addCleanup(store.close)
        self.assertTrue(os.path.isfile(self.db_path))
        self.assertIn(store.journal_mode, ("wal", "delete"))
        self.assertTrue(store.ping())

    def test_save_and_reload_alerts_preserves_order_and_cap(self):
        store = IDSStateStore(self.db_path)
        stats = _default_stats()
        for i in range(15):
            stats["total_requests"] += 1
            stats["total_attacks"] += 1
            alert = {
                "id": f"ALT-{i}",
                "timestamp": "2026-11-29T00:00:00Z",
                "client_ip": "198.51.100.10",
                "attack_type": "SQL_INJECTION",
                "rule_id": "CRS-942110",
                "rule_name": "SQLi",
                "severity": "CRITICAL",
                "description": f"desc-{i}",
                "evidence": {"idx": i},
                "geo": {"country": "VN"},
                "blocked": True,
            }
            store.record_alert_and_stats(alert, stats, max_alerts=10)
        store.close()

        reopened = IDSStateStore(self.db_path)
        self.addCleanup(reopened.close)
        loaded = reopened.load_alerts(limit=50)
        self.assertEqual(len(loaded), 10)
        self.assertEqual(loaded[0]["id"], "ALT-14")
        self.assertEqual(loaded[-1]["id"], "ALT-5")

    def test_stats_persist_across_reopen(self):
        store = IDSStateStore(self.db_path)
        stats = _default_stats()
        stats["total_requests"] = 42
        stats["total_attacks"] = 3
        stats["attacks_by_type"]["XSS"] = 2
        stats["attacks_by_severity"]["HIGH"] = 3
        store.save_stats(stats)
        store.close()

        reopened = IDSStateStore(self.db_path)
        self.addCleanup(reopened.close)
        loaded = reopened.load_stats(_default_stats())
        self.assertEqual(loaded["total_requests"], 42)
        self.assertEqual(loaded["total_attacks"], 3)
        self.assertEqual(loaded["attacks_by_type"]["XSS"], 2)
        self.assertEqual(loaded["attacks_by_severity"]["HIGH"], 3)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_active_blocks_persist_with_ttl_and_permanent(self, mocked_post):
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        store1 = IDSStateStore(self.db_path)
        blocker1 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store1)
        self.assertTrue(blocker1.block_ip("198.51.100.20", "SQL_INJECTION", "CRITICAL", "CRS-942110", "sqli", {}, duration_seconds=600))
        self.assertTrue(blocker1.block_ip("198.51.100.21", "MANUAL", "HIGH", "MAN-1", "perm", {}, duration_seconds=0))
        ttl_expires_at = blocker1.active_blocks["198.51.100.20"].expires_at
        store1.close()

        store2 = IDSStateStore(self.db_path)
        self.addCleanup(store2.close)
        blocker2 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store2)
        self.assertTrue(blocker2.is_blocked("198.51.100.20"))
        self.assertTrue(blocker2.is_blocked("198.51.100.21"))
        self.assertAlmostEqual(blocker2.active_blocks["198.51.100.20"].expires_at, ttl_expires_at, places=3)
        self.assertEqual(blocker2.active_blocks["198.51.100.21"].to_dict()["expires_at"], "NEVER")
        self.assertEqual(len(blocker2.block_history), 2)

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.delete")
    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_unblock_removes_from_db_and_reopen(self, mocked_post, mocked_delete):
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        mocked_delete.return_value = SimpleNamespace(status_code=200, text="ok")
        store1 = IDSStateStore(self.db_path)
        blocker1 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store1)
        self.assertTrue(blocker1.block_ip("198.51.100.30", "XSS", "HIGH", "CRS-941100", "xss", {}))
        self.assertTrue(blocker1.unblock_ip("198.51.100.30"))
        store1.close()

        store2 = IDSStateStore(self.db_path)
        self.addCleanup(store2.close)
        blocker2 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store2)
        self.assertFalse(blocker2.is_blocked("198.51.100.30"))
        self.assertEqual(blocker2.get_active_blacklist(), [])

    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.delete")
    @patch("m4_ids.m4_ids_engine.detection_engine.auto_block.blocker.requests.post")
    def test_expired_blocks_cleaned_on_reload(self, mocked_post, mocked_delete):
        mocked_post.return_value = SimpleNamespace(status_code=200, text="ok")
        mocked_delete.return_value = SimpleNamespace(status_code=200, text="ok")
        store1 = IDSStateStore(self.db_path)
        blocker1 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store1)
        self.assertTrue(blocker1.block_ip("198.51.100.40", "XSS", "HIGH", "CRS-941100", "xss", {}, duration_seconds=5))
        # Simulate downtime expiry directly in DB
        store1._conn.execute("UPDATE active_blocks SET expires_at = 1.0 WHERE ip = ?", ("198.51.100.40",))
        store1._conn.commit()
        store1.close()

        store2 = IDSStateStore(self.db_path)
        self.addCleanup(store2.close)
        blocker2 = AutoBlocker("http://m1.test/api/v1/blacklist", "k", store=store2)
        expired = blocker2.cleanup_expired()
        self.assertEqual(expired, ["198.51.100.40"])
        mocked_delete.assert_called_once()
        self.assertEqual(store2.load_active_blocks(), [])

    def test_concurrent_writes_thread_safe(self):
        store = IDSStateStore(self.db_path)
        self.addCleanup(store.close)
        errors = []

        def worker(tid):
            try:
                for j in range(10):
                    alert = {
                        "id": f"ALT-{tid}-{j}",
                        "timestamp": "2026-11-29T00:00:00Z",
                        "client_ip": "198.51.100.50",
                        "attack_type": "XSS",
                        "rule_id": "CRS-941100",
                        "rule_name": "XSS",
                        "severity": "HIGH",
                        "description": "concurrent",
                        "evidence": {},
                        "geo": {},
                        "blocked": False,
                    }
                    store.record_alert_and_stats(alert, _default_stats(), max_alerts=500)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(store.load_alerts(limit=100)), 40)

    def test_health_ping_ok_and_error_on_closed_db(self):
        store = IDSStateStore(self.db_path)
        self.assertTrue(store.ping())
        store.close()
        self.assertFalse(store.ping())


if __name__ == "__main__":
    unittest.main()
