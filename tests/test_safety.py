import hashlib
import os
import re
import sqlite3
import unittest

from helpers import Env
from pipedex import scanner, sources
from pipedex.connectors import sqlite as sq
from pipedex.connectors.guard import SQLGuard
from pipedex.errors import ReadOnlyViolation, ValidationError


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


class SafetyTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.s, self.a = self.e.store, self.e.admin

    def tearDown(self):
        self.e.close()

    def test_guard_allowlist(self):                                                  # AC 36
        for bad in ("INSERT INTO t VALUES(1)", "DROP TABLE users", "UPDATE users SET x=1",
                    "SELECT 1; DROP TABLE users", "PRAGMA journal_mode=DELETE", "ATTACH 'x' AS y",
                    "CREATE TABLE z(a)", "DELETE FROM users", "VACUUM", "WITH x AS (SELECT 1) DELETE FROM users"):
            with self.assertRaises(ReadOnlyViolation, msg=bad):
                SQLGuard.check(bad)
        SQLGuard.check("SELECT 1")
        SQLGuard.check("PRAGMA table_info(users)")
        SQLGuard.check("SELECT a FROM t WHERE rowid IN (?,?) LIMIT 2", "content")
        SQLGuard.check("SELECT 'DROP TABLE x' AS s")        # literal text is not an operation

    def test_unbounded_content_query_never_sent(self):                               # AC 40
        with self.assertRaises(ReadOnlyViolation):
            SQLGuard.check("SELECT email FROM users", "content")

    def test_scan_issues_only_allowlisted_bounded_reads_and_changes_nothing(self):    # AC 36, 40
        self.e.add_source()
        sent = []
        orig = sq.SqliteConnector._exec

        def rec(self_, sql, params=(), kind="metadata"):
            sent.append((kind, sql))
            return orig(self_, sql, params, kind)
        sq.SqliteConnector._exec = rec
        before = digest(self.e.app_db)
        try:
            scanner.run_scan(self.s, self.a)
        finally:
            sq.SqliteConnector._exec = orig
        self.assertTrue(sent)
        for kind, sql in sent:
            self.assertRegex(sql.strip(), r"^(SELECT|WITH|PRAGMA)\b", sql)
            self.assertNotRegex(sql, r"(?i)\b(insert|update|delete|drop|alter|create)\b")
            if kind == "content":
                self.assertRegex(sql, r"(?i)\blimit\b")
        self.assertEqual(before, digest(self.e.app_db))                              # byte-identical

    def test_injected_write_is_rejected_before_sending(self):
        conn = sources.build_connector(self.e.store.one("SELECT 1") and self._src())
        with self.assertRaises(ReadOnlyViolation):
            conn._exec("DROP TABLE users")
        self.assertEqual(conn.log, [])                                               # nothing was sent
        conn.close()
        c = sqlite3.connect(self.e.app_db)
        self.assertEqual(c.execute("SELECT count(*) FROM users").fetchone()[0], 300)
        c.close()

    def _src(self):
        self.e.add_source()
        return self.s.one("SELECT * FROM source WHERE name='app'")

    def test_write_capable_identity_gets_a_warning(self):
        self.e.add_source()
        res = sources.test_source(self.s, "app")
        self.assertTrue(res["ok"])
        self.assertTrue(res["warnings"])                                             # file is writable by this OS user

    def test_ac40_sample_is_bounded_by_the_cap(self):                                # AC 40
        c = sqlite3.connect(self.e.app_db)
        c.execute("CREATE TABLE big(id INTEGER PRIMARY KEY, v TEXT)")
        c.executemany("INSERT INTO big VALUES(?,?)", ((i, f"v{i}") for i in range(30000)))
        c.commit(); c.close()
        sources.register_source(self.s, self.a, "app", "sqlite", {"path": self.e.app_db},
                                sampling={"sample_size": 200, "max_rows_read": 300})
        conn = sources.build_connector(self.s.one("SELECT * FROM source WHERE name='app'"))
        res = conn.sample("main/big", ["v"], 200, 42, 300)
        self.assertLessEqual(res.rows_read, 300)
        self.assertEqual(len(res.rows), 200)
        self.assertEqual(res.method, "rowid_random")
        self.assertEqual(len({r["v"] for r in res.rows}), 200)
        # deterministic per seed, different across seeds
        again = conn.sample("main/big", ["v"], 200, 42, 300)
        other = conn.sample("main/big", ["v"], 200, 43, 300)
        self.assertEqual([r["v"] for r in res.rows], [r["v"] for r in again.rows])
        self.assertNotEqual([r["v"] for r in res.rows], [r["v"] for r in other.rows])
        conn.close()

    def test_no_setting_enables_a_full_scan(self):
        with self.assertRaises(ValidationError):
            sources.register_source(self.s, self.a, "x", "sqlite", {"path": self.e.app_db}, sampling={"full_scan": True})

    def test_views_are_sampled_with_limit_and_say_so(self):
        self.e.add_source()
        conn = sources.build_connector(self.s.one("SELECT * FROM source WHERE name='app'"))
        res = conn.sample("main/v_sales", ["email"], 50, 1, 500)
        self.assertEqual(res.method, "limit_head")
        self.assertLessEqual(len(res.rows), 50)
        conn.close()

    def test_secret_reference_forms(self):
        from pipedex.errors import AuthError
        with self.assertRaises(AuthError):
            sources.resolve_secret({"method": "id_pw", "ref": "plaintext-password"})
        with self.assertRaises(AuthError):
            sources.resolve_secret({"method": "iam", "ref": "role"})


if __name__ == "__main__":
    unittest.main()
