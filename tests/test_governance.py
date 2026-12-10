import os
import sqlite3
import unittest

from helpers import Env
from pipedex import definitions as D, dbadmin, governance as G, scanner, sources
from pipedex.errors import AuditError, Forbidden, ValidationError
from pipedex.store import Store

SECRET = "s3cr3t-Pa55word-value"


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.s, self.a = self.e.store, self.e.admin

    def tearDown(self):
        self.e.close()

    def test_ac17_roles(self):                                                        # AC 17
        G.add_user(self.s, self.a, "mgr", "manager")
        G.add_user(self.s, self.a, "rev", "reviewer")
        G.add_user(self.s, self.a, "viewer", "user")
        mgr, rev, usr = (self.s.actor(x) for x in ("mgr", "rev", "viewer"))
        # User: read-only, every edit refused and logged
        with self.assertRaises(Forbidden):
            D.update_definition(self.s, usr, "PII.CONTACT.EMAIL", {"owner": "x"})
        denied = self.s.val("SELECT count(*) FROM audit_entry WHERE result='denied' AND actor=?", (usr.principal,), 0)
        self.assertEqual(denied, 1)
        # Reviewer edits but cannot add users
        D.update_definition(self.s, rev, "PII.CONTACT.EMAIL", {"owner": "r"})
        with self.assertRaises(Forbidden):
            G.add_user(self.s, rev, "x", "user")
        # Manager adds a reviewer but not an admin
        G.add_user(self.s, mgr, "rev2", "reviewer")
        with self.assertRaises(Forbidden):
            G.add_user(self.s, mgr, "evil", "admin")
        # only Admin registers sources
        with self.assertRaises(Forbidden):
            sources.register_source(self.s, mgr, "x", "sqlite", {"path": self.e.app_db})
        # last admin cannot be demoted
        with self.assertRaises(Forbidden):
            G.set_role(self.s, self.a, "admin", "manager")

    def test_ac18_audit_is_append_only_and_verifiable(self):                          # AC 18
        rev_actor = self.a
        D.update_definition(self.s, rev_actor, "PII.CONTACT.EMAIL",
                            {"retention": {"duration": "4y", "start_event": "contract end"}}, reason="policy change")
        row = dict(self.s.one("SELECT * FROM audit_entry WHERE action='definition.update' ORDER BY id DESC LIMIT 1"))
        for k in ("actor", "role", "origin", "time", "before", "after", "reason"):
            self.assertTrue(row[k], k)
        self.assertIn("3y", row["before"])
        self.assertIn("4y", row["after"])
        with self.assertRaises(sqlite3.DatabaseError):
            self.s.q("UPDATE audit_entry SET reason='x' WHERE id=?", (row["id"],))
        with self.assertRaises(sqlite3.DatabaseError):
            self.s.q("DELETE FROM audit_entry WHERE id=?", (row["id"],))
        self.assertEqual(self.s.verify_audit(), [])
        # tamper directly in the database (drop the guard first, as an attacker with DB access would)
        self.s.q("DROP TRIGGER audit_no_update")
        self.s.q("UPDATE audit_entry SET after='{\"duration\":\"1d\"}' WHERE id=?", (row["id"],))
        self.assertTrue(any("modified" in p for p in self.s.verify_audit()))

    def test_ac18_audit_failure_rolls_back_the_change(self):
        self.s.fail_audit = True
        with self.assertRaises(AuditError):
            D.update_definition(self.s, self.a, "PII.CONTACT.EMAIL", {"owner": "changed"})
        self.s.fail_audit = False
        self.assertNotEqual(D.get_definition(self.s, "PII.CONTACT.EMAIL")["owner"], "changed")

    def test_audit_read_is_audited_and_restricted(self):
        G.add_user(self.s, self.a, "rev", "reviewer")
        with self.assertRaises(Forbidden):
            G.audit_query(self.s, self.s.actor("rev"))
        n = self.s.val("SELECT count(*) FROM audit_entry", default=0)
        G.audit_query(self.s, self.a, limit=5)
        self.assertEqual(self.s.val("SELECT count(*) FROM audit_entry", default=0), n + 1)

    def test_ac30_pseudonymize_keeps_chain_valid(self):                               # AC 30
        uid = G.add_user(self.s, self.a, "jane", "reviewer", "Jane Roe", "jane@corp.example")
        D.update_definition(self.s, self.s.actor("jane"), "PII.CONTACT.EMAIL", {"owner": "jane-team"})
        pseudo = G.pseudonymize_user(self.s, self.a, "jane", "erasure request #12")
        users = G.list_users(self.s)
        blob = str(users) + str(G.audit_query(self.s, self.a, limit=1000))
        self.assertNotIn("Jane Roe", blob)
        self.assertNotIn("jane@corp.example", blob)
        self.assertIn(pseudo, blob)
        self.assertEqual(self.s.verify_audit(), [])

    def test_ac19_ac20_secrets_never_reach_store_or_logs(self):                        # AC 19, 20
        os.environ["TEST_DB_PW"] = SECRET
        try:
            with self.assertRaises(ValidationError):
                sources.register_source(self.s, self.a, "bad", "sqlite", {"path": self.e.app_db, "password": SECRET})
            sources.register_source(self.s, self.a, "app", "sqlite", {"path": self.e.app_db},
                                    auth={"method": "id_pw", "ref": "env:TEST_DB_PW"})
            rep = scanner.run_scan(self.s, self.a)
            self.assertEqual(rep["exit_code"], 0)
            self.s.conn.execute("PRAGMA wal_checkpoint(FULL)")
        finally:
            del os.environ["TEST_DB_PW"]
        for suffix in ("", "-wal"):
            p = os.path.join(self.e.dir, "meta.db" + suffix)
            if os.path.exists(p):
                self.assertNotIn(SECRET.encode(), open(p, "rb").read())
        self.assertNotIn(SECRET, str(rep))
        # rotating the secret needs no restart: the reference is resolved at every run
        os.environ["TEST_DB_PW"] = "rotated-value-1"
        try:
            self.assertEqual(scanner.run_scan(self.s, self.a)["exit_code"], 0)
        finally:
            del os.environ["TEST_DB_PW"]
        self.assertEqual(scanner.run_scan(self.s, self.a)["exit_code"], scanner.EXIT_FAILED)    # env var gone => auth failed

    def test_run_audit_records_snapshot_and_versions(self):                           # AC 19
        self.e.add_source()
        scanner.run_scan(self.s, self.a)
        e = self.s.one("SELECT * FROM audit_entry WHERE action='run.start'")
        self.assertIn("snapshot_id", e["after"])
        self.assertIn("pipedex_version", e["after"])
        self.assertIn("PII.CONTACT.EMAIL", e["after"])
        self.assertEqual(e["kind"], "auto")

    def test_ac15_export_import_keeps_manual_layers_and_audit(self):                  # AC 15 (sqlite<->sqlite)
        self.e.add_source()
        scanner.run_scan(self.s, self.a)
        from pipedex import inventory as I
        aid = I.resolve_asset(self.s, "main/users", "app")["id"]
        I.set_overlay(self.s, self.a, aid, "owner", "team-x", "steward")
        doc = dbadmin.export_store(self.s, self.a)
        other = Store(os.path.join(self.e.dir, "other.db"))
        other.bootstrap()
        counts = dbadmin.import_store(other, other.actor("admin"), doc)
        self.assertGreater(counts["asset"], 0)
        self.assertEqual(I.show_asset(other, aid)["owner"]["value"], "team-x")
        self.assertEqual(other.verify_audit(), [])
        other.close()

    def test_backup_uses_backup_api(self):
        dest = os.path.join(self.e.dir, "bk.db")
        dbadmin.backup(self.s, self.a, dest)
        c = sqlite3.connect(dest)
        self.assertGreater(c.execute("SELECT count(*) FROM data_definition").fetchone()[0], 0)
        c.close()

    def test_migrate_is_repeatable(self):
        self.assertEqual(self.s.migrate(), [])


if __name__ == "__main__":
    unittest.main()
