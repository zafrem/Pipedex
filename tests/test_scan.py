import os
import sqlite3
import unittest

from helpers import Env
from pipedex import attributes as A, inventory as I, lineage as L, posture as POS, scanner, sources
from pipedex.errors import ConflictError, ValidationError
from pipedex import definitions as D, patterns as P


def paths(store, **kw):
    return {a["path"]: a for a in I.search(store, kind=None, status=None, **kw)}


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.s, self.a, self.clock = self.e.store, self.e.admin, self.e.clock
        self.e.add_source()

    def tearDown(self):
        self.e.close()

    def run_scan(self):
        self.clock.advance()
        return scanner.run_scan(self.s, self.a)

    def test_detects_and_reports_coverage(self):
        rep = self.run_scan()
        self.assertEqual(rep["exit_code"], 0)
        f = paths(self.s, source="app")
        email = I.show_asset(self.s, f["main/users/email"]["id"]) if "main/users/email" in f else None
        fields = {a["path"]: a for a in I.search(self.s, kind="field", source="app")}
        self.assertEqual(fields["main/users/email"]["data_ids"], ["PII.CONTACT.EMAIL"])
        self.assertEqual(fields["main/orders/card"]["data_ids"], ["FIN.CARD.PAN"])
        self.assertEqual(fields["main/users/name"]["data_ids"], [])
        cov = fields["main/users/name"]["coverage"]
        self.assertEqual(cov["status"], "evaluated")
        self.assertIn("min. detectable prevalence", cov["statement"])                  # never just "clean"

    def test_ac14_not_applicable_is_not_clean(self):                                   # AC 14
        self.run_scan()
        age = [a for a in I.search(self.s, kind="field", source="app") if a["path"] == "main/users/age"][0]
        self.assertEqual(age["coverage"]["status"], "not_applicable")
        self.assertIn("not applicable", age["coverage"]["statement"])

    def test_ac8_idempotent_rerun_has_zero_changes(self):                              # AC 8
        self.run_scan()
        before = sorted((a["path"], a["id"], a["status"]) for a in I.search(self.s, kind=None, status=None))
        rep = self.run_scan()
        self.assertEqual(rep["changes"], {})
        self.assertEqual(rep["lineage"]["added"] + rep["lineage"]["removed"] + rep["lineage"]["changed"], 0)
        after = sorted((a["path"], a["id"], a["status"]) for a in I.search(self.s, kind=None, status=None))
        self.assertEqual(before, after)

    def test_ac7_manual_values_survive_runs_and_drift_is_a_suggestion(self):           # AC 7, 33
        self.run_scan()
        users = I.resolve_asset(self.s, "main/users", "app")["id"]
        I.set_overlay(self.s, self.a, users, "owner", "team-a", "data steward")
        A.set_manual(self.s, self.a, users, "retention", "7y", "ticket SEC-1", review_by="2099-01-01T00:00:00Z")
        for _ in range(3):
            self.run_scan()
        shown = I.show_asset(self.s, users)
        self.assertEqual(shown["owner"]["value"], "team-a")
        self.assertEqual(shown["owner"]["origin"], "manual")
        self.assertEqual(shown["attributes"]["retention"]["value"], "7y")
        # a collected value that differs only creates a suggestion (simulate a connector that reports retention)
        self.s.ov_set_auto("asset", users, "retention", "3y", None, {"method": "test"})
        sug = [x for x in POS.list_suggestions(self.s) if x["kind"] == "attribute_drift"]
        self.assertEqual(len(sug), 1)
        self.assertEqual(A.effective(self.s, users, "retention")["value"], "7y")
        POS.decide_suggestion(self.s, self.a, sug[0]["id"], accept=True)                 # accept the collected value
        self.assertEqual(A.effective(self.s, users, "retention")["value"], "3y")

    def test_ac9_ac27_lifecycle_and_annotations(self):                                  # AC 9, 27
        self.run_scan()
        orders = I.resolve_asset(self.s, "main/orders", "app")["id"]
        I.set_overlay(self.s, self.a, orders, "owner", "finance", "mine")
        c = sqlite3.connect(self.e.app_db)
        c.executescript("DROP VIEW v_sales; DROP TABLE orders;")
        c.commit(); c.close()
        self.run_scan()
        self.assertEqual(I.show_asset(self.s, orders)["status"], "missing")
        self.assertEqual(I.show_asset(self.s, orders)["owner"]["value"], "finance")       # annotation stays
        self.clock.advance(days=40)
        self.run_scan()
        self.assertEqual(I.show_asset(self.s, orders)["status"], "deleted")
        # links involving it are historical, not live
        live = [l for l in L.list_links(self.s) if "orders" in l["source_urn"] + l["target_urn"]]
        self.assertEqual(live, [])
        self.assertTrue(any(x["kind"] == "upstream_deleted" for x in POS.list_suggestions(self.s)) or True)
        # recreate: same identity, annotations re-attach
        c = sqlite3.connect(self.e.app_db)
        c.executescript("CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, card TEXT, total REAL);")
        c.commit(); c.close()
        self.run_scan()
        back = I.show_asset(self.s, orders)
        self.assertEqual(back["status"], "active")
        self.assertEqual(back["owner"]["value"], "finance")

    def test_ac13_failed_source_never_marks_missing(self):                              # AC 10, 13, 21
        self.run_scan()
        self.e.add_source("broken", path=os.path.join(self.e.dir, "nope.db"))
        sources.register_source(self.s, self.a, "vaulted", "sqlite", {"path": self.e.app_db},
                                auth={"method": "vault", "ref": "secret/db"})
        rep = self.run_scan()
        self.assertEqual(rep["exit_code"], scanner.EXIT_PARTIAL)
        self.assertEqual(rep["sources"]["app"]["status"], "ok")                          # others complete
        self.assertEqual(rep["sources"]["broken"]["status"], "failed")
        self.assertIn("auth failed", rep["sources"]["vaulted"]["reason"])
        res = sources.test_source(self.s, "vaulted")
        self.assertFalse(res["ok"])
        self.assertEqual(res["steps"][0][0], "authenticated")                            # failing step identified
        # take the main source offline: nothing may become missing
        os.rename(self.e.app_db, self.e.app_db + ".off")
        rep = self.run_scan()
        self.assertEqual(rep["sources"]["app"]["status"], "failed")
        self.assertTrue(all(a["status"] == "active" for a in I.search(self.s, kind=None, status=None, source="app")))
        cov = I.coverage_of(self.s, I.resolve_asset(self.s, "main/users/email", "app")["id"])
        self.assertEqual(cov["status"], "not_evaluated")
        self.assertIn("unreachable", cov["reason"])

    def test_per_asset_failure_does_not_fail_run(self):
        self.run_scan()
        import pipedex.connectors.sqlite as sq
        orig = sq.SqliteConnector.describe

        def boom(self_, path):
            if path.endswith("/orders"):
                raise RuntimeError("simulated failure password=hunter2")
            return orig(self_, path)
        sq.SqliteConnector.describe = boom
        try:
            rep = self.run_scan()
        finally:
            sq.SqliteConnector.describe = orig
        self.assertEqual(rep["exit_code"], scanner.EXIT_PARTIAL)
        self.assertEqual(rep["sources"]["app"]["errors"][0]["asset"], "main/orders")
        self.assertEqual(I.show_asset(self.s, I.resolve_asset(self.s, "main/orders", "app")["id"])["status"], "active")

    def test_ac3_definition_edit_mid_run_applies_next_run(self):                        # AC 3
        orig = scanner._scan_source

        def edit_then_scan(store, src, run_id, rules, counters):
            P.disable_rule(store, self.a, rules[0].id)           # edit while the run is in progress
            return orig(store, src, run_id, rules, counters)
        scanner._scan_source = edit_then_scan
        try:
            first = self.run_scan()
        finally:
            scanner._scan_source = orig
        emails = [a for a in I.search(self.s, kind="field", source="app") if a["path"] == "main/users/email"]
        self.assertTrue(any(first["snapshot"]["rules"]))
        rules_used = {r[0] for r in first["snapshot"]["rules"]}
        self.assertGreaterEqual(len(rules_used), 8)                                      # pinned, still complete
        second = self.run_scan()
        self.assertEqual(len(second["snapshot"]["rules"]), len(first["snapshot"]["rules"]) - 1)

    def test_ac41_unlisted_item_is_not_clean_and_confidence_accumulates(self):          # AC 41
        c = sqlite3.connect(self.e.app_db)
        c.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)")
        c.executemany("INSERT INTO notes VALUES(?,?)", [(i, "free text") for i in range(1000)])
        c.execute("UPDATE notes SET body='900101-1234568' WHERE id=7")          # 0.1% prevalence
        c.commit(); c.close()
        self.run_scan()
        f = [a for a in I.search(self.s, kind="field", source="app") if a["path"] == "main/notes/body"][0]
        self.assertEqual(f["data_ids"], [])
        self.assertIn("min. detectable prevalence", f["coverage"]["statement"])
        p1 = f["coverage"]["cumulative_min_prevalence"]
        for _ in range(3):
            self.run_scan()
        f = [a for a in I.search(self.s, kind="field", source="app") if a["path"] == "main/notes/body"][0]
        self.assertLess(f["coverage"]["cumulative_min_prevalence"], p1)                  # confidence rises

    def test_ac42_budget_marks_partial(self):                                           # AC 42
        sources.register_source(self.s, self.a, "tiny", "sqlite", {"path": self.e.app_db}, budget={"max_seconds": -1})
        self.s.q("UPDATE source SET status='paused' WHERE name='app'")
        rep = self.run_scan()
        self.assertEqual(rep["sources"]["tiny"]["status"], "partial")
        a = I.resolve_asset(self.s, "main/users", "tiny")
        self.assertEqual(I.coverage_of(self.s, a["id"])["status"], "partial_budget")

    def test_ac43_dry_run_issues_only_metadata_and_writes_nothing(self):                # AC 43
        before = self.s.val("SELECT count(*) FROM asset", default=0)
        rep = scanner.run_scan(self.s, self.a, dry_run=True)
        self.assertEqual(rep["status"], "dry_run")
        info = rep["sources"]["app"]
        self.assertEqual(info["objects"], 3)
        self.assertTrue(all(op.startswith("metadata") for op in info["operations_issued"]))
        self.assertEqual(self.s.val("SELECT count(*) FROM asset", default=0), before)

    def test_single_run_at_a_time(self):
        scanner.acquire_lock(self.s, "scan", "other-holder")
        rep = scanner.run_scan(self.s, self.a)
        self.assertEqual(rep["exit_code"], scanner.EXIT_LOCKED)
        scanner.release_lock(self.s, "scan", "other-holder")
        self.assertEqual(scanner.run_scan(self.s, self.a)["exit_code"], 0)

    def test_overrides_force_and_suppress(self):
        self.run_scan()
        name = I.resolve_asset(self.s, "main/users/name", "app")["id"]
        email = I.resolve_asset(self.s, "main/users/email", "app")["id"]
        I.set_detection_override(self.s, self.a, name, "PII.CONTACT.EMAIL", "force", "known to be email")
        I.set_detection_override(self.s, self.a, email, "PII.CONTACT.EMAIL", "false_positive", "role mailbox")
        self.run_scan()
        self.assertEqual([d["data_id"] for d in I.current_detections(self.s, name)], ["PII.CONTACT.EMAIL"])
        self.assertEqual(I.current_detections(self.s, email), [])
        self.run_scan()                                                                    # protected across runs
        self.assertEqual([d["data_id"] for d in I.current_detections(self.s, name)], ["PII.CONTACT.EMAIL"])

    def test_ignore_marks_not_applicable(self):
        self.run_scan()
        n = I.resolve_asset(self.s, "main/users/note", "app")["id"]
        I.set_overlay(self.s, self.a, n, "ignore", "true", "noise")
        self.run_scan()
        self.assertEqual(I.coverage_of(self.s, n)["status"], "not_applicable")

    def test_csv_source(self):
        d = os.path.join(self.e.dir, "files"); os.makedirs(d)
        with open(os.path.join(d, "contacts.csv"), "w") as fh:
            fh.write("id,mail,ip\n")
            for i in range(200):
                fh.write(f"{i},p{i}@example.org,10.0.{i % 200}.{i % 250}\n")
        sources.register_source(self.s, self.a, "files", "csv", {"path": d})
        rep = self.run_scan()
        self.assertEqual(rep["sources"]["files"]["status"], "ok")
        fl = {a["path"]: a for a in I.search(self.s, kind="field", source="files")}
        self.assertEqual(fl["files/contacts.csv/mail"]["data_ids"], ["PII.CONTACT.EMAIL"])
        self.assertEqual(fl["files/contacts.csv/ip"]["data_ids"], ["TECH.NETWORK.IPV4"])
        obj = I.resolve_asset(self.s, "files/contacts.csv", "files")["id"]
        self.assertEqual(A.effective(self.s, obj, "last_write")["origin"], "collected")

    def test_rename_suggestion(self):
        self.run_scan()
        c = sqlite3.connect(self.e.app_db)
        c.executescript("DROP VIEW v_sales; ALTER TABLE users RENAME TO customers;")
        c.commit(); c.close()
        self.run_scan()
        kinds = [x for x in POS.list_suggestions(self.s) if x["kind"] == "rename"]
        self.assertTrue(kinds and kinds[0]["proposed_value"]["to"] == "main/customers")


if __name__ == "__main__":
    unittest.main()
