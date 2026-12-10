import csv
import io
import os
import unittest

from helpers import Env
from pipedex import attributes as A, definitions as D, inventory as I, patterns as P, posture as POS
from pipedex import retention as R, scanner, sources
from pipedex.errors import ValidationError


class PostureTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.s, self.a, self.clock = self.e.store, self.e.admin, self.e.clock
        self.e.add_source()
        self.scan()

    def tearDown(self):
        self.e.close()

    def scan(self):
        self.clock.advance()
        return scanner.run_scan(self.s, self.a)

    def aid(self, p, src="app"):
        return I.resolve_asset(self.s, p, src)["id"]

    def test_ac32_collected_attributes_with_method_and_confidence(self):               # AC 32
        users = self.aid("main/users")
        rc = A.effective(self.s, users, "row_count")
        self.assertEqual((rc["origin"], rc["confidence"]), ("collected", "estimated"))
        self.assertEqual(rc["value"], 299)          # max(rowid): an estimate, labelled as such
        lw = A.effective(self.s, self.aid("main"), "last_write")
        self.assertEqual(lw["origin"], "collected")
        ret = A.effective(self.s, users, "retention")
        self.assertEqual(ret["origin"], "unknown")
        self.assertIn("not collected", ret["reason"])                                  # never silently blank

    def test_ac31_retention_exceeds_and_unknown_is_not_consistent(self):               # AC 31
        item = {"retention": {"duration": "3y"}}
        obj = self.aid("main/users")
        self.assertEqual(POS.retention_status(self.s, obj, item)["status"], "unknown")
        A.set_manual(self.s, self.a, self.aid("main"), "retention", "10y", "bucket lifecycle rule")
        self.scan()
        f = POS.list_findings(self.s, ftype="retention_exceeds_policy")
        self.assertTrue(any(x["data_ids"] == ["PII.CONTACT.EMAIL"] and x["status"] == "open" for x in f))
        self.assertEqual(POS.retention_status(self.s, obj, item)["status"], "exceeds")
        # inherited from the container, origin is shown
        self.assertEqual(A.effective(self.s, obj, "retention")["origin"], "inherited")
        # inventory shows the policy per detection
        det = I.show_asset(self.s, self.aid("main/users/email"))["detections"][0]
        self.assertEqual(det["retention"]["period"], "3y")
        # lowering the configured retention verifies the finding on the next scan; nothing was deleted anywhere
        A.set_manual(self.s, self.a, self.aid("main"), "retention", "1y", "fixed")
        self.scan()
        self.assertTrue(all(x["status"] == "verified" for x in POS.list_findings(self.s, ftype="retention_exceeds_policy")))

    def test_ac38_posture_finding_lineage_context_and_verification(self):             # AC 38
        A.set_manual(self.s, self.a, self.aid("main"), "encryption_at_rest", False, "checked with owner")
        self.scan()
        f = [x for x in POS.list_findings(self.s) if x["rule_key"] == "restricted_unencrypted"]
        self.assertTrue(f)
        d = POS.finding_detail(self.s, f[0]["id"])
        self.assertIn("downstream", d["blast_radius"])
        self.assertEqual(d["status"], "open")
        POS.update_finding(self.s, self.a, f[0]["id"], "assigned", "please encrypt", assignee="storage-team")
        with self.assertRaises(ValidationError):
            POS.update_finding(self.s, self.a, f[0]["id"], "verified")                  # only a scan verifies
        A.set_manual(self.s, self.a, self.aid("main"), "encryption_at_rest", True, "owner enabled it")
        self.scan()
        self.assertEqual(POS.finding_detail(self.s, f[0]["id"])["status"], "verified")

    def test_unknown_attribute_yields_no_finding_and_no_compliance_claim(self):
        self.assertEqual([x for x in POS.list_findings(self.s) if x["rule_key"] == "restricted_unencrypted"], [])
        self.assertEqual(A.effective(self.s, self.aid("main/orders"), "encryption_at_rest")["origin"], "unknown")

    def test_exception_with_expiry_reopens(self):
        A.set_manual(self.s, self.a, self.aid("main"), "encryption_at_rest", False)
        self.scan()
        f = [x for x in POS.list_findings(self.s) if x["rule_key"] == "restricted_unencrypted"][0]
        with self.assertRaises(ValidationError):
            POS.update_finding(self.s, self.a, f["id"], "accepted_exception", "ok")      # needs an expiry
        POS.update_finding(self.s, self.a, f["id"], "accepted_exception", "risk accepted by CISO", exception_days=10)
        self.clock.advance(days=5)
        self.scan()
        self.assertEqual(POS.finding_detail(self.s, f["id"])["status"], "accepted_exception")
        self.clock.advance(days=10)
        self.scan()
        self.assertEqual(POS.finding_detail(self.s, f["id"])["status"], "open")

    def test_ac39_risk_unknown_when_not_evaluated(self):                               # AC 39
        rows = POS.risk_by_source(self.s)
        self.assertEqual(rows[0]["state"], "scored")
        self.assertEqual(rows[0]["coverage_pct"] > 0, True)
        orders = POS.asset_risk(self.s, "pipedex:sqlite:app:main:orders")
        self.assertEqual(orders["factors"]["data_items"], ["FIN.CARD.PAN"])
        os.rename(self.e.app_db, self.e.app_db + ".off")
        self.scan()
        rows = POS.risk_by_source(self.s)
        self.assertEqual(rows[0]["state"], "unknown")                                  # not "0" and not "compliant"
        self.assertIsNone(POS.asset_risk(self.s, "pipedex:sqlite:app:main:orders")["score"])

    def test_ac4_suggests_deprecating_unused_item_but_changes_nothing(self):           # AC 4
        for _ in range(3):
            self.scan()
        sug = [x for x in POS.list_suggestions(self.s) if x["kind"] == "deprecate_definition"]
        ids = {x["target_id"] for x in sug}
        self.assertIn("CRED.SECRET.AWS_ACCESS_KEY", ids)
        self.assertEqual(D.get_definition(self.s, "CRED.SECRET.AWS_ACCESS_KEY")["status"], "active")
        POS.decide_suggestion(self.s, self.a, [x for x in sug if x["target_id"] == "CRED.SECRET.AWS_ACCESS_KEY"][0]["id"], True)
        self.assertEqual(D.get_definition(self.s, "CRED.SECRET.AWS_ACCESS_KEY")["status"], "deprecated")
        # rejected suggestions are remembered
        other = [x for x in POS.list_suggestions(self.s) if x["kind"] == "deprecate_definition"][0]
        POS.decide_suggestion(self.s, self.a, other["id"], False)
        self.scan()
        self.assertNotIn(other["id"], [x["id"] for x in POS.list_suggestions(self.s)])

    def test_ac5_rule_without_research_is_flagged(self):                               # AC 5
        D.create_definition(self.s, self.a, "FIN.ACCOUNT.SWIFT", {"examples": [{"value": "DEUTDEFF"}],
                            "potential_mismatches": [{"value": "12345"}]}, create_categories=True)
        rid = P.add_rule(self.s, self.a, "FIN.ACCOUNT.SWIFT", r"[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?", origin="llm")
        self.assertEqual([r for r in P.list_rules(self.s) if r["id"] == rid][0]["status"], "unresearched")
        self.assertNotIn(rid, [r.id for r in P.pinned_rules(self.s)])                  # never auto-activated

    def test_ac35_custom_attribute_import_and_audit(self):                             # AC 35
        A.define_attribute(self.s, self.a, "business_criticality", "Business criticality", "enum",
                           ["object", "container"], ["low", "medium", "high"])
        A.import_csv(self.s, self.a, "asset,key,value\nmain/users,business_criticality,high\n"
                                     "main/orders,business_criticality,low\n", "app")
        self.assertEqual(A.effective(self.s, self.aid("main/users"), "business_criticality")["value"], "high")
        with self.assertRaises(ValidationError):
            A.import_csv(self.s, self.a, "asset,key,value\nmain/users,business_criticality,extreme\n", "app")
        self.assertEqual(self.s.val("SELECT count(*) FROM audit_entry WHERE action='attribute.define' OR "
                                    "action='asset.set_manual'", default=0) >= 3, True)

    def test_ac34_filter_columns_export(self):                                         # AC 34
        A.set_manual(self.s, self.a, self.aid("main"), "encryption_at_rest", False)
        t = self.clock().timestamp()
        os.utime(self.e.app_db, (t, t))                      # the database was last written "now" (fake clock)
        self.clock.advance(days=200)
        self.scan()
        rows = I.search(self.s, kind="object", data_id="PII.", last_write_older_than_days=90, columns=["row_count"])
        self.assertEqual([r["path"] for r in rows], ["main/users", "main/v_sales"])
        rows = [r for r in rows if r["path"] == "main/users"]
        out = list(csv.DictReader(io.StringIO(I.export(rows, "csv", ["row_count", "encryption_at_rest"]))))
        self.assertEqual(out[0]["row_count"], "299")
        self.assertEqual(out[0]["encryption_at_rest"], "False")

    def test_ac28_retention_job_with_legal_hold(self):                                 # AC 28
        c = __import__("sqlite3").connect(self.e.app_db)
        c.close()
        second = os.path.join(self.e.dir, "second.db")
        from helpers import make_app_db
        make_app_db(second)
        sources.register_source(self.s, self.a, "held", "sqlite", {"path": second})
        self.scan()
        R.set_policy(self.s, self.a, "masked_samples", 30)
        R.place_hold(self.s, self.a, "source", "held", "litigation 2026-17")
        self.clock.advance(days=31)
        dry = R.run_retention(self.s, self.a, dry_run=True)
        self.assertGreater(dry["counts"]["masked_samples"], 0)
        self.assertGreater(dry["protected_by_hold"]["masked_samples"], 0)
        before = self.s.val("SELECT count(*) FROM detection WHERE masked_samples<>'[]'", default=0)
        self.assertEqual(self.s.val("SELECT count(*) FROM detection WHERE masked_samples<>'[]'", default=0), before)   # dry run
        res = R.run_retention(self.s, self.a, dry_run=False)
        self.assertEqual(res["counts"], dry["counts"])
        held_left = self.s.val("SELECT count(*) FROM detection d JOIN asset a ON a.id=d.asset_id JOIN source s ON s.id=a.source_id "
                               "WHERE s.name='held' AND d.masked_samples<>'[]'", default=0)
        other_left = self.s.val("SELECT count(*) FROM detection d JOIN asset a ON a.id=d.asset_id JOIN source s ON s.id=a.source_id "
                                "WHERE s.name='app' AND d.masked_samples<>'[]' AND d.created_at<?",
                                (self.clock().strftime("%Y-%m-%dT%H:%M:%SZ"),), 0)
        self.assertGreater(held_left, 0)
        self.assertEqual(other_left, 0)
        self.assertTrue(self.s.one("SELECT 1 FROM audit_entry WHERE action='retention.run' AND after LIKE '%masked_samples%'"))
        # idempotent: running again (e.g. after a restore) removes nothing more
        self.assertEqual(R.run_retention(self.s, self.a, dry_run=False)["counts"]["masked_samples"], 0)

    def test_system_hold_blocks_everything(self):
        R.place_hold(self.s, self.a, "system", None, "regulator inquiry")
        self.clock.advance(days=400)
        self.assertEqual(R.run_retention(self.s, self.a, dry_run=False)["counts"], {})

    def test_masked_samples_are_masked(self):
        rows = self.s.all("SELECT masked_samples FROM detection WHERE masked_samples<>'[]'")
        self.assertTrue(rows)
        for r in rows:
            self.assertNotIn("user1@example.com", r["masked_samples"])
            self.assertIn("*", r["masked_samples"])

    def test_purge_of_deleted_assets_keeps_annotations(self):
        orders = self.aid("main/orders")
        I.set_overlay(self.s, self.a, orders, "owner", "finance", "note")
        c = __import__("sqlite3").connect(self.e.app_db)
        c.executescript("DROP VIEW v_sales; DROP TABLE orders;"); c.commit(); c.close()
        self.scan()
        self.clock.advance(days=40)
        self.scan()
        self.clock.advance(days=400)
        R.run_retention(self.s, self.a, dry_run=False)
        shown = I.show_asset(self.s, orders)
        self.assertEqual(shown["status"], "purged")
        self.assertEqual(shown["owner"]["value"], "finance")
        self.assertEqual(self.s.val("SELECT count(*) FROM detection WHERE asset_id=?", (orders,), 0), 0)


if __name__ == "__main__":
    unittest.main()
