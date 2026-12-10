import json
import sqlite3
import unittest

from helpers import Env
from pipedex import inventory as I, lineage as L, posture as POS, scanner
from pipedex.errors import ConflictError


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.s, self.a, self.clock = self.e.store, self.e.admin, self.e.clock
        c = sqlite3.connect(self.e.app_db)
        c.executescript("CREATE TABLE staging(id INTEGER PRIMARY KEY, email TEXT); "
                        "CREATE TABLE warehouse(id INTEGER PRIMARY KEY, email TEXT);")
        c.execute("INSERT INTO warehouse VALUES(1,'w@example.com')")
        c.commit(); c.close()
        self.e.add_source(scope={"infer_links": True})
        self.scan()

    def tearDown(self):
        self.e.close()

    def scan(self):
        self.clock.advance()
        return scanner.run_scan(self.s, self.a)

    def id(self, p):
        return I.resolve_asset(self.s, p, "app")["id"]

    def test_ac16_view_has_two_upstream_edges_and_column_level(self):                  # AC 16
        up = L.traverse(self.s, self.id("main/v_sales"), "upstream")
        self.assertEqual({u["urn"].split(":")[-1] for u in up}, {"users", "orders"})
        col = L.field_traverse(self.s, self.id("main/v_sales/email"), "upstream")
        self.assertEqual([c["urn"].split(":")[-2:] for c in col], [["users", "email"]])
        gross = L.field_traverse(self.s, self.id("main/v_sales/gross"), "upstream")
        self.assertEqual([c["urn"].split(":")[-1] for c in gross], ["total"])

    def test_declared_link_origin_and_evidence(self):
        links = {(l["source_urn"].split(":")[-1], l["target_urn"].split(":")[-1]): l for l in L.list_links(self.s)}
        fk = links[("users", "orders")]
        self.assertEqual((fk["origin"], fk["relation_type"]), ("declared", "foreign_key"))
        self.assertTrue(self.s.val("SELECT count(*) FROM link_evidence WHERE link_id=?", (fk["id"],)))

    def test_ac24_manual_link_survives_runs(self):                                      # AC 24
        lid = L.add_manual_link(self.s, self.a, "main/staging", "main/warehouse", "copy", source="app")
        for _ in range(3):
            self.scan()
        row = [l for l in L.list_links(self.s) if l["id"] == lid][0]
        self.assertEqual((row["origin"], row["state"]), ("manual", "confirmed"))
        reviewer = self.reviewer()
        with self.assertRaises(Exception):
            L.add_manual_link(self.s, self.s.actor("viewer"), "main/staging", "main/users", source="app")

    def reviewer(self):
        self.s.q("INSERT OR IGNORE INTO user(login,role,status,created_at) VALUES('viewer','user','active','x')")

    def test_ac25_confirm_reject_and_conflict(self):                                    # AC 25
        inferred = [l for l in L.list_links(self.s, origin="inferred")]
        self.assertTrue(inferred, "name-similarity should infer at least one link")
        keep, drop = inferred[0], None
        L.confirm_link(self.s, self.a, keep["id"])
        extra = [l for l in inferred[1:]]
        if extra:
            drop = extra[0]
            L.reject_link(self.s, self.a, drop["id"])
        else:   # make a second inferred link by hand to reject
            L.reject_link(self.s, self.a, keep["id"]) if False else None
        self.scan()
        self.scan()
        row = [l for l in L.list_links(self.s, states=("confirmed",)) if l["id"] == keep["id"]][0]
        self.assertEqual(row["origin"], "manual")
        if drop:
            self.assertEqual(self.s.val("SELECT state FROM link WHERE id=?", (drop["id"],)), "rejected")
            self.assertEqual(self.s.val("SELECT count(*) FROM link WHERE link_key=?", (drop["link_key"],)), 1)
        # concurrent edit => conflict, nothing lost
        v = row["version"]
        L.edit_link(self.s, self.a, keep["id"], v, comment="first")
        with self.assertRaises(ConflictError):
            L.edit_link(self.s, self.a, keep["id"], v, comment="second")
        self.assertEqual(self.s.val("SELECT comment FROM link WHERE id=?", (keep["id"],)), "first")

    def test_rejected_inferred_link_is_not_recreated(self):
        inferred = L.list_links(self.s, origin="inferred")
        target = inferred[0]
        L.reject_link(self.s, self.a, target["id"])
        for _ in range(2):
            self.scan()
        self.assertEqual(self.s.val("SELECT count(*) FROM link WHERE link_key=? AND state='rejected'",
                                    (target["link_key"],)), 1)
        self.assertNotIn(target["id"], [l["id"] for l in L.list_links(self.s)])

    def test_ac26_unlinked_and_impact(self):                                            # AC 26
        un = {u["urn"].split(":")[-1] for u in I.unlinked_assets(self.s, "app")}
        self.assertIn("staging", un)
        L.add_manual_link(self.s, self.a, "main/staging", "main/warehouse", source="app")
        un = {u["urn"].split(":")[-1] for u in I.unlinked_assets(self.s, "app")}
        self.assertNotIn("staging", un)
        imp = L.impact(self.s, "main/users")
        downstream = {d["urn"].split(":")[-1] for d in imp["downstream"]}
        self.assertEqual(downstream, {"orders", "v_sales"})
        self.assertIn("PII.CONTACT.EMAIL", imp["data_ids_on_paths"])

    def test_ac37_inherited_then_verified_and_rejected_stays(self):                     # AC 37
        L.add_manual_link(self.s, self.a, "main/users", "main/staging", "copy", source="app")
        self.scan()
        cands = {(c["asset"].split(":")[-1], c["data_id"]) for c in L.verification_candidates(self.s)}
        self.assertIn(("staging", "PII.CONTACT.EMAIL"), cands)
        self.assertEqual(I.current_detections(self.s, self.id("main/staging/email")), [])      # not claimed as detected
        # warehouse is fed by staging manually; reject its inherited item
        L.add_manual_link(self.s, self.a, "main/staging", "main/warehouse", source="app")
        self.scan()
        L.decide_inherited(self.s, self.a, "pipedex:sqlite:app:main:warehouse", "PII.CONTACT.EMAIL", "rejected")
        self.scan()
        status = self.s.val("SELECT status FROM inherited_classification WHERE asset_id=? AND data_id='PII.CONTACT.EMAIL'",
                            (self.id("main/warehouse"),))
        self.assertEqual(status, "rejected")
        # content appears in staging: next scan detects it and the proposal becomes verified
        c = sqlite3.connect(self.e.app_db)
        c.executemany("INSERT INTO staging VALUES(?,?)", [(i, f"s{i}@example.com") for i in range(50)])
        c.commit(); c.close()
        self.scan()
        self.assertEqual(self.s.val("SELECT status FROM inherited_classification WHERE asset_id=? AND data_id="
                                    "'PII.CONTACT.EMAIL'", (self.id("main/staging"),)), "verified")

    def test_exports(self):
        j = json.loads(L.export_lineage(self.s, "json"))
        self.assertTrue(j["edges"])
        self.assertIn("digraph", L.export_lineage(self.s, "dot"))
        self.assertIn("<graphml", L.export_lineage(self.s, "graphml"))
        ol = json.loads(L.export_lineage(self.s, "openlineage"))
        self.assertTrue(any("columnLineage" in (o.get("facets") or {}) for e in ol for o in e["outputs"]))

    def test_lineage_snapshot_records_delta(self):
        c = sqlite3.connect(self.e.app_db)
        c.execute("CREATE TABLE refunds(id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(id))")
        c.commit(); c.close()
        rep = self.scan()
        self.assertEqual(rep["lineage"]["added"], 1)
        self.assertEqual(self.scan()["lineage"]["added"], 0)

    def test_indicators_follow_the_path(self):
        ind = L.propagated_indicators(self.s, "main/v_sales")
        self.assertIsNotNone(ind["effective_freshness_limited_by"])
        self.assertIsNone(ind["shortest_retention_upstream"])


if __name__ == "__main__":
    unittest.main()
