import unittest

from helpers import Env
from pipedex import definitions as D, patterns as P
from pipedex.errors import ConflictError, Forbidden, ValidationError

FULL = {
    "definition": "An email address", "description": "local@domain",
    "examples": [{"value": "a@example.com"}], "potential_mismatches": [{"value": "order@123"}],
    "retention": {"duration": "5y", "start_event": "contract end", "disposal_action": "delete"},
    "regulations": [{"name": "GDPR", "jurisdiction": "EU", "clause_ref": "Art. 5(1)(e)"}],
    "sensitivity": "confidential", "owner": "privacy",
}


class DefinitionTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(with_starter=False)
        self.s, self.a = self.e.store, self.e.admin

    def tearDown(self):
        self.e.close()

    def test_ac1_three_levels_and_stable_ids(self):                      # AC 1
        D.create_definition(self.s, self.a, "pii.contact.email", FULL, create_categories=True)
        with self.assertRaises(ValidationError):
            D.create_definition(self.s, self.a, "PII.CONTACT.EMAIL.EXTRA", FULL)
        with self.assertRaises(ValidationError):
            D.create_category(self.s, self.a, "X", parent="PII.CONTACT")      # fourth level
        D.set_status(self.s, self.a, "PII.CONTACT.EMAIL", "in_review")
        D.set_status(self.s, self.a, "PII.CONTACT.EMAIL", "active")
        D.move_definition(self.s, self.a, "PII.CONTACT.EMAIL", "PII.ELECTRONIC")
        d = D.get_definition(self.s, "PII.CONTACT.EMAIL")
        self.assertEqual(d["category_path"], ["PII", "ELECTRONIC", "EMAIL"])
        self.assertEqual(d["data_id"], "PII.CONTACT.EMAIL")
        with self.assertRaises(ValidationError):                                # IDs are never reused
            D.create_definition(self.s, self.a, "PII.CONTACT.EMAIL", FULL)

    def test_required_fields_block_activation(self):
        D.create_definition(self.s, self.a, "A.B.C", {"definition": "x"}, create_categories=True)
        D.set_status(self.s, self.a, "A.B.C", "in_review")
        with self.assertRaises(ValidationError) as cm:
            D.set_status(self.s, self.a, "A.B.C", "active")
        self.assertIn("description", str(cm.exception))

    def test_ac2_field_level_merge_and_conflict(self):                  # AC 2
        D.create_definition(self.s, self.a, "A.B.C", FULL, create_categories=True)
        base = D.get_definition(self.s, "A.B.C")["version"]
        D.update_definition(self.s, self.a, "A.B.C", {"owner": "alice"}, base)          # user 1
        D.update_definition(self.s, self.a, "A.B.C", {"description": "new text"}, base)  # user 2, other field: merges
        d = D.get_definition(self.s, "A.B.C")
        self.assertEqual((d["owner"], d["description"]), ("alice", "new text"))
        with self.assertRaises(ConflictError) as cm:                                     # same field: conflict
            D.update_definition(self.s, self.a, "A.B.C", {"owner": "bob"}, base)
        self.assertEqual(cm.exception.fields, ["owner"])
        self.assertEqual(D.get_definition(self.s, "A.B.C")["owner"], "alice")             # nothing silently lost

    def test_ac29_deprecate_restore_purge(self):                         # AC 29
        D.create_definition(self.s, self.a, "A.B.C", FULL, create_categories=True)
        for st in ("in_review", "active"):
            D.set_status(self.s, self.a, "A.B.C", st)
        self.assertIn("detections", D.impact(self.s, "A.B.C"))
        D.set_status(self.s, self.a, "A.B.C", "deprecated", "obsolete")
        rev = self.s.actor("admin")
        D.set_status(self.s, rev, "A.B.C", "active", "restored")                          # within the window
        D.set_status(self.s, rev, "A.B.C", "deprecated")
        with self.assertRaises(ValidationError):
            D.purge_definition(self.s, self.a, "A.B.C", "")                              # reason required
        D.purge_definition(self.s, self.a, "A.B.C", "erasure")
        with self.assertRaises(ValidationError):
            D.create_definition(self.s, self.a, "A.B.C", FULL)                           # ID stays reserved

    def test_recovery_window_expires(self):
        D.create_definition(self.s, self.a, "A.B.C", FULL, create_categories=True)
        for st in ("in_review", "active", "deprecated"):
            D.set_status(self.s, self.a, "A.B.C", st)
        self.e.clock.advance(days=D.RECOVERY_DAYS + 1)
        with self.assertRaises(ValidationError):
            D.set_status(self.s, self.a, "A.B.C", "active")

    def test_inherited_retention_shows_origin(self):
        D.create_category(self.s, self.a, "P")
        D.create_category(self.s, self.a, "Q", parent="P", retention={"duration": "2y"})
        f = {k: v for k, v in FULL.items() if k != "retention"}
        D.create_definition(self.s, self.a, "P.Q.R", f)
        d = D.get_definition(self.s, "P.Q.R")
        self.assertEqual(d["effective_retention"]["duration"], "2y")
        self.assertTrue(d["retention_origin"].startswith("inherited"))

    def test_export_import_roundtrip(self):
        D.create_definition(self.s, self.a, "A.B.C", FULL, create_categories=True)
        doc = D.export_definitions(self.s)
        e2 = Env(with_starter=False)
        try:
            self.assertEqual(D.import_definitions(e2.store, e2.admin, doc)["created"], 1)
            self.assertEqual(D.get_definition(e2.store, "A.B.C")["owner"], "privacy")
        finally:
            e2.close()


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(with_starter=False)
        self.s, self.a = self.e.store, self.e.admin
        D.create_definition(self.s, self.a, "FIN.CARD.PAN", {**FULL, "examples": [{"value": "4111 1111 1111 1111"}],
                            "potential_mismatches": [{"value": "4111 1111 1111 1112"}]}, create_categories=True)

    def tearDown(self):
        self.e.close()

    def test_corpus_gates_approval(self):
        weak = P.add_rule(self.s, self.a, "FIN.CARD.PAN", r"(?:\d[ -]?){11,18}\d")          # no Luhn: accepts the mismatch
        with self.assertRaises(ValidationError):
            P.approve_rule(self.s, self.a, weak)
        good = P.add_rule(self.s, self.a, "FIN.CARD.PAN", r"(?:\d[ -]?){11,18}\d", ["luhn"])
        P.approve_rule(self.s, self.a, good)

    def test_redos_rejected(self):
        with self.assertRaises(ValidationError):
            P.add_rule(self.s, self.a, "FIN.CARD.PAN", r"(\d+)+$")

    def test_lookahead_is_client_fallback_not_re2(self):                # AC 11
        rid = P.add_rule(self.s, self.a, "FIN.CARD.PAN", r"(?!0000)\d{16}", ["luhn"])
        rule = [r for r in P.list_rules(self.s) if r["id"] == rid][0]
        self.assertFalse(rule["validation"]["re2_compatible"])
        from pipedex.patterns import Rule, make_binding
        import re
        r = Rule(rid, "FIN.CARD.PAN", 1, re.compile(r"(?!0000)\d{16}"), [], [], ["text"], "approved", re2=False)
        pg = {"regex_dialect": "pcre", "pushdown": True, "scan_layers": ["metadata", "content"]}
        re2 = {"regex_dialect": "re2", "pushdown": True, "scan_layers": ["metadata", "content"]}
        vec = {"regex_dialect": "none", "pushdown": False, "scan_layers": ["metadata"]}
        self.assertEqual(make_binding(r, pg)["mode"], "pushdown")
        self.assertEqual(make_binding(r, re2), {"mode": "client", "applicability": "client_fallback"})
        self.assertEqual(make_binding(r, vec)["mode"], "metadata_only")

    def test_reviewer_role_needed(self):
        self.s.q("INSERT INTO user(login,role,status,created_at) VALUES('u','user','active','x')")
        with self.assertRaises(Forbidden):
            P.add_rule(self.s, self.s.actor("u"), "FIN.CARD.PAN", r"\d{16}")


if __name__ == "__main__":
    unittest.main()
