import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import Env, make_app_db
from pipedex import cli


def run(db, *args, user="admin"):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(["--db", db, "--as", user, *args])
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp()
        self.db = os.path.join(self.d, "meta.db")
        self.app = os.path.join(self.d, "app.db")
        make_app_db(self.app)

    def test_first_hour_flow(self):                                                    # AC 43
        self.assertEqual(run(self.db, "init")[0], 0)
        self.assertEqual(run(self.db, "def", "load-starter")[0], 0)
        self.assertEqual(run(self.db, "source", "add", "app", "sqlite", "--conn", f"path={self.app}")[0], 0)
        code, out, _ = run(self.db, "source", "test", "app")
        self.assertEqual(code, 0)
        self.assertIn("ok   privileges", out)
        code, out, _ = run(self.db, "run", "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("estimated_max_rows_read", out)
        code, out, _ = run(self.db, "run")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "succeeded")
        code, out, _ = run(self.db, "inventory", "list", "--data-id", "PII.")
        self.assertIn("pipedex:sqlite:app:main:users", out)
        code, out, _ = run(self.db, "inventory", "list", "--kind", "field", "--format", "csv", "--data-id", "FIN.CARD.PAN")
        self.assertIn("main:orders:card", out)
        code, out, _ = run(self.db, "lineage", "downstream", "pipedex:sqlite:app:main:users")
        self.assertIn("v_sales", out)
        code, out, _ = run(self.db, "audit", "verify")
        self.assertEqual(code, 0)
        self.assertIn("intact", out)

    def test_exit_codes(self):
        run(self.db, "init")
        run(self.db, "source", "add", "bad", "sqlite", "--conn", f"path={self.d}/missing.db")
        run(self.db, "def", "load-starter")
        code, _, _ = run(self.db, "run")
        self.assertEqual(code, 1)                                                     # every source failed
        run(self.db, "source", "add", "app", "sqlite", "--conn", f"path={self.app}")
        code, _, _ = run(self.db, "run")
        self.assertEqual(code, 3)                                                     # partial failure
        code, _, err = run(self.db, "user", "add", "x", "--role", "admin", user="admin")
        self.assertEqual(code, 0)
        run(self.db, "user", "add", "v", "--role", "user")
        code, _, err = run(self.db, "def", "status", "PII.CONTACT.EMAIL", "deprecated", user="v")
        self.assertEqual(code, 5)
        self.assertIn("refused", err)
        code, _, err = run(self.db, "inventory", "show", "nope")
        self.assertEqual(code, 2)

    def test_uninitialised_store(self):
        code, _, err = run(self.db, "user", "list")
        self.assertEqual(code, 2)
        self.assertIn("pipedex init", err)

    def test_postgres_url_is_a_clear_error(self):
        code, _, err = run("postgresql://u@h/db", "init")
        self.assertEqual(code, 2)
        self.assertIn("not implemented", err)


if __name__ == "__main__":
    unittest.main()
