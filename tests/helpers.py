import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

from pipedex import sources, starter
from pipedex.store import Store


class FakeClock:
    def __init__(self):
        self.t = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, days=0, seconds=1):
        self.t += timedelta(days=days, seconds=seconds)


def make_app_db(path, n=300, extra=""):
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, note TEXT, age INTEGER);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), card TEXT, total REAL);
    CREATE VIEW v_sales AS SELECT o.id AS order_id, u.email, o.total * 1.1 AS gross
        FROM orders o JOIN users u ON u.id = o.user_id;
    """ + extra)
    for i in range(n):
        c.execute("INSERT INTO users VALUES(?,?,?,?,?,?)",
                  (i, f"name{i}", f"user{i}@example.com", "+82 10-1234-%04d" % i, "hello world", 20 + i % 50))
        c.execute("INSERT INTO orders VALUES(?,?,?,?)", (i, i, "4111 1111 1111 1111", i * 1.5))
    c.commit()
    c.close()


class Env:
    def __init__(self, with_starter=True, n=300, clock=None):
        self.dir = tempfile.mkdtemp(prefix="pipedex-test-")
        self.clock = clock or FakeClock()
        self.app_db = os.path.join(self.dir, "app.db")
        make_app_db(self.app_db, n)
        self.store = Store(os.path.join(self.dir, "meta.db"), clock=self.clock)
        self.store.bootstrap()
        self.admin = self.store.actor("admin")
        if with_starter:
            starter.load_starter(self.store, self.admin)

    def add_source(self, name="app", path=None, **kw):
        return sources.register_source(self.store, self.admin, name, "sqlite", {"path": path or self.app_db}, **kw)

    def close(self):
        self.store.close()
        shutil.rmtree(self.dir, ignore_errors=True)
