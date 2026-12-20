"""Persistent local UTC daily budget; serialized requests per database."""
import sqlite3
import time

class BudgetExhausted(Exception):
    pass

class CooldownActive(Exception):
    pass

class RateLimiter:
    def __init__(self, path, budget=100, interval=2, clock=time.time, sleep=time.sleep):
        if not 1 <= budget <= 100 or interval < 2:
            raise ValueError("unsafe budget")
        self.db = sqlite3.connect(path, timeout=30)
        self.db.execute("CREATE TABLE IF NOT EXISTS circl_budget (day INTEGER PRIMARY KEY, count INTEGER, last REAL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS circl_cooldown (id INTEGER PRIMARY KEY CHECK(id=1), until REAL)")
        self.budget, self.interval, self.clock, self.sleep = budget, interval, clock, sleep

    def acquire(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            self.check_cooldown(now)
            day = int(now // 86400)
            row = self.db.execute("SELECT count,last FROM circl_budget WHERE day=?", (day,)).fetchone()
            if row and row[0] >= self.budget:
                raise BudgetExhausted()
            last = self.db.execute("SELECT MAX(last) FROM circl_budget").fetchone()[0]
            if last is not None:
                self.sleep(max(0, last + self.interval - now))
            now = self.clock()
            day = int(now // 86400)
            row = self.db.execute("SELECT count FROM circl_budget WHERE day=?", (day,)).fetchone()
            if row and row[0] >= self.budget:
                raise BudgetExhausted()
            self.db.execute("INSERT INTO circl_budget VALUES (?,?,?) ON CONFLICT(day) DO UPDATE SET count=count+1,last=excluded.last",(day,1,now))

    def check_cooldown(self, now=None):
        row = self.db.execute("SELECT until FROM circl_cooldown WHERE id=1").fetchone()
        if row and row[0] > (self.clock() if now is None else now):
            raise CooldownActive()

    def cooldown(self, seconds=86400):
        with self.db:
            self.db.execute("INSERT INTO circl_cooldown VALUES (1,?) ON CONFLICT(id) DO UPDATE SET until=MAX(until,excluded.until)",(self.clock()+seconds,))

    def close(self):
        self.db.close()
