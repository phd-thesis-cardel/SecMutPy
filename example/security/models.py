"""SQLite-backed models for the mini-banking demo.

Schema:

    User    (id PK, email UNIQUE, password_hash, role, is_active)
       |
       | 1..N
       v
    Account (id PK, user_id FK, account_number UNIQUE, balance, currency)
       |
       | 1..N
       v
    Transaction (id PK, account_id FK, kind, amount,
                 counterparty_account_id FK NULL, created_at)

The schema is intentionally hand-rolled (no ORM) to keep the demo
dependency-free: only the Python standard library plus Flask are needed.
"""

import datetime
import sqlite3
from contextlib import contextmanager


SCHEMA = """
CREATE TABLE IF NOT EXISTS user (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'user',
    is_active       INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS account (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES user(id),
    account_number  TEXT NOT NULL UNIQUE,
    balance         INTEGER NOT NULL DEFAULT 0,
    currency        TEXT NOT NULL DEFAULT 'USD'
);

CREATE TABLE IF NOT EXISTS txn (
    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id                  INTEGER NOT NULL REFERENCES account(id),
    kind                        TEXT NOT NULL,
    amount                      INTEGER NOT NULL,
    counterparty_account_id     INTEGER REFERENCES account(id),
    created_at                  TEXT NOT NULL
);
"""


def init_schema(conn):
    conn.executescript(SCHEMA)
    conn.commit()


@contextmanager
def cursor(conn):
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    finally:
        cur.close()


def create_user(conn, email, password_hash, role='user'):
    with cursor(conn) as cur:
        cur.execute(
            'INSERT INTO user(email, password_hash, role) VALUES (?, ?, ?)',
            (email, password_hash, role),
        )
        return cur.lastrowid


def get_user_by_email(conn, email):
    with cursor(conn) as cur:
        cur.execute(
            'SELECT id, email, password_hash, role, is_active FROM user WHERE email = ?',
            (email,),
        )
        return cur.fetchone()


def get_user(conn, user_id):
    with cursor(conn) as cur:
        cur.execute(
            'SELECT id, email, password_hash, role, is_active FROM user WHERE id = ?',
            (user_id,),
        )
        return cur.fetchone()


def list_users(conn):
    with cursor(conn) as cur:
        cur.execute('SELECT id, email, role, is_active FROM user ORDER BY id')
        return cur.fetchall()


def create_account(conn, user_id, account_number, balance=0, currency='USD'):
    with cursor(conn) as cur:
        cur.execute(
            'INSERT INTO account(user_id, account_number, balance, currency) VALUES (?, ?, ?, ?)',
            (user_id, account_number, balance, currency),
        )
        return cur.lastrowid


def get_account(conn, account_id):
    with cursor(conn) as cur:
        cur.execute(
            'SELECT id, user_id, account_number, balance, currency FROM account WHERE id = ?',
            (account_id,),
        )
        return cur.fetchone()


def list_account_transactions(conn, account_id):
    with cursor(conn) as cur:
        cur.execute(
            'SELECT id, account_id, kind, amount, counterparty_account_id, created_at '
            'FROM txn WHERE account_id = ? ORDER BY id',
            (account_id,),
        )
        return cur.fetchall()


def record_transaction(conn, account_id, kind, amount, counterparty_account_id=None):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with cursor(conn) as cur:
        cur.execute(
            'INSERT INTO txn(account_id, kind, amount, counterparty_account_id, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (account_id, kind, amount, counterparty_account_id, now),
        )
        return cur.lastrowid


def update_account_balance(conn, account_id, delta):
    with cursor(conn) as cur:
        cur.execute('UPDATE account SET balance = balance + ? WHERE id = ?', (delta, account_id))


def open_db(path=':memory:'):
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn
