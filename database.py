import hashlib
import sqlite3
from flask import current_app, g
from policy import RESOURCES

def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def close_db(error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()

def init_db():
    db().executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('Student','Researcher','Admin'))
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            active INTEGER NOT NULL DEFAULT 1,
            expires INTEGER NOT NULL,
            device TEXT NOT NULL DEFAULT 'Compliant',
            network TEXT NOT NULL DEFAULT 'Campus',
            risk INTEGER NOT NULL DEFAULT 15,
            mfa INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS policies (
            resource TEXT PRIMARY KEY,
            roles TEXT NOT NULL,
            mfa INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY CHECK(id=1),
            step_at INTEGER NOT NULL,
            deny_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id),
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            time TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            resource TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT NOT NULL
        );
    """)
    with db():
        db().execute("INSERT OR IGNORE INTO settings VALUES (1,50,80)")
        for name, resource in RESOURCES.items():
            db().execute("INSERT OR IGNORE INTO policies(resource,roles,mfa) VALUES (?,?,?)",
                         (name, ",".join(resource["roles"]), int(resource["mfa"])))

def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()

def find_user(username):
    return db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

def admin_exists():
    return db().execute("SELECT 1 FROM users WHERE role='Admin' LIMIT 1").fetchone() is not None

def get_lab(token):
    limits = dict(db().execute("SELECT step_at,deny_at FROM settings WHERE id=1").fetchone())
    if token:
        row = db().execute("""
            SELECT s.*, u.username, u.role
            FROM sessions s JOIN users u ON s.user_id=u.id
            WHERE s.token_hash=?
        """, (token_hash(token),)).fetchone()
        if row:
            return {**dict(row), **limits}
    return {"user_id": None, "username": "Guest", "role": "Guest", "active": 0,
            "expires": 0, "device": "Compliant", "network": "Campus", "risk": 15,
            "mfa": 0, **limits}

def get_policies():
    return {row["resource"]: row for row in db().execute("SELECT * FROM policies")}

def add_log(lab, resource, decision, reason):
    db().execute("""
        INSERT INTO audit_logs(user_id,username,role,resource,decision,reason)
        VALUES (?,?,?,?,?,?)
    """, (lab["user_id"], lab["username"], lab["role"], resource, decision, reason))

def get_logs(lab):
    if lab["role"] == "Admin":
        return db().execute("SELECT * FROM audit_logs ORDER BY id DESC").fetchall()
    return db().execute("SELECT * FROM audit_logs WHERE user_id=? ORDER BY id DESC",
                        (lab["user_id"],)).fetchall()

def list_users():
    return db().execute("SELECT id,username,role FROM users ORDER BY username").fetchall()