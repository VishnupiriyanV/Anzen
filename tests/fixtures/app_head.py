import sqlite3
import subprocess

from flask import request


def list_files():
    # Constant command: Semgrep flags it, but nothing here is user-controlled.
    return subprocess.run("ls -la /var/log", shell=True, capture_output=True)


def get_user(db, user_id):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()


def ping():
    host = request.args.get("host", "")
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def find_user(db):
    name = request.args.get("name", "")
    cur = db.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()
