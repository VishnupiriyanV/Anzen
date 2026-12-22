import sqlite3
import subprocess


def list_files():
    # Constant command: Semgrep flags it, but nothing here is user-controlled.
    return subprocess.run("ls -la /var/log", shell=True, capture_output=True)


def get_user(db, user_id):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchone()
