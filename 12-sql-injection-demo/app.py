"""
SQL Injection Demo App (educational).
Demonstrates a vulnerable endpoint (/login) side by side with a secure
parameterized endpoint (/login_safe). Runs on 127.0.0.1 only.
"""

import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)
DB_FILE = "users.db"

LOGIN_PAGE = """
<!doctype html>
<html>
<head><title>SQLi Demo Login</title></head>
<body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
  <h2>SQL Injection Demo (Educational)</h2>

  <h3>Vulnerable endpoint: /login</h3>
  <form method="POST" action="/login">
    <p>Username:<br><input name="username" autocomplete="off" style="width:100%;"></p>
    <p>Password:<br><input name="password" type="text" autocomplete="off" style="width:100%;"></p>
    <button type="submit">Login (Vulnerable)</button>
  </form>

  <hr>

  <h3>Secure endpoint: /login_safe</h3>
  <form method="POST" action="/login_safe">
    <p>Username:<br><input name="username" autocomplete="off" style="width:100%;"></p>
    <p>Password:<br><input name="password" type="text" autocomplete="off" style="width:100%;"></p>
    <button type="submit">Login (Secure)</button>
  </form>

  <p style="color:#555;font-size:13px;">
    Try payloads like <code>admin' --</code> or <code>' OR '1'='1' --</code> on both forms.
  </p>
</body>
</html>
"""


def init_db():
    """Create users.db and insert fake test users."""
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS users")
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    cur.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        [
            ("admin", "SuperSecretAdminPass!", "admin"),
            ("brad", "MySecret123!", "user"),
            ("alice", "AlicePass999!", "user"),
        ],
    )
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return render_template_string(LOGIN_PAGE)


@app.route("/login", methods=["POST"])
def login_vulnerable():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # INTENTIONALLY VULNERABLE: user input concatenated directly into SQL
    query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    try:
        cur.execute(query)
        row = cur.fetchone()
    except sqlite3.Error as err:
        conn.close()
        return f"SQL Error: {err}<br><br>Executed query:<br><code>{query}</code>", 400

    conn.close()

    if row:
        return f"[VULNERABLE] LOGIN SUCCESS! Logged in as id={row[0]}, username={row[1]}, role={row[2]}<br><br>Executed query:<br><code>{query}</code>"
    return f"[VULNERABLE] LOGIN FAILED. Invalid credentials.<br><br>Executed query:<br><code>{query}</code>", 401


@app.route("/login_safe", methods=["POST"])
def login_safe():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # SECURE: parameterized query separates SQL logic from data
    query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
    params = (username, password)

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    try:
        cur.execute(query, params)
        row = cur.fetchone()
    except sqlite3.Error as err:
        conn.close()
        return f"SQL Error: {err}", 400

    conn.close()

    if row:
        return f"[SECURE] LOGIN SUCCESS! Logged in as id={row[0]}, username={row[1]}, role={row[2]}"
    return "[SECURE] LOGIN FAILED. Invalid credentials.", 401


if __name__ == "__main__":
    init_db()
    print("Starting SQLi demo app on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
