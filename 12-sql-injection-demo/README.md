# 12 — SQL Injection Demo App

An educational Flask application that demonstrates a classic SQL Injection vulnerability side by side with its parameterized (secure) fix.

## What it does
- Runs a local Flask web app on `127.0.0.1:5000` using a dummy SQLite database (`users.db`)
- Initializes three fake test users (`admin`, `brad`, `alice`)
- Exposes two login endpoints:
  - `POST /login` — **intentionally vulnerable**, builds SQL with f-string concatenation
  - `POST /login_safe` — **secure**, uses parameterized queries (`?` placeholders)
- Displays the executed SQL query on the vulnerable endpoint to show how input alters query logic
- Includes an HTML form at `/` to test both endpoints

## Requirements & setup

    python3 -m venv .venv
    source .venv/bin/activate
    pip install flask

## How to run

    python3 app.py

The app listens on `http://127.0.0.1:5000` only. Use a second terminal for `curl` tests, or open the URL in a local browser.

## Example attacks and results

### Normal failed login (vulnerable endpoint)

    curl -s -X POST http://127.0.0.1:5000/login -d "username=admin&password=wrongpass"

Response:

    LOGIN FAILED. Invalid credentials.
    Executed query:
    SELECT id, username, role FROM users WHERE username = 'admin' AND password = 'wrongpass'

### SQL injection bypass #1: comment out password check (`admin' --`)

    curl -s -X POST http://127.0.0.1:5000/login --data-urlencode "username=admin' --" --data-urlencode "password=anything"

Response:

    LOGIN SUCCESS! Logged in as id=1, username=admin, role=admin
    Executed query:
    SELECT id, username, role FROM users WHERE username = 'admin' --' AND password = 'anything'

### SQL injection bypass #2: always-true condition (`' OR '1'='1' --`)

    curl -s -X POST http://127.0.0.1:5000/login --data-urlencode "username=' OR '1'='1' --" --data-urlencode "password=x"

Response:

    LOGIN SUCCESS! Logged in as id=1, username=admin, role=admin

### Same payloads against the secure endpoint (`/login_safe`)

    curl -s -X POST http://127.0.0.1:5000/login_safe --data-urlencode "username=admin' --" --data-urlencode "password=anything"

Response:

    [SECURE] LOGIN FAILED. Invalid credentials.

## Root cause and remediation

- **Vulnerable code:**
      query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
  User input becomes part of the SQL syntax.

- **Secure code:**
      query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
      cur.execute(query, (username, password))
  The database driver treats parameters strictly as data, never as SQL syntax.

## Security lessons learned
1. **SQL Injection (OWASP A03:2021 — Injection):** concatenating untrusted input into SQL allows attackers to alter query logic.
2. **Comment syntax (`--`):** truncates the rest of a query, bypassing password checks.
3. **Tautology payloads (`' OR '1'='1'`):** make `WHERE` conditions evaluate to true.
4. **Parameterized queries / prepared statements:** the primary defense against SQLi; data and code stay separated.
5. **Defense in depth:** also use least-privilege DB accounts, input validation/allowlists, and ORM abstractions.
6. **Never expose demo/vulnerable apps:** bind to `127.0.0.1` only and never deploy intentionally vulnerable code to production.

## Limitations
- Uses plaintext passwords in the demo SQLite table for simplicity; real systems must use salted slow hashes (see Project 07).
- Flask development server only; not intended for production deployment.
- Does not demonstrate blind, time-based, or UNION-based SQLi variants.

## Ethical note
For educational purposes only. Run only on `127.0.0.1` with dummy data. Never test injection attacks against systems you do not own or have explicit written permission to assess.
