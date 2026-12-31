# 26 — Session Hijacking Demo

An educational Flask application demonstrating how predictable or unprotected session cookies enable session hijacking, alongside a hardened session implementation using cryptographically random tokens, cookie flags, expiry, and logout invalidation.

## What it does
- Runs a local Flask app on `127.0.0.1:5000`
- Simulates authentication with two fake users (`brad`, `admin`)
- Demonstrates vulnerable session behavior (predictable sequential IDs and weak cookie attributes) versus hardened behavior:
  - 256-bit random session IDs via `secrets.token_urlsafe(32)`
  - `HttpOnly` and `SameSite=Lax` cookie flags
  - 15-minute server-side session expiry (`Max-Age=900`)
  - Session rotation on login (anti-fixation)
  - Role-based access checks on `/admin`
  - Server-side session invalidation on `POST /logout`

## Requirements & setup

    python3 -m venv .venv
    source .venv/bin/activate
    pip install flask

## How to run

    python3 app.py

The app listens only on `http://127.0.0.1:5000`.

## Vulnerable behavior example

In the vulnerable version, a predictable sequential ID (`sess-1001`) was issued with a plain cookie:

    Set-Cookie: sid=sess-1001; Path=/

No password was needed to access `/admin` once the session ID was known:

    curl -s -H "Cookie: sid=sess-1001" http://127.0.0.1:5000/admin
    ADMIN PANEL — Access granted to brad.

## Hardened behavior example

### Login response with hardened cookie

    curl -s -i -c /tmp/brad_secure.txt -X POST http://127.0.0.1:5000/login \
      -d "username=brad&password=MySecret123!"

Response header:

    Set-Cookie: sid=6mxjMIRTY12vGLIU0HFS0dIbm3yEpVpYXh3xGprENTQ; Expires=...; Max-Age=900; HttpOnly; Path=/; SameSite=Lax

### Rejecting the old predictable ID

    curl -s -H "Cookie: sid=sess-1001" http://127.0.0.1:5000/admin

    Not logged in or session expired.

### Role enforcement

    curl -s -b /tmp/brad_secure.txt http://127.0.0.1:5000/admin

    Forbidden: admin role required.

### Logout invalidation

    curl -s -b /tmp/admin_secure.txt -X POST http://127.0.0.1:5000/logout
    curl -s -b /tmp/admin_secure.txt http://127.0.0.1:5000/admin

    Logged out. Session invalidated.
    Not logged in or session expired.

## Security lessons learned
1. **Session ID entropy:** Sequential or guessable IDs (`sess-1001`) can be enumerated. Use `secrets.token_urlsafe(32)` or equivalent cryptographic randomness.
2. **Cookie flags matter:** `HttpOnly` prevents JavaScript from reading the cookie (mitigates XSS theft), and `SameSite=Lax` reduces CSRF risk.
3. **Session expiry:** Short TTLs (`Max-Age=900`) limit the window of stolen session reuse.
4. **Rotate on login:** Discarding any pre-login session ID prevents session fixation attacks.
5. **Server-side invalidation:** Logout must remove the session from the server store, not just clear the browser cookie.
6. **Role authorization:** Valid authentication is not authorization; `/admin` still checks `sess["role"] == "admin"`.
7. **HTTPS requirement:** In production, set `Secure=True` so cookies are only sent over TLS.

## Limitations
- In-memory session store; sessions reset on server restart.
- Uses Flask development server only.
- Plaintext passwords are kept in the demo dictionary for simplicity (production systems must use salted password hashing such as PBKDF2/bcrypt/Argon2).
- Does not demonstrate CSRF tokens beyond `SameSite=Lax`.

## Ethical note
For educational use only. Run only on `127.0.0.1` with dummy users. Never test session hijacking techniques against systems without explicit written authorization.
