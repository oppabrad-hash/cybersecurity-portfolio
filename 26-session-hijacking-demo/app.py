"""
Session Hijacking Demo (educational).
Version 2: hardened session IDs, cookie flags, expiry, rotation, and logout.
Runs on 127.0.0.1 only.
"""

import secrets
import time
from flask import Flask, request, make_response, render_template_string

app = Flask(__name__)

USERS = {
    "brad": ("MySecret123!", "user"),
    "admin": ("SuperSecretAdminPass!", "admin"),
}

# sid -> {"username": str, "role": str, "expires_at": float}
SESSIONS = {}
SESSION_TTL = 15 * 60  # 15 minutes

LOGIN_PAGE = """
<!doctype html>
<html>
<head><title>Session Hijacking Demo (Hardened)</title></head>
<body style="font-family: sans-serif; max-width: 600px; margin: 40px auto;">
  <h2>Hardened Session Demo</h2>
  <form method="POST" action="/login">
    <p>Username:<br><input name="username" autocomplete="off"></p>
    <p>Password:<br><input name="password" type="password" autocomplete="off"></p>
    <button type="submit">Login</button>
  </form>
  <p style="color:#555;font-size:13px;">
    Session IDs are random 256-bit tokens, HttpOnly, SameSite=Lax, and expire after 15 minutes.
  </p>
</body>
</html>
"""


def create_session(username, role):
    """Generate a cryptographically random session ID and store it."""
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = {
        "username": username,
        "role": role,
        "expires_at": time.time() + SESSION_TTL,
    }
    return sid


def get_session():
    """Return (sid, session_dict) if valid and unexpired, else (None, None)."""
    sid = request.cookies.get("sid")
    if not sid or sid not in SESSIONS:
        return None, None

    sess = SESSIONS[sid]
    if time.time() > sess["expires_at"]:
        # Expired: remove server-side
        SESSIONS.pop(sid, None)
        return None, None

    return sid, sess


def set_session_cookie(resp, sid):
    # Hardened cookie flags
    resp.set_cookie(
        "sid",
        sid,
        httponly=True,     # not readable by JavaScript (mitigates XSS theft)
        samesite="Lax",    # reduces CSRF risk
        secure=False,      # set True when deployed behind HTTPS
        max_age=SESSION_TTL,
        path="/",
    )
    return resp


@app.route("/", methods=["GET"])
def index():
    return render_template_string(LOGIN_PAGE)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    record = USERS.get(username)
    if not record or record[0] != password:
        return "Login failed: invalid credentials.", 401

    _, role = record

    # Rotate: invalidate any existing session cookie first (anti-fixation)
    old_sid = request.cookies.get("sid")
    if old_sid:
        SESSIONS.pop(old_sid, None)

    sid = create_session(username, role)
    resp = make_response(f"Logged in as {username}. Session initialized.")
    return set_session_cookie(resp, sid)


@app.route("/profile", methods=["GET"])
def profile():
    sid, sess = get_session()
    if not sess:
        return "Not logged in or session expired.", 401
    return f"Welcome to your profile, {sess['username']}! (role: {sess['role']})"


@app.route("/admin", methods=["GET"])
def admin():
    sid, sess = get_session()
    if not sess:
        return "Not logged in or session expired.", 401
    if sess["role"] != "admin":
        return "Forbidden: admin role required.", 403
    return f"ADMIN PANEL — Access granted to {sess['username']}."


@app.route("/logout", methods=["POST"])
def logout():
    sid = request.cookies.get("sid")
    if sid:
        SESSIONS.pop(sid, None)
    resp = make_response("Logged out. Session invalidated.")
    resp.delete_cookie("sid", path="/")
    return resp


if __name__ == "__main__":
    print("Starting hardened session app on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
