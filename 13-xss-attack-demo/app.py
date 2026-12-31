"""
XSS Attack Demo App (educational).
Shows a vulnerable endpoint (/) alongside a safe, HTML-escaped endpoint (/safe).
Runs on 127.0.0.1 only.
"""

from html import escape
from flask import Flask, request, make_response

app = Flask(__name__)
COMMENTS = ["Welcome to the guestbook!"]


def page_html(title, comments, form_action, escaped=False):
    if escaped:
        items_html = "".join(f"<li>{escape(c, quote=True)}</li>" for c in comments)
        note = "Output is HTML-escaped (safe). Try the same payloads here."
    else:
        # INTENTIONALLY VULNERABLE: raw interpolation into HTML
        items_html = "".join(f"<li>{c}</li>" for c in comments)
        note = "Raw HTML output (vulnerable). Try: <script>alert('XSS')</script> or <img src=x onerror=alert(1)>"

    return f"""
    <!doctype html>
    <html>
    <head><title>{title}</title></head>
    <body style="font-family: sans-serif; max-width: 700px; margin: 40px auto;">
      <h2>{title}</h2>
      <p><a href="/">Vulnerable page</a> | <a href="/safe">Safe page</a></p>
      <form method="POST" action="{form_action}">
        <input name="comment" style="width: 75%;" placeholder="Leave a comment..." autocomplete="off">
        <button type="submit">Post</button>
      </form>
      <h3>Comments</h3>
      <ul>{items_html}</ul>
      <p style="color:#555;font-size:13px;">{note}</p>
    </body>
    </html>
    """


@app.route("/", methods=["GET"])
def index_vulnerable():
    return page_html("Vulnerable Guestbook (Educational)", COMMENTS, "/comment", escaped=False)


@app.route("/comment", methods=["POST"])
def add_comment_vulnerable():
    comment = request.form.get("comment", "").strip()
    if comment:
        COMMENTS.append(comment)
    return index_vulnerable()


@app.route("/safe", methods=["GET"])
def index_safe():
    html = page_html("Safe Guestbook (Escaped Output)", COMMENTS, "/comment_safe", escaped=True)
    resp = make_response(html)
    # Defense in depth: block inline scripts even if an injection happened
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp


@app.route("/comment_safe", methods=["POST"])
def add_comment_safe():
    comment = request.form.get("comment", "").strip()
    if comment:
        COMMENTS.append(comment)
    return index_safe()


if __name__ == "__main__":
    print("Starting XSS demo app on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
