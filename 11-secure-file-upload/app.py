"""
Secure File Upload Demo (educational).
Compares an intentionally vulnerable endpoint (/upload_vulnerable)
with a hardened endpoint (/upload_safe).
Runs on 127.0.0.1 only.
"""

import os
import secrets
from pathlib import Path
from flask import Flask, request, render_template_string
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Defense 4: reject requests larger than 1 MB
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

VULN_DIR = Path("vulnerable_uploads")
SAFE_DIR = Path("uploads")
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".txt"}

VULN_DIR.mkdir(exist_ok=True)
SAFE_DIR.mkdir(exist_ok=True)

INDEX_PAGE = """
<!doctype html>
<html>
<head><title>File Upload Demo</title></head>
<body style="font-family: sans-serif; max-width: 650px; margin: 40px auto;">
  <h2>File Upload Security Demo (Educational)</h2>

  <h3>Vulnerable Upload (/upload_vulnerable)</h3>
  <form method="POST" action="/upload_vulnerable" enctype="multipart/form-data">
    <input type="file" name="file">
    <button type="submit">Upload (Vulnerable)</button>
  </form>

  <hr>

  <h3>Secure Upload (/upload_safe)</h3>
  <p style="font-size:13px;color:#555;">
    Allowlist: .png .jpg .jpeg .gif .txt | Max size: 1 MB | Random stored name
  </p>
  <form method="POST" action="/upload_safe" enctype="multipart/form-data">
    <input type="file" name="file">
    <button type="submit">Upload (Secure)</button>
  </form>
</body>
</html>
"""


def allowed_file(filename):
    ext = Path(filename).suffix.lower()
    return ext in ALLOWED_EXTENSIONS


@app.route("/", methods=["GET"])
def index():
    return render_template_string(INDEX_PAGE)


@app.route("/upload_vulnerable", methods=["POST"])
def upload_vulnerable():
    file = request.files.get("file")
    if not file or file.filename == "":
        return "No file selected.", 400

    # INTENTIONALLY VULNERABLE: raw filename, no allowlist, no containment check
    save_path = os.path.join(VULN_DIR, file.filename)
    file.save(save_path)
    return f"[VULNERABLE] Uploaded to: {save_path}"


@app.route("/upload_safe", methods=["POST"])
def upload_safe():
    file = request.files.get("file")
    if not file or file.filename == "":
        return "[SECURE] No file selected.", 400

    # Defense 1: extension allowlist
    if not allowed_file(file.filename):
        return "[SECURE] Rejected: file extension not allowed.", 400

    # Defense 2: sanitize filename (strips ../ and odd chars)
    clean_name = secure_filename(file.filename)
    ext = Path(clean_name).suffix.lower()

    # Defense 3: random stored filename
    stored_name = f"{secrets.token_hex(8)}{ext}"
    save_path = (SAFE_DIR / stored_name).resolve()

    # Defense 5: ensure final path is strictly inside SAFE_DIR
    if not str(save_path).startswith(str(SAFE_DIR.resolve()) + os.sep):
        return "[SECURE] Rejected: invalid path.", 400

    file.save(save_path)
    return f"[SECURE] Uploaded as: {stored_name} (original: {clean_name})"


@app.errorhandler(413)
def too_large(err):
    return "[SECURE] Rejected: file exceeds 1 MB limit.", 413


if __name__ == "__main__":
    print("Starting upload demo app on http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
