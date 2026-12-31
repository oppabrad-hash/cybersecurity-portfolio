# 11 — Secure File Upload System

An educational Flask application comparing an intentionally vulnerable file upload endpoint with a hardened, defense-in-depth upload handler.

## What it does
- Runs a local Flask web app on `127.0.0.1:5000`
- Exposes two endpoints:
  - `POST /upload_vulnerable` — **intentionally insecure**: uses raw `file.filename`, no extension allowlist, no size cap, no path containment check
  - `POST /upload_safe` — **hardened**: applies 5 layered defenses
- Displays a simple HTML form at `/` for both endpoints

## Defenses implemented in `/upload_safe`
1. **Extension allowlist:** only `.png`, `.jpg`, `.jpeg`, `.gif`, `.txt` are accepted.
2. **Filename sanitization:** `werkzeug.utils.secure_filename()` strips directory traversal (`../`) and unsafe characters.
3. **Random stored filename:** `secrets.token_hex(8)` + validated extension prevents overwrites and predictable URLs.
4. **File size limit:** `MAX_CONTENT_LENGTH = 1 MB` returns HTTP `413` for oversized uploads.
5. **Path containment check:** resolved save path must stay strictly inside `uploads/`.

## Requirements & setup

    python3 -m venv .venv
    source .venv/bin/activate
    pip install flask

## How to run

    python3 app.py

The app binds only to `http://127.0.0.1:5000`.

## Example: vulnerable upload behavior

### Dangerous `.html` file accepted

    curl -s -X POST http://127.0.0.1:5000/upload_vulnerable -F "file=@/tmp/test_upload.html;filename=page.html"

    [VULNERABLE] Uploaded to: vulnerable_uploads/page.html

### Path traversal via raw filename

    curl -s -X POST http://127.0.0.1:5000/upload_vulnerable -F "file=@/tmp/test_traversal.txt;filename=../escaped.txt"

    [VULNERABLE] Uploaded to: vulnerable_uploads/../escaped.txt

`vulnerable_uploads/../escaped.txt` resolves to `./escaped.txt` in the project root — escaping the upload directory.

## Example: hardened `/upload_safe` behavior

### Allowed `.txt` file

    curl -s -X POST http://127.0.0.1:5000/upload_safe -F "file=@/tmp/safe.txt;filename=safe.txt"

    [SECURE] Uploaded as: 78eb079453c7b3cd.txt (original: safe.txt)

### Disallowed `.html` file

    curl -s -X POST http://127.0.0.1:5000/upload_safe -F "file=@/tmp/bad.html;filename=page.html"

    [SECURE] Rejected: file extension not allowed.

### Path traversal attempt (`../../evil.txt`)

    curl -s -X POST http://127.0.0.1:5000/upload_safe -F "file=@/tmp/safe.txt;filename=../../evil.txt"

    [SECURE] Uploaded as: 31f4035dd0f574d9.txt (original: evil.txt)

Sanitized and stored inside `uploads/`; nothing escaped.

### Oversized file (2 MB > 1 MB limit)

    curl -s -X POST http://127.0.0.1:5000/upload_safe -F "file=@/tmp/big.txt;filename=big.txt"

    [SECURE] Rejected: file exceeds 1 MB limit.

## Security lessons learned
1. **Never trust `file.filename`:** raw filenames can include `../` traversal sequences or absolute paths.
2. **Allowlist over blocklist:** permit only explicitly safe extensions instead of trying to block bad ones.
3. **Randomize stored names:** prevents overwriting existing files and avoids predictable download paths.
4. **Cap upload size:** protects disk space and memory from abuse/DoS.
5. **Verify resolved paths:** `Path.resolve()` + prefix check ensures the final destination stays inside the upload directory.
6. **Do not serve user uploads from executable contexts:** store uploads outside the web root or serve with `Content-Disposition: attachment` and a non-executable origin.
7. **Content-Type and magic bytes:** extension checks alone can be bypassed if a user renames a `.html` file to `.txt`; production systems should also validate MIME types/magic bytes and scan with antivirus.

## Limitations
- Extension allowlist alone does not validate file content (magic bytes/MIME type).
- Stores uploads in a local directory; no cloud object storage or antivirus scanning.
- Single-threaded Flask dev server; no CSRF protection or authentication.

## Ethical note
For educational use only. Run only on `127.0.0.1` with dummy data. Never test upload bypasses against systems without explicit written authorization.
