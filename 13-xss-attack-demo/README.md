# 13 — XSS Attack Demo

An educational Flask application demonstrating Cross-Site Scripting (XSS) through raw HTML interpolation versus safe output encoding with `html.escape()` and a Content-Security-Policy header.

## What it does
- Runs a local Flask guestbook app on `127.0.0.1:5000`
- Exposes two views:
  - `/` — **vulnerable**, inserts comments directly into HTML with f-strings
  - `/safe` — **secure**, escapes comment text with `html.escape(..., quote=True)` and sends `Content-Security-Policy: default-src 'self'`
- Accepts comments via `POST /comment` and `POST /comment_safe`
- Stores comments in memory for the lifetime of the process

## Requirements & setup

    python3 -m venv .venv
    source .venv/bin/activate
    pip install flask

## How to run

    python3 app.py

The app binds only to `http://127.0.0.1:5000`.

## Example payloads and results

### Posting a normal comment

    curl -s -X POST http://127.0.0.1:5000/comment -d "comment=Normal message"

### Posting an XSS script payload

    curl -s -X POST http://127.0.0.1:5000/comment --data-urlencode "comment=<script>alert('XSS')</script>" > /dev/null

### Checking the vulnerable endpoint (`/`)

    curl -s http://127.0.0.1:5000/ | grep -o '<li>.*</li>'

Output contains raw executable markup:

    <li><script>alert('XSS')</script></li>

### Checking the secure endpoint (`/safe`)

    curl -s -D - http://127.0.0.1:5000/safe | grep -Ei 'Content-Security-Policy|<li>'

Output shows the CSP header and escaped entities:

    Content-Security-Policy: default-src 'self'
    <ul><li>Welcome to the guestbook!</li>...<li>&lt;script&gt;alert(&#x27;XSS&#x27;)&lt;/script&gt;</li></ul>

## Why each defense matters

1. **Context-aware output encoding (`html.escape`):**
   Converts `<`, `>`, `&`, `'`, `"` into harmless HTML entities so browsers display text instead of parsing markup.
2. **Escaping beats blacklists:**
   Filters that only strip `<script>` can be bypassed with `<img src=x onerror=alert(1)>`, `<svg onload=...>`, or event handlers. Encoding all untrusted output stops tag and attribute injection altogether.
3. **Content-Security-Policy (`default-src 'self'`):**
   Defense in depth: instructs the browser to refuse inline script execution even if an output-escaping bug occurs.
4. **Templates vs f-strings:**
   Jinja2 auto-escapes by default inside `.html` templates; manual f-string HTML construction bypasses that protection.

## Security lessons learned
- **Stored XSS persists:** Once a malicious comment is stored in memory, every visitor to `/` gets the payload executed in their browser.
- **Reflected vs stored vs DOM-based XSS:** This demo shows stored XSS (persisted in `COMMENTS` and reflected on page load).
- **XSS impact:** Session cookie theft (if not HttpOnly), credential phishing, UI redressing, and performing actions as the victim.
- **Defense in depth:** Output encoding + CSP + HttpOnly cookies + input validation.

## Limitations
- In-memory comment storage; resets when the server restarts.
- No authentication or database; comments are global for the process.
- Does not demonstrate DOM-based XSS or sanitization with allowlisted HTML (e.g., Bleach).

## Ethical note
For educational use only. Run only on `127.0.0.1` with dummy data. Never test XSS payloads against applications without explicit written authorization.
