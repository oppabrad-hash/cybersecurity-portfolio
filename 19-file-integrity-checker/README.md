# 19 — File Integrity Checker

A Python CLI tool that creates a SHA-256 baseline of a directory and verifies files against it to detect tampering, added files, or deletions.

## What it does
- **Build baseline:** Scans a target directory recursively, computes SHA-256 hashes (chunked reading in 8192-byte blocks), and saves them to `baseline.json`
- **Verify integrity:** Re-hashes the directory and compares against `baseline.json` to report:
  - `[MODIFIED]` — file exists in both, but hash changed
  - `[ADDED]` — file exists now but was not in baseline
  - `[DELETED]` — file was in baseline but is now missing
  - `unchanged` — count of files matching the baseline exactly
- Uses only the Python standard library (`hashlib`, `json`, `pathlib`)

## How to run

    python3 integrity_checker.py

## Example workflow

### 1. Build baseline

    === File Integrity Checker ===
    1. Build baseline
    2. Verify against baseline
    Choose (1/2): 1
    Directory to baseline [monitored_dir]: monitored_dir

    Baseline created: baseline.json
    Target directory: /home/brad/projects/cybersecurity-portfolio/19-file-integrity-checker/monitored_dir
    Files hashed    : 2
      435a6f1e97680dea...  config.txt
      0848b2116651e723...  sub/notes.txt

### 2. Verify when untouched

    Choose (1/2): 2
    Directory to verify [monitored_dir]: monitored_dir

    --- Integrity Verification Results ---
    Unchanged files : 2

    All files match baseline. No tampering detected.

### 3. Detect tampering (modified, added, deleted)

After modifying `config.txt`, adding `backdoor.txt`, and deleting `sub/notes.txt`:

    --- Integrity Verification Results ---
    Unchanged files : 0

    [MODIFIED] (1):
      [!] config.txt

    [ADDED] (1):
      [+] backdoor.txt

    [DELETED] (1):
      [-] sub/notes.txt

    WARNING: Integrity differences detected!

## Security lessons learned
1. **Avalanche effect in practice:** Changing `config.txt` from `config_v1=true` to `config_v2=tampered` completely changed its SHA-256 digest.
2. **Detecting all three tamper classes:** File integrity monitoring (FIM) must catch not only edits, but also planted new files and removed files.
3. **Relative paths in baselines:** Storing paths relative to the monitored root prevents path portability issues and avoids leaking absolute local paths in baseline records (though `baseline.json` is also kept out of Git).
4. **Chunked hashing:** Hashing in 8192-byte chunks handles large files without exhausting memory.
5. **Baseline trust:** The baseline itself must be protected (read-only storage, signed, or hashed externally); otherwise an attacker could update `baseline.json` after tampering.

## Limitations
- Baseline is stored as a local plain JSON file; an attacker with write access could also alter the baseline (production FIM stores baselines off-host or signs them).
- No timestamps, permissions/ownership metadata, or symlink tracking.
- Scans the full directory each run; large trees benefit from incremental watches (`inotify`).

## Ethical note
For educational and defensive integrity-monitoring purposes only. Monitor only files and systems you own or are authorized to manage.
