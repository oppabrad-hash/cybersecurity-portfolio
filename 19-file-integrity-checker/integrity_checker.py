"""
File Integrity Checker (educational).
Builds a SHA-256 baseline for a directory and verifies files against it,
detecting modified, added, and deleted files.
"""

import hashlib
import json
import sys
from pathlib import Path

BASELINE_FILE = "baseline.json"


def sha256_file(filepath):
    """Return the SHA-256 hex digest of a file (read in chunks)."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()


def scan_directory(target_dir):
    """Return {relative_path: sha256} for all regular files under target_dir."""
    root = Path(target_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Directory not found: {target_dir}")

    hashes = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = str(path.relative_to(root))
            hashes[rel] = sha256_file(path)
    return hashes


def build_baseline(target_dir, output_file=BASELINE_FILE):
    """Compute hashes and save baseline JSON."""
    hashes = scan_directory(target_dir)
    payload = {
        "target_dir": str(Path(target_dir).resolve()),
        "file_count": len(hashes),
        "files": hashes,
    }
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
    return payload


def verify_directory(target_dir, baseline_file=BASELINE_FILE):
    """Compare current directory hashes against saved baseline."""
    with open(baseline_file, "r", encoding="utf-8") as f:
        baseline = json.load(f)

    old_hashes = baseline["files"]
    new_hashes = scan_directory(target_dir)

    old_keys = set(old_hashes.keys())
    new_keys = set(new_hashes.keys())

    modified = []
    for rel in sorted(old_keys & new_keys):
        if old_hashes[rel] != new_hashes[rel]:
            modified.append(rel)

    added = sorted(new_keys - old_keys)
    deleted = sorted(old_keys - new_keys)

    return {
        "modified": modified,
        "added": added,
        "deleted": deleted,
        "unchanged": len(old_keys & new_keys) - len(modified),
    }


def print_verification(result):
    print("\n--- Integrity Verification Results ---")
    print(f"Unchanged files : {result['unchanged']}")

    if result["modified"]:
        print(f"\n[MODIFIED] ({len(result['modified'])}):")
        for rel in result["modified"]:
            print(f"  [!] {rel}")

    if result["added"]:
        print(f"\n[ADDED] ({len(result['added'])}):")
        for rel in result["added"]:
            print(f"  [+] {rel}")

    if result["deleted"]:
        print(f"\n[DELETED] ({len(result['deleted'])}):")
        for rel in result["deleted"]:
            print(f"  [-] {rel}")

    if not (result["modified"] or result["added"] or result["deleted"]):
        print("\nAll files match baseline. No tampering detected.")
    else:
        print("\nWARNING: Integrity differences detected!")


def main():
    print("=== File Integrity Checker ===")
    print("1. Build baseline")
    print("2. Verify against baseline")
    choice = input("Choose (1/2): ").strip()

    if choice == "1":
        target = input("Directory to baseline [monitored_dir]: ").strip() or "monitored_dir"
        try:
            payload = build_baseline(target)
        except FileNotFoundError as err:
            print("Error:", err)
            return

        print(f"\nBaseline created: {BASELINE_FILE}")
        print(f"Target directory: {payload['target_dir']}")
        print(f"Files hashed    : {payload['file_count']}")
        for rel, digest in payload["files"].items():
            print(f"  {digest[:16]}...  {rel}")

    elif choice == "2":
        target = input("Directory to verify [monitored_dir]: ").strip() or "monitored_dir"
        try:
            result = verify_directory(target)
        except FileNotFoundError as err:
            print("Error:", err)
            return

        print_verification(result)

    else:
        print("Invalid choice.")


if __name__ == "__main__":
    main()
