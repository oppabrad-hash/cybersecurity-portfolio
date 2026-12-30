# 10 — Hash Generator Tool

A command-line tool that generates cryptographic hashes for text and files using MD5, SHA-1, and SHA-256.

## What it does
- Hashes a user-provided string or file with MD5, SHA-1, and SHA-256
- Displays the hex digest and its character length (32 / 40 / 64 chars)
- Reads files in 4096-byte chunks so large files can be hashed without loading them fully into memory
- Shows how cryptographic hash functions behave deterministically and one-way

## How to run

    python3 hash_generator.py

## Example output

    1. Hash text
    2. Hash a file
    Choose (1/2): 1
    Enter text to hash: hello
    MD5    (32 chars): 5d41402abc4b2a76b9719d911017c592
    SHA1   (40 chars): aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d
    SHA256 (64 chars): 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824

## The Avalanche Effect
A secure cryptographic hash function must produce a completely different digest when even a single bit of the input changes.

Example from testing:
- `hello`      → `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824`
- `Hello`      → `185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969`
- `hello ` (trailing space) → `5e3235a8346e5a4585f8c58562f5052b8fe26a3bb122e1e96c76784964dfc461`

Changing a single character (or adding an invisible space) scrambles roughly half the output bits. This makes hashes useful for detecting accidental or malicious file tampering.

## Security lessons learned
1. **Deterministic:** The same input always produces the exact same hash.
2. **One-way (pre-image resistance):** You cannot reverse a hash to recover the original input.
3. **Avalanche effect:** Tiny input changes cause massive, unpredictable output changes.
4. **Algorithm strength matters:** MD5 (128-bit) and SHA-1 (160-bit) are deprecated for security because practical collision attacks exist. Use SHA-256 or stronger.
5. **Chunked file reading:** Hashing large files in chunks prevents memory exhaustion.
6. **Integrity, not encryption:** Hashing does not hide data; it verifies data has not changed.

## Limitations
- MD5 and SHA-1 are included for educational comparison only — do not use them for passwords or signatures.
- Unsalted raw hashes are not safe for storing passwords (use Argon2, bcrypt, or PBKDF2 instead).
- Does not fetch or verify remote checksums automatically.

## Ethical note
Built for educational and integrity-verification purposes only.
