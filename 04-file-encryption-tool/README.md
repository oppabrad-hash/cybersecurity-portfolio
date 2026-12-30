# 04 — File Encryption Tool

A command-line tool that encrypts and decrypts files using a password-derived key with authenticated encryption.

## What it does
- Encrypts any file into `<filename>.enc`
- Generates a random 16-byte salt per encryption (`os.urandom(16)`)
- Derives a 256-bit key from the password using **PBKDF2-HMAC-SHA256** with 100,000 iterations
- Encrypts and authenticates file contents using **Fernet** (AES-128-CBC + HMAC-SHA256)
- Prepends the salt to the `.enc` file so decryption can re-derive the same key
- Refuses to decrypt if the password is wrong or the file was tampered with (`InvalidToken`)

## Requirements & setup

This project uses the `cryptography` library inside a local virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install cryptography

## How to run

    python3 file_encryptor.py

## Example output

    Encrypt or Decrypt? (e/d): e
    Enter file path: test_secret.txt
    Enter password: MySecret123!
    Encrypted file written to: test_secret.txt.enc

    Encrypt or Decrypt? (e/d): d
    Enter file path: test_secret.txt.enc
    Enter password: MySecret123!
    Decrypted file written to: test_secret.txt.dec

Wrong password attempt:

    Encrypt or Decrypt? (e/d): d
    Enter file path: test_secret.txt.enc
    Enter password: wrongpass
    Error: Decryption failed: wrong password or corrupted file.

## File format of `.enc`
- First 16 bytes: random salt
- Remaining bytes: Fernet token (version, timestamp, IV, ciphertext, HMAC tag)

## Security lessons learned
1. **Encryption vs hashing:** Hashing is one-way (Project 07/10); encryption is two-way and requires a key.
2. **Passwords are not keys:** A human password must be stretched into a cryptographic key using a KDF like PBKDF2, scrypt, or Argon2.
3. **Unique salt per file:** A random salt ensures encrypting the same file/password twice produces completely different ciphertext.
4. **Authenticated encryption:** Fernet includes an HMAC tag. If an attacker modifies even one byte of the ciphertext, decryption fails instead of returning corrupted plaintext.
5. **Salt is not secret:** Like in password hashing, the salt is stored alongside the ciphertext; security rests on the password and KDF cost.
6. **Never commit secrets or `.venv`:** `.gitignore` excludes `.venv/`, `*.enc`, and test plaintext files.

## Limitations
- Reads the entire file into memory; very large files would need chunked streaming encryption.
- Password is typed interactively via `input()` rather than hidden with `getpass`.
- Does not enforce password strength (see Project 01).
- Uses a simple `<file>.enc` format with prepended raw salt instead of a standardized format like age or GPG.

## Ethical note
For educational purposes only. Do not use as a replacement for audited full-disk or production encryption tools.
