# 07 — Login System with Hashing

A command-line authentication demo showing how to store and verify passwords securely without ever storing plaintext.

## What it does
- Registers users and generates a random 16-byte salt per user (`secrets.token_hex(16)`)
- Derives password hashes with **PBKDF2-HMAC-SHA256** and 100,000 iterations (`hashlib.pbkdf2_hmac`)
- Stores only `username`, `salt`, and `password_hash` in `users.json` (never the plaintext password)
- Verifies logins by re-hashing the typed password with the stored salt and comparing digests using `hmac.compare_digest`
- Persists registered users across runs via a JSON file (excluded from Git via `.gitignore`)

## How to run

    python3 login_system.py

## Example output

    === Menu ===
    1. Register
    2. Login
    3. Quit
    Choose (1/2/3): 1
    Choose a username: brad
    Choose a password: MySecret123!
    User 'brad' registered and saved.

    === Menu ===
    1. Register
    2. Login
    3. Quit
    Choose (1/2/3): 2
    Username: brad
    Password: MySecret123!
    Login successful!

## Example stored data (`users.json`)

    {
      "brad": {
        "username": "brad",
        "salt": "be42ae5f222dfcbbf44a26e3c2aeff4a",
        "password_hash": "055191ebe87c9efccb528b48179de359fa2a29d6625361fdcc9f06efc27b9021"
      }
    }

Notice there is **no plaintext password** stored anywhere.

## Why each security choice matters

1. **Random per-user salt (`secrets.token_hex`)**  
   Two users with the same password get completely different hashes. This defeats precomputed rainbow tables.

2. **Slow key derivation (PBKDF2, 100,000 iterations)**  
   A fast hash like SHA-256 alone lets attackers test billions of guesses per second. PBKDF2 deliberately makes each guess expensive, slowing brute-force attempts.

3. **No decryption on login**  
   The stored hash is never reversed. Verification re-hashes the submitted password with the stored salt and compares the two digests.

4. **Constant-time comparison (`hmac.compare_digest`)**  
   Regular `==` comparison returns early at the first mismatched character, which can leak timing information. `compare_digest` takes constant time.

5. **Separate salt + hash storage**  
   The salt is not secret and is stored alongside the hash; the security relies on the password's strength and the derivation cost, not on hiding the salt.

6. **Credential files ignored by Git**  
   `.gitignore` excludes `users.json` so test credentials are never committed to the public repository.

## Security lessons learned
- Passwords must never be stored in plaintext or with reversible encryption.
- Hashing alone is not enough — you need a unique salt per user and a slow KDF (PBKDF2, bcrypt, scrypt, or Argon2).
- Login verification is a comparison of derived hashes, not a decryption step.
- Timing-safe comparison matters when comparing secrets.
- Authentication systems should also consider rate limiting, account lockout, and dummy hashing for unknown users so timing does not reveal whether a username exists.

## Limitations
- Users are stored in a local JSON file, not a real database.
- No rate limiting or account lockout against brute-force attempts.
- Uses PBKDF2-HMAC-SHA256 for standard-library portability; Argon2id or bcrypt are often preferred in production.
- Unknown-usernames return early without performing a dummy hash, which could leak username existence via timing in a real network service.

## Ethical note
For educational purposes only. Do not use this as a production authentication system.
