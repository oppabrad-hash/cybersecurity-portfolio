# 03 — Caesar Cipher Tool

A command-line tool that encrypts, decrypts, and brute-forces classical Caesar cipher text.

## What it does
- Encrypts text using a shift key (1–25)
- Decrypts text when the shift is known
- Brute-forces ciphertext by printing all 25 possible shifts
- Preserves letter case and leaves spaces, digits, and punctuation unchanged

## How to run

    python3 caesar_cipher.py

## Example output

    Choose a mode:
      e = Encrypt
      d = Decrypt
      b = Brute force
    Mode (e/d/b): b
    Enter text: khoor, zruog!

    Brute-force results (all 25 shifts):
      Shift  1: jgnnq, yqtnf!
      Shift  2: ifmmp, xpsme!
      Shift  3: hello, world!
      ...
      Shift 25: lipps, asvph!

## Security lessons learned
1. **Tiny key space:** A Caesar cipher has only 25 possible keys, so brute-forcing takes at most 25 guesses.
2. **Brute force is trivial:** No specialized hardware or math is needed to break it.
3. **Frequency analysis:** In longer messages, letter frequency patterns survive the shift and reveal the key.
4. **Kerckhoffs's principle:** Security must rely on the secrecy of the key, never the secrecy of the algorithm.
5. **Not modern cryptography:** Real encryption (like AES) uses huge key spaces (e.g., 2^256) and diffusion.

## Limitations
- English alphabet only (A–Z / a–z)
- No automated English-scoring to pick the best brute-force candidate
- Educational tool only — never use for real data protection

## Ethical note
Built for educational purposes and classical cryptography study.
