"""
File Encryption Tool (educational).
Encrypts and decrypts files using a password-derived key (PBKDF2 + Fernet).
"""

import base64
import os
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 100_000


def derive_key(password, salt):
    """Derive a Fernet key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key_bytes = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key_bytes)


def encrypt_file(filepath, password):
    """Encrypt a file and write <filepath>.enc (salt + encrypted token)."""
    with open(filepath, "rb") as f:
        plaintext = f.read()

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(plaintext)

    out_path = filepath + ".enc"
    with open(out_path, "wb") as f:
        f.write(salt + token)
    return out_path


def decrypt_file(enc_path, password):
    """Decrypt a .enc file back to plaintext bytes."""
    with open(enc_path, "rb") as f:
        blob = f.read()

    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    key = derive_key(password, salt)

    try:
        return Fernet(key).decrypt(token)
    except InvalidToken:
        raise ValueError("Decryption failed: wrong password or corrupted file.")


def main():
    mode = input("Encrypt or Decrypt? (e/d): ").strip().lower()
    filepath = input("Enter file path: ").strip()
    password = input("Enter password: ")

    if mode == "e":
        out = encrypt_file(filepath, password)
        print("Encrypted file written to:", out)
    elif mode == "d":
        try:
            plaintext = decrypt_file(filepath, password)
        except ValueError as err:
            print("Error:", err)
            return
        out_path = filepath[:-4] + ".dec" if filepath.endswith(".enc") else filepath + ".dec"
        with open(out_path, "wb") as f:
            f.write(plaintext)
        print("Decrypted file written to:", out_path)
    else:
        print("Invalid choice. Use e or d.")


if __name__ == "__main__":
    main()
