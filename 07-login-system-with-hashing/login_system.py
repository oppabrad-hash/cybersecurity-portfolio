import hashlib
import hmac
import json
import os
import secrets

ITERATIONS = 100_000
USERS_FILE = "users.json"


def make_salt():
    """Generate a random 16-byte salt as hex."""
    return secrets.token_hex(16)


def hash_password(password, salt):
    """Derive a PBKDF2-HMAC-SHA256 hash using the given salt."""
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        ITERATIONS,
    )
    return dk.hex()


def load_users():
    """Load the users dictionary from disk."""
    if not os.path.isfile(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users):
    """Write the users dictionary to disk."""
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def register(username, password):
    """Create a user record with a unique salt and password hash."""
    salt = make_salt()
    pw_hash = hash_password(password, salt)
    return {
        "username": username,
        "salt": salt,
        "password_hash": pw_hash,
    }


def verify_password(password, record):
    """Check if a password matches a stored user record."""
    candidate_hash = hash_password(password, record["salt"])
    return hmac.compare_digest(candidate_hash, record["password_hash"])


def main():
    users = load_users()

    while True:
        print("\n=== Menu ===")
        print("1. Register")
        print("2. Login")
        print("3. Quit")
        choice = input("Choose (1/2/3): ").strip()

        if choice == "3":
            print("Goodbye.")
            break

        if choice == "1":
            username = input("Choose a username: ").strip()
            if username in users:
                print("Username already exists.")
                continue
            password = input("Choose a password: ")
            users[username] = register(username, password)
            save_users(users)
            print(f"User '{username}' registered and saved.")

        elif choice == "2":
            username = input("Username: ").strip()
            password = input("Password: ")
            record = users.get(username)
            if record is None:
                print("Login failed: unknown user.")
                continue
            if verify_password(password, record):
                print("Login successful!")
            else:
                print("Login failed: incorrect password.")

        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()
