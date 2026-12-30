import hashlib
import os


def hash_text(text, algorithm="sha256"):
    """Return the hex digest of a string."""
    data = text.encode("utf-8")
    h = hashlib.new(algorithm)
    h.update(data)
    return h.hexdigest()


def hash_file(filepath, algorithm="sha256"):
    """Return the hex digest of a file's contents."""
    h = hashlib.new(algorithm)
    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            h.update(chunk)
    return h.hexdigest()


def main():
    print("1. Hash text")
    print("2. Hash a file")
    choice = input("Choose (1/2): ").strip()

    if choice == "1":
        text = input("Enter text to hash: ")
        for algo in ("md5", "sha1", "sha256"):
            digest = hash_text(text, algo)
            print(f"{algo.upper():6} ({len(digest)} chars): {digest}")

    elif choice == "2":
        filepath = input("Enter file path: ").strip()
        if not os.path.isfile(filepath):
            print("File not found.")
            return
        for algo in ("md5", "sha1", "sha256"):
            digest = hash_file(filepath, algo)
            print(f"{algo.upper():6} ({len(digest)} chars): {digest}")

    else:
        print("Invalid choice.")


if __name__ == "__main__":
    main()
