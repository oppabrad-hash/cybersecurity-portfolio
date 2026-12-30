def shift_char(ch, shift):
    """Shift one letter by 'shift' positions, keeping case."""
    if ch.isupper():
        return chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
    if ch.islower():
        return chr((ord(ch) - ord('a') + shift) % 26 + ord('a'))
    return ch  # spaces, punctuation, digits stay the same


def encrypt(text, shift):
    """Encrypt a whole string."""
    return "".join(shift_char(ch, shift) for ch in text)


def decrypt(text, shift):
    """Decrypt a whole string by reversing the shift."""
    return "".join(shift_char(ch, -shift) for ch in text)


def brute_force(text):
    """Print all 25 possible decryptions."""
    print("\nBrute-force results (all 25 shifts):")
    for shift in range(1, 26):
        print(f"  Shift {shift:2d}: {decrypt(text, shift)}")


def main():
    print("Choose a mode:")
    print("  e = Encrypt")
    print("  d = Decrypt")
    print("  b = Brute force")

    mode = input("Mode (e/d/b): ").strip().lower()
    text = input("Enter text: ")

    if mode == "b":
        brute_force(text)
        return

    if mode not in ("e", "d"):
        print("Invalid choice. Use e, d, or b.")
        return

    try:
        shift = int(input("Enter shift (1-25): ")) % 26
    except ValueError:
        print("Shift must be a whole number.")
        return

    if mode == "e":
        print("Encrypted:", encrypt(text, shift))
    else:
        print("Decrypted:", decrypt(text, shift))


if __name__ == "__main__":
    main()
