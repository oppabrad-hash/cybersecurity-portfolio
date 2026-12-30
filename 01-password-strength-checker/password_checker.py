import getpass
import string

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "password1", "111111", "123456789", "letmein", "welcome",
    "admin", "iloveyou", "monkey", "dragon", "football",
    "1234567", "sunshine", "master", "123123", "shadow",
}


def check_password(password):
    """Return (score, feedback_list) for a password."""
    score = 0
    feedback = []

    # --- Length ---
    if len(password) < 8:
        feedback.append("Too short (minimum 8 characters)")
    elif len(password) < 12:
        score += 1
        feedback.append("Length OK (8-11 chars) - 12+ is stronger")
    else:
        score += 2
        feedback.append("Good length (12+ characters)")

    # --- Character types ---
    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add a lowercase letter")

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add an uppercase letter")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add a digit")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("Add a symbol (e.g. ! @ # $)")

    # --- Common password check ---
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("This is a common password - do not use it")

    return score, feedback


def main():
    password = getpass.getpass("Enter a password to check: ")
    score, feedback = check_password(password)

    print("\nScore:", score, "/ 6")

    if score >= 5:
        print("Strength: Strong")
    elif score >= 3:
        print("Strength: Medium")
    else:
        print("Strength: Weak")

    print("\nFeedback:")
    for item in feedback:
        print("  -", item)


if __name__ == "__main__":
    main()
