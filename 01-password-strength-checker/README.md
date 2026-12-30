# 01 — Password Strength Checker

A command-line tool that evaluates password strength and gives actionable feedback.

## What it does
- Prompts for a password without echoing it to the terminal (`getpass`)
- Checks length (minimum 8, bonus for 12+) and character diversity (lowercase, uppercase, digits, symbols)
- Flags a list of 20 common weak passwords
- Produces a score out of 6 and a strength rating (Weak / Medium / Strong)
- **Never stores, logs, or transmits the password**

## How to run

    python3 password_checker.py

## Example output

    Enter a password to check:

    Score: 5 / 6
    Strength: Strong

    Feedback:
      - Length OK (8-11 chars) - 12+ is stronger

## Security lessons learned
1. **Never echo passwords.** `getpass` hides input so it isn't visible on screen or saved in shell history.
2. **Never store passwords.** The script prints only the score and feedback; the password is discarded after evaluation.
3. **Common passwords are a major risk.** Even a complex-looking string is immediately weak if it appears on a breach list.
4. **Length beats complexity.** A 12+ character passphrase adds more resistance than minimal-length complexity rules.
5. **Scoring is heuristic.** Production strength meters (e.g., zxcvbn) use dictionary matching and pattern analysis.

## Limitations
- Common-password list has only 20 entries. Real systems check against millions of breached passwords (e.g., HaveIBeenPwned).
- Does not detect keyboard walks (e.g., `qwerty123`) or leetspeak dictionary words.
- Score is an educational heuristic, not a guarantee of crack resistance.

## Ethical note
For educational use only. Do not use this tool to evaluate passwords you do not own.
