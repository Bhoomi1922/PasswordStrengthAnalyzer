import re
import math
import random
import string
import bcrypt
import json
import os

PASSWORD_HISTORY_FILE = "password_history.json"

COMMON_PASSWORDS = {
    "password",
    "123456",
    "123456789",
    "qwerty",
    "abc123",
    "admin",
    "welcome",
    "letmein",
    "password123",
    "111111"
}



# Password History Functions


def load_password_history():
    if os.path.exists(PASSWORD_HISTORY_FILE):
        with open(PASSWORD_HISTORY_FILE, "r") as file:
            return json.load(file)
    return []


def save_password_history(history):
    with open(PASSWORD_HISTORY_FILE, "w") as file:
        json.dump(history, file)


def password_reused(password):
    history = load_password_history()

    for stored_hash in history:
        if bcrypt.checkpw(password.encode(), stored_hash.encode()):
            return True

    return False


def save_new_password(password):
    history = load_password_history()

    hashed = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt()
    ).decode()

    history.append(hashed)

    save_password_history(history)



# Entropy Calculation


def calculate_entropy(password):
    charset_size = 0

    if re.search(r"[a-z]", password):
        charset_size += 26

    if re.search(r"[A-Z]", password):
        charset_size += 26

    if re.search(r"\d", password):
        charset_size += 10

    if re.search(r"[^A-Za-z0-9]", password):
        charset_size += 32

    if charset_size == 0:
        return 0

    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)



# Password Suggestions


def generate_strong_password(length=16):
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+?"

    all_chars = lowercase + uppercase + digits + symbols

    password = [
        random.choice(lowercase),
        random.choice(uppercase),
        random.choice(digits),
        random.choice(symbols)
    ]

    for _ in range(length - 4):
        password.append(random.choice(all_chars))

    random.shuffle(password)

    return "".join(password)



# Strength Analysis


def analyze_password(password):
    score = 0
    feedback = []

    # Length
    if len(password) >= 16:
        score += 30
    elif len(password) >= 12:
        score += 20
    elif len(password) >= 8:
        score += 10
    else:
        feedback.append("Password should be at least 8 characters long.")

    # Uppercase
    if re.search(r"[A-Z]", password):
        score += 15
    else:
        feedback.append("Add uppercase letters.")

    # Lowercase
    if re.search(r"[a-z]", password):
        score += 15
    else:
        feedback.append("Add lowercase letters.")

    # Numbers
    if re.search(r"\d", password):
        score += 15
    else:
        feedback.append("Add numbers.")

    # Special Characters
    if re.search(r"[^A-Za-z0-9]", password):
        score += 15
    else:
        feedback.append("Add special characters.")

    # Common Password Check
    if password.lower() in COMMON_PASSWORDS:
        score -= 30
        feedback.append("Password is very common and unsafe.")

    entropy = calculate_entropy(password)

    if score < 40:
        strength = "Weak"
    elif score < 75:
        strength = "Medium"
    else:
        strength = "Strong"

    return {
        "strength": strength,
        "score": max(score, 0),
        "entropy": entropy,
        "feedback": feedback
    }



# Main Program


def main():
    print("=" * 50)
    print("PASSWORD STRENGTH ANALYZER")
    print("=" * 50)

    password = input("\nEnter a password: ")

    # Reuse Check
    if password_reused(password):
        print("\n❌ This password has been used before.")
        print("Choose a different password.")
        return

    result = analyze_password(password)

    print("\n----- Analysis Result -----")
    print(f"Strength : {result['strength']}")
    print(f"Score    : {result['score']}/100")
    print(f"Entropy  : {result['entropy']} bits")

    if result["feedback"]:
        print("\nSuggestions:")
        for item in result["feedback"]:
            print(f"- {item}")

    if result["strength"] != "Strong":
        print("\nRecommended Strong Passwords:")
        for i in range(3):
            print(f"{i+1}. {generate_strong_password()}")

    save_new_password(password)

    print("\n✅ Password stored securely (hashed).")


if __name__ == "__main__":
    main()