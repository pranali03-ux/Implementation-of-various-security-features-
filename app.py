from flask import Flask, render_template, request
import hashlib # for hashing
import secrets # for random salt 
import string
import json  # storing passwords 
import os

app = Flask(__name__)

user_files = "users.json"

def load_users():  # Load users

    if not os.path.exists(user_files):
        return {}

    with open(user_files, "r") as file:
        return json.load(file)


def save_users(users):  # Save users

    with open(user_files, "w") as file:
        json.dump(users, file, indent=4)


def password_strength(password): # Password strength

    score = 0

    if len(password) >= 8:  
        score += 1

    if any(c.isupper() for c in password):
        score += 1

    if any(c.islower() for c in password):
        score += 1

    if any(c.isdigit() for c in password):
        score += 1

    if any(not c.isalnum() for c in password):
        score += 1

    if score <= 2:
        strength = "Weak"

    elif score == 3:
        strength = "Fair"

    elif score == 4:
        strength = "Strong"

    else:
        strength = "Very Strong"

    return score, strength


def hash_password(password):  # Hash + Salt

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        100000
    )

    return salt.hex(), password_hash.hex()


def verify_password(password, salt, stored_hash):  # Verify password

    salt = bytes.fromhex(salt)

    new_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        100000
    ).hex()

    return secrets.compare_digest(
        new_hash,
        stored_hash
    )


def generate_captcha():  # CAPTCHA

    characters = (
        string.ascii_letters
        + string.digits
        + "@#$%&*"
    )

    return "".join(
        secrets.choice(characters)
        for _ in range(6)
    )






@app.route("/", methods=["GET", "POST"])  # Main page
def index():

    message = ""
    strength = ""
    score = 0

    captcha = generate_captcha()

    if request.method == "POST":

        action = request.form["action"]

        if action == "register":   # REGISTER

            user_id = request.form["user_id"]
            password = request.form["password"]

            score, strength = password_strength(password)

            users = load_users()

            if user_id in users:

                message = "User ID already exists."

            elif score < 4:

                message = (
                    "Password is too weak. "
                    "Please create a stronger password."
                )

            else:

                salt, password_hash = hash_password(password)

                users[user_id] = {
                    "salt": salt,
                    "password_hash": password_hash
                }

                save_users(users)

                message = (
                    "Account created successfully!"
                )


        elif action == "login":     # LOGIN

            user_id = request.form["login_id"]

            password = request.form["login_password"]

            entered_captcha = request.form["captcha"]

            actual_captcha = request.form["actual_captcha"]


            if entered_captcha != actual_captcha:

                message = "Incorrect CAPTCHA."

                captcha = generate_captcha()


            else:

                users = load_users()

                if user_id not in users:

                    message = "Invalid User ID or password."

                else:

                    user = users[user_id]

                    correct = verify_password(
                        password,
                        user["salt"],
                        user["password_hash"]
                    )

                    if correct:

                        message = "Login successful! ✓"

                    else:

                        message = (
                            "Invalid User ID or password."
                        )


    return render_template(
        "index.html",
        message=message,
        strength=strength,
        score=score,
        captcha=captcha
    )


if __name__ == "__main__":
    app.run(debug=True)