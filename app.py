from flask import Flask, render_template, request, jsonify
import re
import hashlib
import requests
import math

app = Flask(__name__)

COMMON_PASSWORDS = {
    "password", "123456", "qwerty", "111111", "abc123", "letmein"
}

def calc_entropy(password: str) -> float:
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"\d", password):
        charset += 10
    if re.search(r"[^A-Za-z0-9]", password):
        charset += 32
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)

def hibp_pwned_count(password: str) -> int:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp = requests.get(url, timeout=5)
    if resp.status_code != 200:
        return 0
    for line in resp.text.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return int(count)
    return 0

def analyze_password(pw: str) -> dict:
    feedback = []
    length = len(pw)

    if length < 12:
        feedback.append("Use at least 12 characters.")
    if not re.search(r"[a-z]", pw):
        feedback.append("Add lowercase letters.")
    if not re.search(r"[A-Z]", pw):
        feedback.append("Add uppercase letters.")
    if not re.search(r"\d", pw):
        feedback.append("Include digits.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        feedback.append("Include special characters.")
    if re.search(r"(.)\1{2,}", pw):
        feedback.append("Avoid repeating the same character many times.")
    if pw.lower() in COMMON_PASSWORDS:
        feedback.append("Avoid common passwords.")

    entropy = calc_entropy(pw)
    pwned = hibp_pwned_count(pw)

    score = 0
    if length >= 12:
        score += 1
    if length >= 16:
        score += 1
    if entropy >= 50:
        score += 1
    if entropy >= 70:
        score += 1
    if pwned == 0:
        score += 1
    else:
        feedback.append(f"This password appeared {pwned} times in data breaches.")

    if score <= 1:
        rating = "Very Weak"
    elif score == 2:
        rating = "Weak"
    elif score == 3:
        rating = "Medium"
    elif score == 4:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return {
        "length": length,
        "entropy": round(entropy, 2),
        "pwned_count": pwned,
        "score": score,
        "rating": rating,
        "feedback": feedback
    }

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json()
    pw = data.get("password", "")
    result = analyze_password(pw)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)
