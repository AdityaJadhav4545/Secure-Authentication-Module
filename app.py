from flask import Flask, render_template, request, redirect, session, jsonify
from auth_server import authenticate, validate_session
import random
import os
import secrets

# ✅ CREATE APP FIRST (IMPORTANT)
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

# Temporary OTP storage
otp_store = {}

# ─── LOGIN ─────────────────────────────────────────────
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        token = authenticate(username, password)

        if token:
            otp = str(random.randint(100000, 999999))
            otp_store[username] = otp

            print(f"[DEBUG OTP for {username}]: {otp}")

            session["temp_user"] = username
            session["temp_token"] = token

            return redirect("/otp")

        return "❌ Login Failed"

    return render_template("login.html")


# ─── OTP ─────────────────────────────────────────────
@app.route("/otp", methods=["GET", "POST"])
def otp():
    if "temp_user" not in session:
        return redirect("/")

    username = session["temp_user"]

    if request.method == "POST":
        user_otp = request.form["otp"]

        if otp_store.get(username) == user_otp:
            session["token"] = session["temp_token"]

            session.pop("temp_user", None)
            session.pop("temp_token", None)
            otp_store.pop(username, None)

            return redirect("/dashboard")

        return "❌ Invalid OTP"

    return render_template("otp.html")


# ─── DASHBOARD ─────────────────────────────────────────
@app.route("/dashboard")
def dashboard():
    token = session.get("token")

    if not token:
        return redirect("/")

    user_session = validate_session(token)

    if not user_session:
        return redirect("/")

    return render_template("dashboard.html",
                           user=user_session.username,
                           role=user_session.role)


# ─── SYSTEM INFO ───────────────────────────────────────
@app.route("/system")
def system_info():
    token = session.get("token")
    user_session = validate_session(token)

    if not user_session:
        return redirect("/")

    info = {
        "OS": os.name,
        "Current Directory": os.getcwd(),
    }

    return render_template("system.html", info=info)


# ─── COMMAND EXECUTION ─────────────────────────────────
@app.route("/run", methods=["POST"])
def run_command():
    token = session.get("token")
    user_session = validate_session(token)

    if not user_session:
        return jsonify({"error": "Unauthorized"})

    if user_session.role != "admin":
        return jsonify({"error": "Permission denied"})

    cmd = request.form["command"]

    try:
        output = os.popen(cmd).read()
        return jsonify({"output": output})
    except Exception as e:
        return jsonify({"error": str(e)})


# ─── LOGOUT ───────────────────────────────────────────
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# ─── RUN APP ──────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True)