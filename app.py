from flask import Flask, render_template, request, redirect, session, url_for, flash
import sqlite3
from werkzeug.security import check_password_hash
from datetime import datetime, timedelta
from database import init_db, add_default_users

app = Flask(__name__)
app.secret_key = "supersecretkey"

init_db()
add_default_users()

admin_whitelist = ["127.0.0.1", "::1"]

# -----------------------------
# Database Helpers
# -----------------------------

def get_db():
    return sqlite3.connect("security.db")


def get_user(username):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT username, password, role FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return user


def log_event(username, ip, event_type):
    conn = get_db()
    cursor = conn.cursor()
    local_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute(
        "INSERT INTO security_logs (username, ip, event_type, timestamp) VALUES (?, ?, ?, ?)",
        (username, ip, event_type, local_time)
    )

    conn.commit()
    conn.close()


# -----------------------------
# VPN Detection
# -----------------------------

def is_vpn_suspected(ip):
    suspicious_prefixes = ("10.", "172.", "192.168.")
    return ip.startswith(suspicious_prefixes)


# -----------------------------
# Blocking System
# -----------------------------

def block_entity(entity_type, value, minutes=2):
    conn = get_db()
    cursor = conn.cursor()
    expiry_time = (datetime.now() + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute(
        "INSERT INTO blocked_entities (type, value, expires_at) VALUES (?, ?, ?)",
        (entity_type, value, expiry_time)
    )

    conn.commit()
    conn.close()


def is_blocked(entity_type, value):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, expires_at FROM blocked_entities WHERE type = ? AND value = ?",
        (entity_type, value)
    )

    result = cursor.fetchone()

    if result:
        expires_at_str = result[1]

        try:
            expires_at = datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            expires_at = datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S.%f")

        if datetime.now() > expires_at:
            cursor.execute("DELETE FROM blocked_entities WHERE id = ?", (result[0],))
            conn.commit()
            conn.close()
            return False

        conn.close()
        return True

    conn.close()
    return False


def count_failed_attempts(username, ip):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT username, ip, timestamp
        FROM security_logs
        WHERE event_type = 'FAILED_LOGIN'
    """)

    rows = cursor.fetchall()
    conn.close()

    user_failures = 0
    ip_failures = 0
    now = datetime.now()

    for row in rows:
        row_username, row_ip, row_timestamp = row

        try:
            log_time = datetime.strptime(row_timestamp, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            log_time = datetime.strptime(row_timestamp, "%Y-%m-%d %H:%M:%S.%f")

        if (now - log_time).total_seconds() <= 300:
            if row_username == username:
                user_failures += 1
            if row_ip == ip:
                ip_failures += 1

    return user_failures, ip_failures


# -----------------------------
# Role Selection
# -----------------------------

@app.route("/")
def home():
    return render_template("role_select.html")


# -----------------------------
# Separate Login Gates
# -----------------------------

@app.route("/login/<role>", methods=["GET", "POST"])
def role_login(role):

    if role not in ["admin", "user"]:
        return "Invalid Role"

    ip = request.remote_addr

    if is_vpn_suspected(ip):
        log_event("UNKNOWN", ip, "VPN_DETECTED")
        flash("⚠ VPN or Proxy usage detected. Activity is being monitored.")

    if is_blocked("IP", ip) and ip not in admin_whitelist:
        flash("IP temporarily blocked 🚫")
        return render_template("login.html", role=role)

    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if is_blocked("USER", username):
            flash("Account temporarily locked 🚫")
            return redirect(url_for("role_login", role=role))

        user = get_user(username)

        if user and check_password_hash(user[1], password):

            if user[2] != role:
                flash("Unauthorized role access ❌")
                return redirect(url_for("role_login", role=role))

            log_event(username, ip, "SUCCESS_LOGIN")

            session["username"] = user[0]
            session["role"] = user[2]

            return redirect(
                url_for("admin_dashboard")
                if role == "admin"
                else url_for("user_dashboard")
            )

        else:
            log_event(username, ip, "FAILED_LOGIN")

            user_failures, ip_failures = count_failed_attempts(username, ip)

            if user_failures >= 3:
                block_entity("USER", username)
                flash("Account locked for 2 minutes 🚫")
                return redirect(url_for("role_login", role=role))

            if user_failures >= 5:
                block_entity("IP", ip)
                flash("IP locked for 2 minutes 🚫")
                return redirect(url_for("role_login", role=role))

            flash(f"Invalid Credentials ❌ ({user_failures}/3)")
            return redirect(url_for("role_login", role=role))

    return render_template("login.html", role=role)


# -----------------------------
# Admin Dashboard
# -----------------------------

@app.route("/admin")
def admin_dashboard():
    if "role" in session and session["role"] == "admin":

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute("SELECT id, type, value, expires_at FROM blocked_entities")
        blocked = cursor.fetchall()

        cursor.execute("""
            SELECT username, ip, event_type, timestamp
            FROM security_logs
            ORDER BY timestamp DESC
            LIMIT 20
        """)
        logs = cursor.fetchall()

        cursor.execute("SELECT COUNT(*) FROM security_logs WHERE event_type = 'FAILED_LOGIN'")
        total_failed = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM security_logs WHERE event_type = 'VPN_DETECTED'")
        total_vpn_attempts = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM blocked_entities WHERE type = 'USER'")
        total_blocked_users = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM blocked_entities WHERE type = 'IP'")
        total_blocked_ips = cursor.fetchone()[0]

        cursor.execute("SELECT username, role FROM users")
        raw_users = cursor.fetchall()

        cursor.execute("SELECT username, role FROM users")
        users = cursor.fetchall()  

        conn.close()

        security_score = max(100 - (total_failed * 5) - (total_blocked_ips * 10), 0)
        malicious_probability = min((total_failed * 10) + (total_blocked_ips * 15), 100)

        if malicious_probability > 70:
            threat_level = "HIGH"
        elif malicious_probability > 40:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"

        return render_template(
            "admin.html",
            blocked=blocked,
            logs=logs,
            security_score=security_score,
            malicious_probability=malicious_probability,
            total_failed=total_failed,
            total_blocked_users=total_blocked_users,
            total_blocked_ips=total_blocked_ips,
            total_vpn_attempts=total_vpn_attempts,
            users=users,
            threat_level=threat_level
        )

    return "Access Denied 🚫"


@app.route("/lock_user/<username>")
def lock_user(username):
    if "role" in session and session["role"] == "admin":
        block_entity("USER", username, minutes=30)
    return redirect(url_for("admin_dashboard"))


@app.route("/unlock_user/<username>")
def unlock_user(username):
    if "role" in session and session["role"] == "admin":
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM blocked_entities WHERE type='USER' AND value=?", (username,))
        conn.commit()
        conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/reset_system")
def reset_system():
    if "role" in session and session["role"] == "admin":
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM security_logs")
        cursor.execute("DELETE FROM blocked_entities")
        conn.commit()
        conn.close()
    return redirect(url_for("admin_dashboard"))


@app.route("/user")
def user_dashboard():
    if "role" in session and session["role"] == "user":
        return render_template("user.html", username=session["username"], role=session["role"], ip=request.remote_addr)
    return "Access Denied 🚫"


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
