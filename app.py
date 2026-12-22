import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from database import (db, close_db, init_db, find_user, admin_exists, get_lab,
                      get_policies, add_log, get_logs, list_users, token_hash)
from policy import ROLES, DEVICES, NETWORKS, RESOURCES, session_valid, effective_risk, decide, can_manage

PAGES = {"overview", "access", "resources", "policies", "sessions", "logs", "accounts", "guide"}

def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    secret_path = Path(app.instance_path) / "secret.key"
    try:
        with secret_path.open("x", encoding="utf-8") as file:
            file.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    app.config.update(
        SECRET_KEY=os.environ.get("TRUSTGUARD_SECRET") or secret_path.read_text(),
        DATABASE=str(Path(app.instance_path) / "trustguard-auth.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=False,  # Local HTTP only. Use Secure cookies with HTTPS.
        MAX_CONTENT_LENGTH=32_768
    )
    if test_config:
        app.config.update(test_config)
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()

    @app.before_request
    def check_form_token():
        if request.endpoint == "static":
            return
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(24)
        if request.method == "POST":
            if not hmac.compare_digest(session["csrf"].encode(), request.form.get("csrf", "").encode()):
                abort(400, "Invalid form token. Reload the page.")

    @app.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def current_lab():
        return get_lab(session.get("token"))

    def authenticated():
        lab = current_lab()
        if not session_valid(lab):
            abort(401, "Sign in with an active account first.")
        return lab

    def administrator():
        db().execute("BEGIN IMMEDIATE")
        lab = authenticated()
        if not can_manage(lab):
            abort(403, "An authorized administrator is required.")
        return lab

    def issue_session(user):
        """Rotate tokens and revoke the previous browser session."""
        old_token = session.get("token")
        raw_token = secrets.token_urlsafe(32)
        with db():
            if old_token:
                db().execute("UPDATE sessions SET active=0,mfa=0 WHERE token_hash=?",
                             (token_hash(old_token),))
            db().execute("INSERT INTO sessions(token_hash,user_id,expires) VALUES (?,?,?)",
                         (token_hash(raw_token), user["id"], int(time.time()) + 1800))
            add_log(get_lab(raw_token), "Login", "INFO", "New authenticated session")
        session.clear()
        session["token"] = raw_token
        session["csrf"] = secrets.token_hex(24)

    def credentials():
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[a-z0-9_]{3,24}", username):
            return None, None, "Username must contain 3–24 letters, numbers or underscores."
        if not 12 <= len(password) <= 128:
            return None, None, "Use a unique local test password of 12–128 characters."
        return username, password, None

    def show(page="overview", result=None, resource_id="research"):
        lab = current_lab()
        active = session_valid(lab)
        logs = get_logs(lab) if active and (lab["role"] != "Admin" or can_manage(lab)) else []
        counts = {decision: sum(log["decision"] == decision for log in logs)
                  for decision in ("PERMIT", "DENY", "STEP_UP")}
        return render_template(
            "dashboard.html", page=page, lab=lab, resources=RESOURCES,
            policies=get_policies(), logs=logs, counts=counts,
            active=active, risk=effective_risk(lab), result=result,
            selected=resource_id, roles=ROLES, devices=DEVICES, networks=NETWORKS,
            manage=can_manage(lab), csrf=session["csrf"],
            setup_needed=not admin_exists(), users=list_users() if can_manage(lab) else [],
            filter=request.args.get("filter", "All"), search=request.args.get("q", "").lower()
        )

    @app.get("/")
    def index():
        page = request.args.get("page", "overview")
        return show(page if page in PAGES else "overview")

    @app.post("/setup")
    def setup():
        if request.remote_addr not in ("127.0.0.1", "::1"):
            abort(403, "Administrator setup is local only.")
        username, password, error = credentials()
        if error:
            flash(error, "error")
            return redirect(url_for("index", page="sessions"))
        password_hash = generate_password_hash(password)
        try:
            db().execute("BEGIN IMMEDIATE")
            if admin_exists():
                db().rollback()
                abort(403, "Administrator setup has already been completed.")
            db().execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,'Admin')",
                         (username, password_hash))
            db().commit()
        except sqlite3.IntegrityError:
            db().rollback()
            flash("Username is already taken.", "error")
            return redirect(url_for("index", page="sessions"))
        issue_session(find_user(username))
        flash("Administrator created. Register additional accounts after logout.", "success")
        return redirect(url_for("index", page="accounts"))

    @app.post("/register")
    def register():
        if not admin_exists():
            flash("Complete local administrator setup first.", "error")
            return redirect(url_for("index", page="sessions"))
        username, password, error = credentials()
        if error:
            flash(error, "error")
            return redirect(url_for("index", page="sessions"))
        try:
            with db():
                db().execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,'Student')",
                             (username, generate_password_hash(password)))
                user = find_user(username)
                add_log({"user_id": user["id"], "username": username, "role": "Student"},
                        "Registration", "INFO", "Student account created")
        except sqlite3.IntegrityError:
            flash("Username is already taken.", "error")
            return redirect(url_for("index", page="sessions"))
        flash("Account created. Sign in with your chosen password.", "success")
        return redirect(url_for("index", page="sessions"))

    @app.post("/login")
    def login():
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = find_user(username) if len(username) <= 24 else None
        if not user or len(password) > 128 or not check_password_hash(user["password_hash"], password):
            with db():
                add_log({"user_id": None, "username": "Guest", "role": "Guest"},
                        "Login", "INFO", "Invalid credentials")
            flash("Invalid username or password.", "error")
            return redirect(url_for("index", page="sessions"))
        issue_session(user)
        flash(f"Signed in as {user['username']} ({user['role']}).", "success")
        return redirect(url_for("index", page="access"))

    @app.post("/logout")
    def logout():
        lab = current_lab()
        if lab["user_id"] is not None:
            with db():
                db().execute("UPDATE sessions SET active=0,mfa=0 WHERE token_hash=?",
                             (lab["token_hash"],))
                add_log(lab, "Session", "INFO", "Signed out; session revoked")
        session.clear()
        flash("Signed out securely.", "success")
        return redirect(url_for("index", page="sessions"))

    @app.post("/context")
    def context():
        lab = authenticated()
        page = request.form.get("page", "access")
        if page not in PAGES:
            page = "access"
        device = request.form.get("device")
        network = request.form.get("network")
        try:
            risk = int(request.form.get("risk", ""))
        except ValueError:
            risk = -1
        if device not in DEVICES or network not in NETWORKS or not 0 <= risk <= 100:
            flash("Invalid device, network or risk value.", "error")
        else:
            with db():
                db().execute("UPDATE sessions SET device=?,network=?,risk=?,mfa=0 WHERE token_hash=?",
                             (device, network, risk, lab["token_hash"]))
                add_log(lab, "Context", "INFO", "Context updated; prior step-up cleared")
            flash("Context updated. Recheck the resource.", "success")
        return redirect(url_for("index", page=page))

    @app.post("/verify")
    def verify():
        lab = authenticated()
        with db():
            db().execute("UPDATE sessions SET mfa=1 WHERE token_hash=?", (lab["token_hash"],))
            add_log(lab, "Step-up", "INFO", "Simulated verification completed")
        flash("Simulated verification completed. Retry the request.", "success")
        return redirect(url_for("index", page="access"))

    @app.post("/access")
    def access():
        """Policy enforcement point (PEP). Deliver content only after PERMIT."""
        resource_id = request.form.get("resource", "")
        db().execute("BEGIN IMMEDIATE")
        try:
            lab = current_lab()
            resource = RESOURCES.get(resource_id)
            policy = get_policies().get(resource_id) if resource else None
            result = decide(lab, policy)
            result["resource"] = resource["name"] if resource else "Unknown resource"
            add_log(lab, result["resource"], result["outcome"], result["reason"])
            if result["outcome"] == "PERMIT":
                result["content"] = resource["content"]
            db().commit()
        except Exception:
            db().rollback()
            raise
        return show("access", result, resource_id), (200 if result["outcome"] == "PERMIT" else 403)

    @app.post("/revoke")
    def revoke():
        lab = authenticated()
        with db():
            db().execute("UPDATE sessions SET active=0,mfa=0 WHERE token_hash=?", (lab["token_hash"],))
            add_log(lab, "Session", "INFO", "Session revoked")
        flash("Session revoked. The next protected request will be denied.", "success")
        return redirect(url_for("index", page="sessions"))

    @app.post("/assign-role")
    def assign_role():
        lab = administrator()
        try:
            user_id = int(request.form.get("user_id", ""))
        except ValueError:
            abort(400, "Invalid account.")
        role = request.form.get("role")
        user = db().execute("SELECT id,username,role FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or user["role"] == "Admin" or role not in ("Student", "Researcher"):
            abort(400, "Invalid role assignment.")
        with db():
            db().execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
            db().execute("UPDATE sessions SET active=0,mfa=0 WHERE user_id=?", (user_id,))
            add_log(lab, "Role assignment", "INFO", f"{user['username']} assigned {role}; existing sessions revoked")
        flash("Role assigned. That user must sign in again.", "success")
        return redirect(url_for("index", page="accounts"))

    @app.post("/revoke-user")
    def revoke_user():
        lab = administrator()
        try:
            user_id = int(request.form.get("user_id", ""))
        except ValueError:
            abort(400, "Invalid account.")
        user = db().execute("SELECT id,username,role FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or user["role"] == "Admin":
            abort(400, "Invalid account for administrative revocation.")
        with db():
            db().execute("UPDATE sessions SET active=0,mfa=0 WHERE user_id=?", (user_id,))
            add_log(lab, "Session revocation", "INFO", f"All sessions revoked for {user['username']}")
        flash("User sessions revoked.", "success")
        return redirect(url_for("index", page="accounts"))

    @app.post("/policy")
    def update_policy():
        lab = administrator()
        resource = request.form.get("resource")
        roles = request.form.getlist("roles")
        if resource not in RESOURCES or any(role not in ROLES for role in roles):
            abort(400, "Invalid policy.")
        with db():
            db().execute("UPDATE policies SET roles=?,mfa=?,enabled=? WHERE resource=?",
                         (",".join(roles), int("mfa" in request.form),
                          int("enabled" in request.form), resource))
            add_log(lab, RESOURCES[resource]["name"], "INFO", "Resource policy updated")
        flash("Policy saved for all users.", "success")
        return redirect(url_for("index", page="policies"))

    @app.post("/thresholds")
    def thresholds():
        lab = administrator()
        try:
            step, deny = int(request.form["step"]), int(request.form["deny"])
        except (ValueError, KeyError):
            abort(400, "Invalid risk thresholds.")
        if not 0 <= step < deny <= 100:
            flash("Step-up must be below the deny threshold (0–100).", "error")
        else:
            with db():
                db().execute("UPDATE settings SET step_at=?,deny_at=? WHERE id=1", (step, deny))
                add_log(lab, "Risk policy", "INFO", "Thresholds updated")
            flash("Thresholds saved.", "success")
        return redirect(url_for("index", page="policies"))

    @app.get("/export")
    def export():
        lab = authenticated()
        if lab["role"] == "Admin" and not can_manage(lab):
            abort(403, "Administrator context check failed.")
        rows = [dict(row) for row in get_logs(lab)]
        return send_file(io.BytesIO(json.dumps(rows, indent=2).encode()),
                         mimetype="application/json", as_attachment=True,
                         download_name="trustguard-audit.json")

    return app

if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)