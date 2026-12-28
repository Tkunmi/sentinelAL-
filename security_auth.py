
import os
import secrets
import hmac
from functools import wraps

from flask import (
    session,
    redirect,
    url_for,
    request,
    flash,
    abort
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import (
    init_db,
    create_user,
    get_user_by_username,
    save_audit_log
)


# =========================================================
# SENTINELAI - GROUP 3
# SECURITY AND AUTHENTICATION
# =========================================================


# 1. APPLICATION SECURITY SETTINGS

def setup_security(app):

    secret_key = os.environ.get("SENTINELAI_SECRET_KEY")

    if not secret_key:

        secret_key = secrets.token_hex(32)

        print(
            "WARNING: Temporary Flask secret key generated. "
            "Set SENTINELAI_SECRET_KEY to keep sessions "
            "valid after restarting SentinelAI."
        )

    app.config["SECRET_KEY"] = secret_key

    app.config["SESSION_COOKIE_HTTPONLY"] = True

    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    # Local development uses HTTP.
    # Enable secure cookies when deployed behind HTTPS.
    app.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("SENTINELAI_HTTPS", "false").lower()
        == "true"
    )

    app.config["PERMANENT_SESSION_LIFETIME"] = 1800

    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    @app.context_processor
    def inject_security_helpers():

        return {
            "csrf_token": csrf_token
        }


# =========================================================
# 2. CSRF PROTECTION
# =========================================================

def csrf_token():

    if "csrf_token" not in session:

        session["csrf_token"] = secrets.token_hex(32)

    return session["csrf_token"]


def check_csrf(submitted_token):

    stored_token = session.get("csrf_token")

    if not stored_token or not submitted_token:

        return False

    return hmac.compare_digest(
        str(stored_token),
        str(submitted_token)
    )


# =========================================================
# 3. PASSWORD HASHING
# =========================================================

def hash_password(password):

    return generate_password_hash(
        password,
        method="scrypt"
    )


def verify_password(password, password_hash):

    try:

        return check_password_hash(
            password_hash,
            password
        )

    except (ValueError, TypeError):

        return False


# =========================================================
# 4. LOGIN VERIFICATION
# =========================================================

def verify_login(username, password):

    if not username or not password:

        return False

    username = username.strip()

    user = get_user_by_username(username)

    if user is None:

        save_audit_log(
            username,
            "FAILED_LOGIN",
            "Unknown username attempted to log in."
        )

        return False

    if not verify_password(
        password,
        user["password_hash"]
    ):

        save_audit_log(
            username,
            "FAILED_LOGIN",
            "Incorrect password."
        )

        return False

    # Remove old session data before creating a new login session.

    session.clear()

    session["username"] = username

    session["role"] = user["role"]

    session["csrf_token"] = secrets.token_hex(32)

    session.permanent = True

    save_audit_log(
        username,
        "SUCCESSFUL_LOGIN",
        "User successfully logged in."
    )

    return True


# =========================================================
# 5. LOGIN REQUIRED DECORATOR
# =========================================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "username" not in session:

            flash("Please log in to access SentinelAI.")

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# =========================================================
# 6. ROLE-BASED ACCESS CONTROL
# =========================================================

def role_required(*allowed_roles):

    def decorator(function):

        @wraps(function)
        @login_required
        def wrapper(*args, **kwargs):

            user_role = session.get("role")

            if user_role not in allowed_roles:

                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


# =========================================================
# 7. LOGOUT
# =========================================================

def logout_user():

    username = session.get("username")

    if username:

        save_audit_log(
            username,
            "LOGOUT",
            "User logged out."
        )

    session.clear()


# =========================================================
# 8. INITIAL ADMINISTRATOR ACCOUNT
# =========================================================

def create_initial_admin():

    username = os.environ.get(
        "SENTINELAI_ADMIN_USER"
    )

    password = os.environ.get(
        "SENTINELAI_ADMIN_PASSWORD"
    )

    if not username or not password:

        print(
            "Administrator was not created. "
            "Set SENTINELAI_ADMIN_USER and "
            "SENTINELAI_ADMIN_PASSWORD first."
        )

        return False

    username = username.strip()

    if len(username) < 3:

        print("Username must contain at least 3 characters.")

        return False

    if len(password) < 12:

        print("Administrator password must contain at least 12 characters.")

        return False

    existing_user = get_user_by_username(username)

    if existing_user:

        print("Administrator account already exists.")

        return False

    password_hash = hash_password(password)

    created = create_user(
        username,
        password_hash,
        role="admin"
    )

    if created:

        print("SentinelAI administrator created successfully.")

        return True

    print("Could not create administrator.")

    return False


# =========================================================
# 9. INITIALIZE ADMINISTRATOR FROM COMMAND LINE
# =========================================================

if __name__ == "__main__":

    init_db()

    create_initial_admin()
