import logging
import os
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask import Flask, g, redirect, render_template, request, url_for

from auth import auth0
from auth0_server_python.auth_types import LogoutOptions, StartInteractiveLoginOptions

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("AUTH0_SECRET")

# Structured messages go to stdout so Azure AppServiceConsoleLogs can capture them.
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(message)s"))
app.logger.handlers = [_handler]
app.logger.setLevel(logging.INFO)
app.logger.propagate = False

# Use HTTPS-only cookies in production (Azure). Override with SESSION_COOKIE_SECURE=true.
_secure_cookies = os.getenv("SESSION_COOKIE_SECURE", "false").lower() in (
    "1",
    "true",
    "yes",
)
app.config.update(
    SESSION_COOKIE_SECURE=_secure_cookies,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def _user_field(user, *names, default="unknown"):
    """Read a field from an Auth0 user object or dict."""
    if user is None:
        return default
    for name in names:
        if isinstance(user, dict) and user.get(name):
            return user[name]
        value = getattr(user, name, None)
        if value:
            return value
    return default


def log_login_success(user) -> None:
    user_id = _user_field(user, "sub", "user_id")
    email = _user_field(user, "email")
    app.logger.info(
        "LOGIN_SUCCESS timestamp=%s user_id=%s email=%s ip=%s",
        _utc_now(),
        user_id,
        email,
        _client_ip(),
    )


def log_protected_access(user) -> None:
    user_id = _user_field(user, "sub", "user_id")
    email = _user_field(user, "email")
    app.logger.info(
        "PROTECTED_ACCESS timestamp=%s user_id=%s email=%s ip=%s route=/protected",
        _utc_now(),
        user_id,
        email,
        _client_ip(),
    )


def log_unauthorized(route: str) -> None:
    app.logger.warning(
        "UNAUTHORIZED_ACCESS timestamp=%s user_id=anonymous email=none ip=%s route=%s",
        _utc_now(),
        _client_ip(),
        route,
    )


@app.before_request
def store_request_response():
    """Make the request available to the Auth0 SDK stores."""
    g.store_options = {"request": request}


@app.route("/")
async def index():
    """Home page - shows the login button or the signed-in user."""
    user = await auth0().get_user(g.store_options)
    return render_template("index.html", user=user)


@app.route("/health")
def health():
    return {"status": "healthy"}, 200


@app.route("/login")
async def login():
    """Redirect to the Auth0 Universal Login page."""
    authorization_url = await auth0().start_interactive_login(
        options=StartInteractiveLoginOptions(authorization_params=dict(request.args)),
        store_options=g.store_options,
    )
    return redirect(authorization_url)


@app.route("/callback")
async def callback():
    """Handle the Auth0 redirect after login and log successful authentication."""
    try:
        await auth0().complete_interactive_login(
            url=request.url, store_options=g.store_options
        )
        user = await auth0().get_user(g.store_options)
        if user:
            log_login_success(user)
        return redirect(url_for("index"))
    except Exception as e:
        app.logger.warning(
            "LOGIN_FAILED timestamp=%s user_id=unknown email=none ip=%s error=%s",
            _utc_now(),
            _client_ip(),
            str(e).replace(" ", "_")[:200],
        )
        return f"Authentication error: {str(e)}", 400


@app.route("/protected")
async def protected():
    """Protected page available only to authenticated users."""
    user = await auth0().get_user(g.store_options)
    if not user:
        log_unauthorized("/protected")
        return redirect(url_for("login"))
    log_protected_access(user)
    return render_template("protected.html", user=user)


@app.route("/profile")
async def profile():
    """Show the authenticated user's profile."""
    user = await auth0().get_user(g.store_options)
    if not user:
        log_unauthorized("/profile")
        return redirect(url_for("login"))
    return render_template("profile.html", user=user)


@app.route("/logout")
async def logout():
    """Clear the session and redirect to Auth0 logout."""
    # Prefer APP_BASE_URL so returnTo is https://... on Azure.
    # url_for(..., _external=True) can emit http:// behind App Service's proxy,
    # which Auth0 rejects if only the https logout URL is allowlisted.
    base_url = os.getenv("APP_BASE_URL", "").rstrip("/")
    return_to = f"{base_url}/" if base_url else url_for("index", _external=True)
    logout_url = await auth0().logout(
        options=LogoutOptions(return_to=return_to),
        store_options=g.store_options,
    )
    return redirect(logout_url)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    app.run(debug=True, port=port)
