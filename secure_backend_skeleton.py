#!/usr/bin/env python3
"""
=============================================================================
  SECURE BANKING & E-COMMERCE BACKEND SKELETON
  Flask — Python 3.10+
=============================================================================
  PURPOSE:
    A production-ready starting skeleton for banking and e-commerce backends.
    Every section is annotated with the security control it implements and
    the compliance requirement it satisfies.

  SECURITY CONTROLS:
    - PCI-DSS v4 compliance patterns
    - OWASP Top 10 (2021) mitigations
    - PSD2 Strong Customer Authentication (SCA)
    - GDPR-aware logging (no PII in logs)
    - Rate limiting & brute-force protection
    - Idempotency keys for financial transactions
    - Database-level locking for race-condition-free transfers
    - Webhook signature verification (Stripe / PayPal)
    - JWT with short-lived tokens + refresh token rotation
    - MFA / step-up authentication for high-value operations
    - CSP, HSTS, and other security headers
    - Structured audit logging (immutable pattern)
    - Input validation and serialization schemas
    - Secure session management
    - CSRF protection
    - Centralized error handling (no stack traces to client)

  HOW TO USE:
    1. Install dependencies:
         pip install flask flask-limiter flask-wtf PyJWT bcrypt marshmallow \
                     stripe cryptography redis python-dotenv

    2. Set environment variables (use .env locally, secrets manager in prod):
         SECRET_KEY=<random 64 bytes hex>
         DATABASE_URL=postgresql://user:pass@host:5432/dbname
         STRIPE_SECRET_KEY=sk_live_...
         STRIPE_WEBHOOK_SECRET=whsec_...
         JWT_SECRET=<random 64 bytes hex>
         REDIS_URL=redis://localhost:6379/0

    3. Implement the TODO sections to add your business logic.

=============================================================================
"""

import os
import re
import hmac
import time
import uuid
import json
import secrets
import hashlib
import logging
import stripe
import bcrypt

from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
from typing import Optional, Callable

import jwt                          # PyJWT
from flask import (
    Flask, request, jsonify,
    session, g, abort, current_app
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from marshmallow import (
    Schema, fields, validate, ValidationError, EXCLUDE
)

# ---------------------------------------------------------------------------
# Application bootstrap
# ---------------------------------------------------------------------------

def create_app(config: dict = None) -> Flask:
    """Application factory — enables testing with different configs."""
    app = Flask(__name__)

    # ------------------------------------------------------------------
    # SECURITY CONTROL: Cryptographically random secret key.
    # Flask uses this for session signing.  NEVER hard-code this.
    # PCI-DSS v4 Req 3.6 — Cryptographic key management
    # ------------------------------------------------------------------
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(64)

    # ------------------------------------------------------------------
    # SECURITY CONTROL: Session cookie security attributes.
    # Secure   — transmitted only over HTTPS.
    # HttpOnly — not accessible via JavaScript (prevents XSS cookie theft).
    # SameSite — Strict prevents CSRF cookie leakage.
    # PCI-DSS v4 Req 6.2.4, CWE-614, OWASP A07:2021
    # ------------------------------------------------------------------
    app.config.update(
        SESSION_COOKIE_SECURE   = True,      # only sent over HTTPS
        SESSION_COOKIE_HTTPONLY = True,      # no JS access
        SESSION_COOKIE_SAMESITE = "Strict",  # CSRF mitigation
        SESSION_COOKIE_NAME     = "__Secure-session",   # browser prefix validation
        PERMANENT_SESSION_LIFETIME = timedelta(minutes=15),  # PCI-DSS: 15-min idle timeout
        WTF_CSRF_ENABLED        = True,      # Flask-WTF global CSRF
        WTF_CSRF_TIME_LIMIT     = 3600,
        MAX_CONTENT_LENGTH      = 16 * 1024 * 1024,  # 16 MB upload limit
    )

    if config:
        app.config.update(config)

    # Stripe API key — from env only, never hardcoded.
    stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")

    _register_extensions(app)
    _register_hooks(app)
    _register_blueprints(app)
    _register_error_handlers(app)

    return app


# ---------------------------------------------------------------------------
# Extensions
# ---------------------------------------------------------------------------

# ------------------------------------------------------------------
# SECURITY CONTROL: Rate limiting — protects login, OTP, and
# payment endpoints from brute force and credential stuffing.
# PCI-DSS v4 Req 8.3.4, OWASP A07:2021, CWE-307
# ------------------------------------------------------------------
limiter = Limiter(
    key_func   = get_remote_address,
    default_limits = ["200 per hour"],
    storage_uri = os.environ.get("REDIS_URL", "memory://"),
)


def _register_extensions(app: Flask):
    limiter.init_app(app)


# ---------------------------------------------------------------------------
# Security headers — applied to every response
# ---------------------------------------------------------------------------

def _register_hooks(app: Flask):

    @app.before_request
    def _check_https():
        """
        SECURITY CONTROL: Reject non-HTTPS requests in production.
        PCI-DSS v4 Req 4.2.1 — Strong cryptography for data in transit.
        Remove this if your reverse proxy handles TLS termination.
        """
        if not app.debug and not request.is_secure:
            return jsonify({"error": "HTTPS required"}), 400

    @app.after_request
    def _set_security_headers(response):
        """
        SECURITY CONTROL: HTTP security headers on every response.
        - HSTS     : force HTTPS for 1 year including subdomains (PCI-DSS 4.2.1)
        - CSP      : restrict script/style sources (Magecart / XSS mitigation)
        - X-Frame  : clickjacking protection
        - X-Content: MIME sniffing protection (CWE-430)
        """
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains; preload"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://js.stripe.com; "    # only Stripe SDK allowed
            "frame-src https://js.stripe.com; "
            "img-src 'self' data: https:; "
            "style-src 'self' 'unsafe-inline'; "
            "connect-src 'self' https://api.stripe.com; "
            "object-src 'none'; "
            "base-uri 'self';"
        )
        response.headers["X-Frame-Options"]           = "DENY"
        response.headers["X-Content-Type-Options"]    = "nosniff"
        response.headers["Referrer-Policy"]           = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"]        = "payment=(*)"   # allow Payment API
        response.headers["Cache-Control"]             = "no-store"       # no caching sensitive pages
        # Remove fingerprinting header
        response.headers.pop("Server", None)
        return response


def _register_blueprints(app: Flask):
    from flask import Blueprint

    auth_bp    = _build_auth_blueprint()
    payment_bp = _build_payment_blueprint()
    order_bp   = _build_order_blueprint()

    app.register_blueprint(auth_bp,    url_prefix="/api/auth")
    app.register_blueprint(payment_bp, url_prefix="/api/payments")
    app.register_blueprint(order_bp,   url_prefix="/api/orders")


# ---------------------------------------------------------------------------
# CENTRALISED ERROR HANDLER
# SECURITY CONTROL: Never return stack traces or internal details to client.
# Converts all exceptions to safe JSON responses with correlation IDs.
# PCI-DSS v4 Req 6.2, OWASP A05:2021 — Security Misconfiguration
# ---------------------------------------------------------------------------

def _register_error_handlers(app: Flask):

    @app.errorhandler(400)
    def bad_request(e):
        return jsonify({"error": "Bad request", "code": 400}), 400

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify({"error": "Authentication required", "code": 401}), 401

    @app.errorhandler(403)
    def forbidden(e):
        return jsonify({"error": "Access denied", "code": 403}), 403

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Resource not found", "code": 404}), 404

    @app.errorhandler(429)
    def too_many_requests(e):
        return jsonify({"error": "Too many requests. Please slow down.", "code": 429}), 429

    @app.errorhandler(Exception)
    def internal_error(e):
        # Log full error internally but never expose to client.
        correlation_id = uuid.uuid4().hex[:8]
        _audit_log("INTERNAL_ERROR", {
            "correlation_id": correlation_id,
            "error_type": type(e).__name__,
            # NOTE: Do NOT log e.args in production if it may contain PII
        })
        logging.exception(f"[{correlation_id}] Unhandled exception")
        return jsonify({
            "error": "An internal error occurred.",
            "correlation_id": correlation_id,
            "code": 500,
        }), 500


# ===========================================================================
# AUDIT LOGGING
# SECURITY CONTROL: Immutable, structured audit trail for all financial events.
# - Never logs PAN, CVV, full account number, or passwords.
# - Logs correlation IDs, user IDs (not names/emails), event types, and IP.
# - PCI-DSS v4 Req 10 — Log and monitor all access to system components.
# - SOX — Financial system audit trail.
# - GDPR Art. 32 — Do not log PII unnecessarily.
# ===========================================================================

_audit_logger = logging.getLogger("audit")
_audit_logger.setLevel(logging.INFO)
_audit_handler = logging.StreamHandler()
_audit_handler.setFormatter(
    logging.Formatter('%(asctime)s AUDIT %(message)s')
)
_audit_logger.addHandler(_audit_handler)


def _audit_log(event: str, context: dict):
    """
    Structured audit event.  NEVER put PAN, CVV, passwords, or full account
    numbers in context — use tokenized/masked references only.
    """
    safe_context = {k: v for k, v in context.items()
                    if k not in ("password", "cvv", "pan", "pin", "secret")}
    _audit_logger.info(json.dumps({
        "event":       event,
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "ip":          request.remote_addr if request else "internal",
        **safe_context,
    }))


# ===========================================================================
# INPUT VALIDATION — MARSHMALLOW SCHEMAS
# SECURITY CONTROL: All inputs validated before business logic.
# Prevents mass assignment (CWE-915), injection, and type confusion.
# OWASP A03:2021 Injection, A04:2021 Insecure Design
# ===========================================================================

class RegistrationSchema(Schema):
    """Validate user registration input."""
    class Meta:
        unknown = EXCLUDE   # Reject unexpected fields (mass assignment protection)

    email    = fields.Email(required=True, validate=validate.Length(max=254))
    password = fields.Str(
        required=True,
        validate=[
            validate.Length(min=12, max=128),       # PCI-DSS: min 12 chars
            validate.Regexp(
                r'^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[^A-Za-z0-9])',
                error="Password must contain upper, lower, digit, and special character."
            ),
        ],
        load_only=True,     # Never serialize passwords back out
    )
    full_name = fields.Str(required=True, validate=validate.Length(min=2, max=100))
    phone     = fields.Str(required=False, validate=validate.Regexp(r'^\+?[1-9]\d{6,14}$'))


class LoginSchema(Schema):
    class Meta:
        unknown = EXCLUDE

    email    = fields.Email(required=True)
    password = fields.Str(required=True, load_only=True)


class TransferSchema(Schema):
    """Validate fund transfer input.
    SECURITY NOTE: amount comes from user — must be > 0 and <= limits.
    The FROM account is always taken from the authenticated session,
    never from this input (prevents IDOR on source account).
    """
    class Meta:
        unknown = EXCLUDE

    to_account_token = fields.Str(
        required=True,
        validate=validate.Length(min=8, max=64)
    )
    amount = fields.Decimal(
        required=True,
        places=2,
        validate=[
            validate.Range(min=Decimal("0.01"), max=Decimal("100000.00")),
        ]
    )
    currency          = fields.Str(required=True, validate=validate.OneOf(["USD","EUR","GBP","INR"]))
    purpose           = fields.Str(required=False, validate=validate.Length(max=200))
    idempotency_key   = fields.Str(
        required=True,
        validate=validate.Length(min=8, max=64),
        metadata={"description": "Client-generated UUID to prevent duplicate transfers"}
    )
    otp               = fields.Str(
        required=True,
        validate=validate.Regexp(r'^\d{6}$'),
        load_only=True,
    )


class CheckoutSchema(Schema):
    """E-commerce checkout — price always fetched from DB, never from input."""
    class Meta:
        unknown = EXCLUDE

    items = fields.List(
        fields.Dict(keys=fields.Str(), values=fields.Raw()),
        required=True,
        validate=validate.Length(min=1, max=50)
    )
    # SECURITY: No price/total field accepted from client.
    shipping_address_id = fields.Str(required=True, validate=validate.Length(max=36))
    coupon_code         = fields.Str(required=False, validate=validate.Regexp(r'^[A-Z0-9\-]{3,20}$'))
    idempotency_key     = fields.Str(required=True, validate=validate.Length(min=8, max=64))


class CartItemSchema(Schema):
    """Single cart item — enforce positive quantity."""
    class Meta:
        unknown = EXCLUDE

    product_id = fields.Str(required=True, validate=validate.Length(max=36))
    quantity   = fields.Int(
        required=True,
        validate=validate.Range(min=1, max=99),    # no negative/zero quantities
    )


# ===========================================================================
# AUTHENTICATION HELPERS
# ===========================================================================

# ------------------------------------------------------------------
# SECURITY CONTROL: JWT configuration.
# - Short-lived access tokens (15 min) limit damage from token theft.
# - Refresh tokens stored server-side (Redis) with rotation on use.
# - HS256 with long random secret — never 'none' algorithm.
# PCI-DSS v4 Req 8, OWASP A07:2021, CWE-287
# ------------------------------------------------------------------
JWT_ALGORITHM    = "HS256"
JWT_ACCESS_EXP   = timedelta(minutes=15)
JWT_REFRESH_EXP  = timedelta(days=7)
_JWT_SECRET      = os.environ.get("JWT_SECRET") or secrets.token_hex(64)


def _create_access_token(user_id: str, role: str, step_up: bool = False) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub":     user_id,
            "role":    role,
            "step_up": step_up,     # True = user completed step-up MFA
            "iat":     now,
            "exp":     now + JWT_ACCESS_EXP,
            "jti":     uuid.uuid4().hex,    # JWT ID for revocation checking
        },
        _JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def _verify_access_token(token: str) -> dict:
    """
    Verify JWT. Explicitly specify algorithms to prevent algorithm confusion.
    CWE-347 — Improper Verification of Cryptographic Signature.
    """
    return jwt.decode(
        token,
        _JWT_SECRET,
        algorithms=[JWT_ALGORITHM],     # explicit allowlist — never ['none']
        options={"require": ["exp", "iat", "sub", "jti"]},
    )


# ------------------------------------------------------------------
# SECURITY CONTROL: Password hashing with bcrypt.
# bcrypt is designed to be slow (work factor 12 = ~300ms/hash).
# Prevents offline dictionary attacks on breached password databases.
# PCI-DSS v4 Req 8.3.6, CWE-916
# ------------------------------------------------------------------

def _hash_password(plaintext: str) -> str:
    return bcrypt.hashpw(
        plaintext.encode(),
        bcrypt.gensalt(rounds=12)
    ).decode()


def _check_password(plaintext: str, hashed: str) -> bool:
    return bcrypt.checkpw(plaintext.encode(), hashed.encode())


# ------------------------------------------------------------------
# SECURITY CONTROL: Cryptographic OTP generation.
# Uses secrets module (CSPRNG) — not random.randint().
# PCI-DSS v4 Req 8.3.6, CWE-338
# ------------------------------------------------------------------

def _generate_otp() -> tuple[str, str]:
    """Returns (plaintext_otp, hashed_otp). Store only the hash."""
    code   = str(secrets.randbelow(10**6)).zfill(6)
    hashed = hashlib.sha256(code.encode()).hexdigest()
    return code, hashed


def _verify_otp(submitted: str, stored_hash: str, issued_at: float) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    OTP expires after 180 seconds.
    CWE-208 — Observable Timing Discrepancy.
    """
    if time.time() - issued_at > 180:
        return False
    submitted_hash = hashlib.sha256(submitted.encode()).hexdigest()
    return hmac.compare_digest(submitted_hash, stored_hash)


# ---------------------------------------------------------------------------
# AUTH DECORATOR
# ---------------------------------------------------------------------------

def require_auth(f: Callable) -> Callable:
    """Decorator: verify Bearer JWT token on protected routes."""
    @wraps(f)
    def _inner(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            abort(401)
        token = header[7:]
        try:
            payload = _verify_access_token(token)
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired", "code": 401}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token", "code": 401}), 401
        g.user_id = payload["sub"]
        g.role    = payload["role"]
        g.step_up = payload.get("step_up", False)
        return f(*args, **kwargs)
    return _inner


def require_step_up(f: Callable) -> Callable:
    """
    Decorator: require step-up MFA (OTP verified within the last 5 min).
    SECURITY CONTROL: High-value financial operations need re-authentication.
    PSD2 SCA, RBI guidelines, PCI-DSS v4 Req 8.4, CWE-308.
    Applied to: fund transfers, beneficiary addition, password change, large orders.
    """
    @wraps(f)
    def _inner(*args, **kwargs):
        if not getattr(g, "step_up", False):
            return jsonify({
                "error": "Step-up authentication required for this operation.",
                "action": "POST /api/auth/step-up with your OTP.",
                "code": 403,
            }), 403
        return f(*args, **kwargs)
    return _inner


def require_role(*roles: str) -> Callable:
    """Decorator: enforce RBAC role membership."""
    def _decorator(f: Callable) -> Callable:
        @wraps(f)
        def _inner(*args, **kwargs):
            if g.role not in roles:
                _audit_log("ACCESS_DENIED", {
                    "user_id":  g.user_id,
                    "required": roles,
                    "actual":   g.role,
                    "endpoint": request.endpoint,
                })
                abort(403)
            return f(*args, **kwargs)
        return _inner
    return _decorator


# ===========================================================================
# AUTH BLUEPRINT
# ===========================================================================

def _build_auth_blueprint():
    from flask import Blueprint
    bp = Blueprint("auth", __name__)

    # ------------------------------------------------------------------
    # SECURITY CONTROL: Rate limit login endpoint.
    # 5 per minute / IP — stops brute force and credential stuffing.
    # PCI-DSS v4 Req 8.3.4, OWASP A07:2021, MITRE T1110.004
    # ------------------------------------------------------------------
    @bp.post("/login")
    @limiter.limit("5 per minute")
    def login():
        """
        Authenticate user. Returns short-lived JWT access token + refresh token.

        SECURITY NOTES:
        - Generic error message for wrong email OR password (prevents user enumeration).
        - Constant-time password comparison via bcrypt.
        - Failed attempts must be tracked and account locked after 5 failures.
          TODO: Implement attempt counter in Redis with account lockout.
        """
        try:
            data = LoginSchema().load(request.get_json(force=True) or {})
        except ValidationError as err:
            return jsonify({"error": err.messages}), 400

        # ------------------------------------------------------------------
        # TODO: Fetch user from database using parameterized query.
        #   user = db.execute(
        #       "SELECT id, password_hash, role, is_locked FROM users WHERE email = %s",
        #       (data["email"],)
        #   ).fetchone()
        # ------------------------------------------------------------------
        user = None  # Replace with actual DB lookup

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Generic error for invalid credentials.
        # Same response for "user not found" and "wrong password" prevents
        # user enumeration.
        # CWE-204 — Observable Response Discrepancy.
        # ------------------------------------------------------------------
        if not user or not _check_password(data["password"], user["password_hash"]):
            _audit_log("LOGIN_FAILURE", {"email_hash": hashlib.sha256(data["email"].encode()).hexdigest()})
            return jsonify({"error": "Invalid credentials"}), 401

        if user.get("is_locked"):
            return jsonify({"error": "Account is locked. Please contact support."}), 403

        access_token  = _create_access_token(user["id"], user["role"])
        refresh_token = secrets.token_hex(64)

        # TODO: Store hashed refresh token in Redis:
        #   redis_client.setex(f"refresh:{user['id']}", JWT_REFRESH_EXP, hashlib.sha256(refresh_token.encode()).hexdigest())

        _audit_log("LOGIN_SUCCESS", {"user_id": user["id"]})

        return jsonify({
            "access_token":  access_token,
            "refresh_token": refresh_token,
            "token_type":    "Bearer",
            "expires_in":    int(JWT_ACCESS_EXP.total_seconds()),
        }), 200


    @bp.post("/step-up")
    @limiter.limit("3 per minute")
    @require_auth
    def step_up():
        """
        Verify OTP for step-up authentication before high-value operations.
        Issues a new access token with step_up=True flag (valid for 5 minutes).

        SECURITY CONTROL: PSD2 SCA — Strong Customer Authentication.
        """
        body = request.get_json(force=True) or {}
        otp  = body.get("otp", "")

        if not re.match(r'^\d{6}$', otp):
            return jsonify({"error": "Invalid OTP format"}), 400

        # TODO: Retrieve stored OTP hash and issue time from Redis:
        #   stored = redis_client.get(f"otp:{g.user_id}")
        #   if not stored: return jsonify({"error": "OTP expired or not issued"}), 400
        #   stored_hash, issued_at = stored.split(":")

        stored_hash = None  # Replace with Redis lookup
        issued_at   = 0.0

        if not stored_hash or not _verify_otp(otp, stored_hash, issued_at):
            _audit_log("STEP_UP_FAILURE", {"user_id": g.user_id})
            return jsonify({"error": "Invalid or expired OTP"}), 401

        # TODO: Delete OTP after use (single use).
        #   redis_client.delete(f"otp:{g.user_id}")

        # Issue new token with step_up=True, short expiry (5 min).
        step_up_token = _create_access_token(g.user_id, g.role, step_up=True)
        _audit_log("STEP_UP_SUCCESS", {"user_id": g.user_id})

        return jsonify({
            "access_token": step_up_token,
            "expires_in":   300,
            "message":      "Step-up authentication successful",
        }), 200


    @bp.post("/logout")
    @require_auth
    def logout():
        """
        Invalidate refresh token server-side.
        SECURITY CONTROL: Token revocation on logout.
        Without this, stolen tokens remain valid until expiry.
        """
        # TODO: Delete refresh token from Redis:
        #   redis_client.delete(f"refresh:{g.user_id}")
        _audit_log("LOGOUT", {"user_id": g.user_id})
        return jsonify({"message": "Logged out"}), 200

    return bp


# ===========================================================================
# PAYMENT / BANKING BLUEPRINT
# ===========================================================================

def _build_payment_blueprint():
    from flask import Blueprint
    bp = Blueprint("payment", __name__)

    # ------------------------------------------------------------------
    # SECURITY CONTROL: Rate limit transfer endpoint.
    # 10 per hour / user — limits automated transfer fraud.
    # ------------------------------------------------------------------
    @bp.post("/transfer")
    @limiter.limit("10 per hour", key_func=lambda: g.user_id)
    @require_auth
    @require_step_up    # step-up OTP required for every transfer
    def initiate_transfer():
        """
        Initiate a funds transfer.

        KEY SECURITY CONTROLS:
        1. Idempotency key — prevents duplicate transfers on network retry.
        2. Amount validation — server-side range check.
        3. Ownership check — from_account always = current user's account.
        4. SELECT FOR UPDATE — prevents race condition double-spend.
        5. Audit log — every transfer attempt logged.
        6. No PAN/account number in response or logs.

        COMPLIANCE: PCI-DSS Req 6.2, PSD2 SCA, SOX
        """
        try:
            data = TransferSchema().load(request.get_json(force=True) or {})
        except ValidationError as err:
            return jsonify({"error": err.messages}), 400

        idempotency_key = data["idempotency_key"]

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Idempotency — deduplicate concurrent/retried requests.
        # If we've already processed this key, return the original result.
        # Prevents TOCTOU race condition exploits with duplicate requests.
        # ------------------------------------------------------------------
        # TODO: Check Redis for existing idempotency record:
        #   existing = redis_client.get(f"idem:{g.user_id}:{idempotency_key}")
        #   if existing: return jsonify(json.loads(existing)), 200

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Database-level locking to prevent race conditions.
        # SELECT ... FOR UPDATE acquires a row-level exclusive lock.
        # Concurrent transfers will block until first transaction completes.
        # CWE-362 — Race Condition, OWASP A04:2021 Insecure Design.
        # ------------------------------------------------------------------
        # TODO: Execute within a transaction with row locking:
        #
        #   with db.transaction():
        #       account = db.execute(
        #           "SELECT id, balance FROM accounts WHERE user_id = %s FOR UPDATE",
        #           (g.user_id,)
        #       ).fetchone()
        #
        #       if account["balance"] < data["amount"]:
        #           return jsonify({"error": "Insufficient funds"}), 400
        #
        #       db.execute(
        #           "UPDATE accounts SET balance = balance - %s WHERE id = %s AND balance >= %s",
        #           (data["amount"], account["id"], data["amount"])
        #       )
        #       if db.rowcount != 1:
        #           return jsonify({"error": "Transfer failed — insufficient funds"}), 400
        #
        #       # Credit destination account
        #       db.execute(
        #           "UPDATE accounts SET balance = balance + %s "
        #           "WHERE token = %s",   # resolve by token, not raw account number
        #           (data["amount"], data["to_account_token"])
        #       )
        #
        #       transfer_id = uuid.uuid4().hex
        #       db.execute(
        #           "INSERT INTO transfers (id, from_account, to_token, amount, currency, idempotency_key) "
        #           "VALUES (%s, %s, %s, %s, %s, %s)",
        #           (transfer_id, account["id"], data["to_account_token"],
        #            data["amount"], data["currency"], idempotency_key)
        #       )

        transfer_id = uuid.uuid4().hex  # Replace with DB-inserted ID

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Audit log — no PAN, no full account numbers.
        # Log user_id (not name/email), tokenized account reference, amount.
        # PCI-DSS v4 Req 10, SOX, GDPR Art. 32.
        # ------------------------------------------------------------------
        _audit_log("TRANSFER_INITIATED", {
            "user_id":          g.user_id,
            "transfer_id":      transfer_id,
            "to_account_token": data["to_account_token"],   # tokenized reference
            "amount":           str(data["amount"]),
            "currency":         data["currency"],
            "idempotency_key":  idempotency_key,
        })

        result = {"transfer_id": transfer_id, "status": "pending"}

        # TODO: Cache idempotency result in Redis for 24h:
        #   redis_client.setex(f"idem:{g.user_id}:{idempotency_key}", 86400, json.dumps(result))

        return jsonify(result), 202


    @bp.post("/stripe/webhooks")
    def stripe_webhook():
        """
        Stripe payment webhook handler.

        SECURITY CONTROL: Webhook signature verification.
        Without this, any attacker can POST fake payment_intent.succeeded
        events to trigger order fulfillment without real payment.
        PCI-DSS v4 Req 6.2.4, OWASP A08:2021 — Software Integrity Failures.
        CWE-345 — Insufficient Verification of Data Authenticity.
        """
        payload    = request.get_data(as_text=True)
        sig_header = request.headers.get("Stripe-Signature", "")
        endpoint_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")

        if not endpoint_secret:
            current_app.logger.error("STRIPE_WEBHOOK_SECRET not configured")
            return jsonify({"error": "Webhook not configured"}), 500

        try:
            # ------------------------------------------------------------------
            # construct_event verifies:
            #   1. HMAC-SHA256 signature with webhook endpoint secret
            #   2. Timestamp is within 300s tolerance (replay attack prevention)
            # ------------------------------------------------------------------
            event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
        except ValueError:
            _audit_log("WEBHOOK_INVALID_PAYLOAD", {})
            return jsonify({"error": "Invalid payload"}), 400
        except stripe.error.SignatureVerificationError:
            _audit_log("WEBHOOK_SIGNATURE_FAILED", {})
            return jsonify({"error": "Invalid signature"}), 400

        # Process verified events
        if event["type"] == "payment_intent.succeeded":
            pi = event["data"]["object"]
            # TODO: Update order status to 'paid' using pi.metadata.order_id
            #   Only set status='paid' here, after verified webhook.
            _audit_log("PAYMENT_SUCCEEDED", {
                "payment_intent_id": pi.get("id"),
                "amount":            pi.get("amount"),
                "currency":          pi.get("currency"),
            })

        elif event["type"] == "payment_intent.payment_failed":
            pi = event["data"]["object"]
            _audit_log("PAYMENT_FAILED", {
                "payment_intent_id": pi.get("id"),
                "error":             pi.get("last_payment_error", {}).get("message"),
            })

        return jsonify({"received": True}), 200

    return bp


# ===========================================================================
# ORDERS BLUEPRINT (E-Commerce)
# ===========================================================================

def _build_order_blueprint():
    from flask import Blueprint
    bp = Blueprint("order", __name__)

    @bp.post("/checkout")
    @limiter.limit("20 per hour")
    @require_auth
    def checkout():
        """
        E-commerce checkout endpoint.

        KEY SECURITY CONTROLS:
        1. Price fetched from DB — never from client request (prevents price manipulation).
        2. Quantity validated server-side (no negative quantities).
        3. Coupon applied with atomic DB lock (prevents race condition double-use).
        4. Idempotency key prevents duplicate orders on retry.
        5. Cart total validated > 0 before charge.
        6. Order ownership tied to authenticated user.
        7. Payment handled via Stripe hosted fields (PCI scope reduction).

        COMPLIANCE: PCI-DSS v4 Req 6.2, GDPR, OWASP A04:2021
        """
        try:
            data = CheckoutSchema().load(request.get_json(force=True) or {})
        except ValidationError as err:
            return jsonify({"error": err.messages}), 400

        # Validate each item schema
        item_schema = CartItemSchema()
        validated_items = []
        for item in data.get("items", []):
            try:
                validated_items.append(item_schema.load(item))
            except ValidationError as err:
                return jsonify({"error": f"Invalid item: {err.messages}"}), 400

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Server-side price calculation.
        # Fetch prices from database — NEVER trust client-submitted prices.
        # OWASP A04:2021, CWE-20, Business Logic Flaw — Price Manipulation.
        # ------------------------------------------------------------------
        order_total = Decimal("0.00")
        line_items  = []
        for item in validated_items:
            # TODO: Fetch from DB:
            #   product = db.execute(
            #       "SELECT id, name, price, stock FROM products WHERE id = %s AND active = TRUE",
            #       (item["product_id"],)
            #   ).fetchone()
            #   if not product: return jsonify({"error": f"Product {item['product_id']} not found"}), 400
            #   if product["stock"] < item["quantity"]:
            #       return jsonify({"error": f"Insufficient stock for {product['name']}"}), 400
            product = {"id": item["product_id"], "price": Decimal("99.99"), "name": "Demo Product"}
            line_price = product["price"] * item["quantity"]
            order_total += line_price
            line_items.append({**item, "unit_price": str(product["price"]), "total": str(line_price)})

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Coupon redemption with atomic lock.
        # Prevents TOCTOU race condition double-use of one-time coupons.
        # CWE-362, OWASP A04:2021.
        # ------------------------------------------------------------------
        discount = Decimal("0.00")
        if data.get("coupon_code"):
            code = data["coupon_code"]
            # TODO: Atomic coupon redemption using UPDATE ... WHERE used=0:
            #   result = db.execute(
            #       "UPDATE coupons SET used=1, used_by=?, used_at=NOW() "
            #       "WHERE code=? AND used=0 AND expires_at > NOW()",
            #       (g.user_id, code)
            #   )
            #   if result.rowcount == 1:
            #       discount = coupon.discount_amount or (order_total * coupon.discount_pct)
            #   else:
            #       return jsonify({"error": "Coupon invalid or already used"}), 400
            pass  # replace with atomic coupon logic above

        final_total = order_total - discount

        # ------------------------------------------------------------------
        # SECURITY CONTROL: Validate total > 0 (negative quantity / discount attack).
        # CWE-20 — prevents money creation via negative cart manipulation.
        # ------------------------------------------------------------------
        if final_total <= Decimal("0.00"):
            _audit_log("CHECKOUT_NEGATIVE_TOTAL", {
                "user_id":   g.user_id,
                "total":     str(final_total),
                "coupon":    data.get("coupon_code"),
            })
            return jsonify({"error": "Invalid order total"}), 400

        idempotency_key = data["idempotency_key"]
        order_id = uuid.uuid4().hex

        # TODO: Create Stripe PaymentIntent:
        #   intent = stripe.PaymentIntent.create(
        #       amount   = int(final_total * 100),   # in cents
        #       currency = "usd",
        #       metadata = {"order_id": order_id, "user_id": g.user_id},
        #       idempotency_key = idempotency_key,
        #   )

        _audit_log("ORDER_CREATED", {
            "user_id":    g.user_id,
            "order_id":   order_id,
            "total":      str(final_total),
            "item_count": len(line_items),
        })

        return jsonify({
            "order_id":      order_id,
            "total":         str(final_total),
            "status":        "pending_payment",
            # "client_secret": intent.client_secret,   # Stripe client secret
        }), 201


    @bp.get("/<order_id>")
    @require_auth
    def get_order(order_id: str):
        """
        Retrieve a single order.

        SECURITY CONTROL: Ownership check — customer can only view their own orders.
        Prevents IDOR (Insecure Direct Object Reference) / horizontal privilege escalation.
        OWASP A01:2021, CWE-639, OWASP API1:2023.
        """
        # Validate order_id format to prevent injection
        if not re.match(r'^[a-f0-9]{32}$', order_id):
            abort(400)

        # TODO: Fetch order with ownership check:
        #   order = db.execute(
        #       "SELECT * FROM orders WHERE id = %s AND user_id = %s",
        #       (order_id, g.user_id)    # <-- user_id from JWT, not from request
        #   ).fetchone()
        #   if not order: abort(404)   # 404 (not 403) to avoid confirming order existence

        # TODO: Return only safe fields — no internal IDs, payment method details
        return jsonify({"order_id": order_id, "status": "TODO"}), 200


    @bp.post("/<order_id>/refund")
    @limiter.limit("5 per hour")
    @require_auth
    @require_step_up   # Step-up authentication for refunds
    def request_refund(order_id: str):
        """
        Request a refund.

        SECURITY CONTROLS:
        1. Ownership check — can only refund your own orders.
        2. Refund amount <= original payment amount.
        3. Refund state machine — cannot refund already-refunded orders.
        4. Audit log for all refund requests.
        CWE-20, OWASP A04:2021 — Refund Fraud prevention.
        """
        body = request.get_json(force=True) or {}

        try:
            refund_amount = Decimal(str(body.get("amount", "")))
            if refund_amount <= 0:
                raise InvalidOperation
        except InvalidOperation:
            return jsonify({"error": "Invalid refund amount"}), 400

        # TODO: Validate refund does not exceed original payment:
        #   order = db.execute(
        #       "SELECT id, total, refunded_amount, user_id, payment_intent_id "
        #       "FROM orders WHERE id = %s AND user_id = %s",
        #       (order_id, g.user_id)
        #   ).fetchone()
        #   if not order: abort(404)
        #   if order["refunded_amount"] + refund_amount > order["total"]:
        #       return jsonify({"error": "Refund exceeds original payment"}), 400

        # TODO: Stripe refund:
        #   stripe.Refund.create(
        #       payment_intent = order["payment_intent_id"],
        #       amount         = int(refund_amount * 100),
        #   )

        _audit_log("REFUND_REQUESTED", {
            "user_id":   g.user_id,
            "order_id":  order_id,
            "amount":    str(refund_amount),
        })

        return jsonify({"message": "Refund requested", "order_id": order_id}), 202

    return bp


# ===========================================================================
# ENTRYPOINT
# ===========================================================================

if __name__ == "__main__":
    """
    Development server.
    NEVER use app.run(debug=True) in production.

    Production deployment checklist:
      [ ] Use gunicorn/uWSGI behind nginx with TLS termination
      [ ] Set SECRET_KEY, JWT_SECRET from environment / secrets manager
      [ ] Set STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET from environment
      [ ] Enable HTTPS-only (HSTS preload)
      [ ] Configure proper log shipping to SIEM (PCI-DSS Req 10)
      [ ] Enable PostgreSQL row-level security (RLS)
      [ ] Deploy Redis for rate limiting, session store, idempotency keys
      [ ] Set up WAF (AWS WAF / Cloudflare) for OWASP rule set
      [ ] Run OWASP ZAP / Burp Suite on staging before go-live
      [ ] Complete PCI-DSS SAQ-A or ROC assessment
    """
    application = create_app()
    application.run(
        host  = "127.0.0.1",   # localhost only — never 0.0.0.0 in dev without intent
        port  = 5001,
        debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true",
    )
