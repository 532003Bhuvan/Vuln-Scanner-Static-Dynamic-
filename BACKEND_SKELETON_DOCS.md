# Banking & E-Commerce Secure Backend Skeleton
### Technical Architecture & Developer Guide

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Tech Stack](#2-tech-stack)
3. [Project Structure](#3-project-structure)
4. [Security Architecture](#4-security-architecture)
5. [API Endpoints Reference](#5-api-endpoints-reference)
6. [Authentication & Authorization Flow](#6-authentication--authorization-flow)
7. [Database Design Patterns](#7-database-design-patterns)
8. [Payment Integration Guide](#8-payment-integration-guide)
9. [Environment Variables](#9-environment-variables)
10. [Installation & Setup](#10-installation--setup)
11. [Security Controls Summary](#11-security-controls-summary)
12. [Compliance Mapping](#12-compliance-mapping)
13. [Production Deployment Checklist](#13-production-deployment-checklist)
14. [Common Attack Scenarios & Mitigations](#14-common-attack-scenarios--mitigations)

---

## 1. Project Overview

This skeleton provides a **production-ready, security-hardened Flask backend** for banking and e-commerce applications. Every design decision is driven by a concrete security control mapped to a compliance requirement.

### What This Skeleton Covers

| Domain | Focus Area |
|---|---|
| **Banking** | Fund transfers, OTP-based step-up auth, transaction locking, audit trails |
| **E-Commerce** | Checkout, payment webhooks, coupon redemption, order management |
| **Shared** | JWT auth, rate limiting, input validation, security headers, error handling |

### Design Principles

- **Deny by default** — every route requires explicit authentication + authorization
- **Server-side truth** — prices, amounts, and roles are always sourced from the database, never from client input
- **Atomic operations** — race-condition-sensitive operations use database-level locking
- **No PII in logs** — structured audit logs use IDs and tokens, never raw personal data
- **Fail securely** — errors return generic messages to the client; full details go to server logs only

---

## 2. Tech Stack

| Component | Technology | Reason |
|---|---|---|
| Web Framework | **Flask 3.x** | Lightweight, explicit control over security |
| Rate Limiting | **Flask-Limiter + Redis** | IP + user-keyed rate limits with persistent counters |
| Input Validation | **Marshmallow** | Schema-based validation, mass-assignment protection |
| Password Hashing | **bcrypt (work factor 12)** | Designed for passwords, slow by design |
| JWT Auth | **PyJWT** | Short-lived tokens, explicit algorithm allowlist |
| Payment Gateway | **Stripe SDK** | PCI-DSS scope reduction via hosted fields |
| Cache / Locks | **Redis** | Idempotency keys, OTP storage, session store |
| Database | **PostgreSQL** | `SELECT FOR UPDATE` row locking for race conditions |
| ORM | **SQLAlchemy** | Parameterized queries via ORM, prevents SQL injection |
| Secrets Management | **python-dotenv / AWS SSM** | No secrets in source code |

---

## 3. Project Structure

```
secure_backend_skeleton.py          ← Main application file (monolith for skeleton)
├── create_app()                    ← Application factory
│
├── Extensions
│   └── Flask-Limiter                ← Global + per-endpoint rate limits
│
├── Security Hooks (before/after request)
│   ├── _check_https()              ← Reject HTTP in production
│   └── _set_security_headers()     ← HSTS, CSP, X-Frame-Options
│
├── Audit Logging
│   └── _audit_log()                ← Structured JSON, PII-free
│
├── Input Validation Schemas
│   ├── RegistrationSchema          ← Email, password strength, phone
│   ├── LoginSchema                 ← Email + password
│   ├── TransferSchema              ← Amount, destination token, OTP, idempotency key
│   ├── CheckoutSchema              ← Cart items, coupon, idempotency key
│   └── CartItemSchema              ← product_id + quantity (min 1, max 99)
│
├── Auth Helpers
│   ├── _create_access_token()      ← JWT with step_up flag
│   ├── _verify_access_token()      ← Explicit HS256 only
│   ├── _hash_password()            ← bcrypt rounds=12
│   ├── _check_password()           ← bcrypt verify
│   ├── _generate_otp()             ← secrets.randbelow (CSPRNG)
│   └── _verify_otp()               ← Constant-time + 180s expiry
│
├── Decorators
│   ├── @require_auth               ← Bearer JWT verification
│   ├── @require_step_up            ← OTP step-up flag in JWT
│   └── @require_role(*roles)       ← RBAC enforcement
│
├── Blueprints
│   ├── /api/auth                   ← login, step-up, logout
│   ├── /api/payments               ← transfer, stripe webhook
│   └── /api/orders                 ← checkout, get order, refund
│
└── Error Handlers
    └── All exceptions → generic JSON + correlation ID
```

---

## 4. Security Architecture

### 4.1 Request Lifecycle

```
Client Request
      │
      ▼
[HTTPS Check]  ──── non-HTTPS? ──► 400 Bad Request
      │
      ▼
[Rate Limiter]  ─── exceeded? ──► 429 Too Many Requests
      │
      ▼
[CSRF Validation]  (via Flask-WTF on form endpoints)
      │
      ▼
[JWT Verification]  ─── invalid/expired? ──► 401 Unauthorized
      │
      ▼
[Role Check]  ─── wrong role? ──► 403 Forbidden
      │
      ▼
[Step-Up Check]  ─── no OTP for high-value op? ──► 403 + instructions
      │
      ▼
[Input Validation]  ─── invalid? ──► 400 + field errors
      │
      ▼
[Business Logic + DB (with locking)]
      │
      ▼
[Audit Log]  (non-blocking, PII-free)
      │
      ▼
[Response + Security Headers]
```

### 4.2 Token Architecture

```
┌─────────────────────────────────────────────────────────┐
│  LOGIN                                                  │
│  POST /api/auth/login                                   │
│  ─────────────────────────────────────────────────────  │
│  Returns:                                               │
│   access_token  (JWT, 15 min, step_up=false)           │
│   refresh_token (opaque hex, 7 days, stored in Redis)  │
└─────────────────────────────────────────────────────────┘
                         │
                         │ Use access_token as Bearer
                         ▼
┌─────────────────────────────────────────────────────────┐
│  STANDARD ROUTES  (require_auth)                        │
│  GET /api/orders/<id>                                   │
│  POST /api/orders/checkout                              │
└─────────────────────────────────────────────────────────┘
                         │
                         │ High-value operation needed
                         ▼
┌─────────────────────────────────────────────────────────┐
│  STEP-UP AUTH                                           │
│  POST /api/auth/step-up  { "otp": "123456" }           │
│  ─────────────────────────────────────────────────────  │
│  Returns: new access_token (15 min, step_up=true)      │
└─────────────────────────────────────────────────────────┘
                         │
                         │ Use step-up token as Bearer
                         ▼
┌─────────────────────────────────────────────────────────┐
│  PROTECTED ROUTES  (require_auth + require_step_up)     │
│  POST /api/payments/transfer                            │
│  POST /api/orders/<id>/refund                          │
└─────────────────────────────────────────────────────────┘
```

---

## 5. API Endpoints Reference

### Auth Endpoints — `/api/auth`

#### `POST /api/auth/login`
Authenticate user. Returns JWT access token and opaque refresh token.

**Rate limit:** 5 requests / minute / IP

**Request body:**
```json
{
  "email":    "user@example.com",
  "password": "SecurePassword123!"
}
```

**Success response (200):**
```json
{
  "access_token":  "<JWT>",
  "refresh_token": "<opaque hex>",
  "token_type":    "Bearer",
  "expires_in":    900
}
```

**Error responses:**

| Code | Reason |
|------|--------|
| 400 | Validation error (missing field, invalid email format) |
| 401 | Invalid credentials (intentionally generic — no user enumeration) |
| 403 | Account locked |
| 429 | Too many login attempts |

> **Security Note:** Both "email not found" and "wrong password" return the same `401 Invalid credentials` response. This prevents user enumeration.

---

#### `POST /api/auth/step-up`
Verify OTP for step-up authentication. Required before fund transfers and refunds.

**Rate limit:** 3 requests / minute / IP

**Headers:** `Authorization: Bearer <access_token>`

**Request body:**
```json
{
  "otp": "123456"
}
```

**Success response (200):**
```json
{
  "access_token": "<JWT with step_up=true>",
  "expires_in":   300
}
```

> **Security Note:** Step-up token is valid for only 5 minutes. OTP is single-use — deleted from Redis after successful verification.

---

#### `POST /api/auth/logout`
Invalidates server-side refresh token.

**Headers:** `Authorization: Bearer <access_token>`

**Success response (200):**
```json
{ "message": "Logged out" }
```

---

### Payment Endpoints — `/api/payments`

#### `POST /api/payments/transfer`
Initiate a fund transfer.

**Rate limit:** 10 requests / hour / user
**Auth:** `require_auth` + `require_step_up`

**Request body:**
```json
{
  "to_account_token": "tok_abc123",
  "amount":           "500.00",
  "currency":         "USD",
  "purpose":          "Rent payment",
  "idempotency_key":  "550e8400-e29b-41d4-a716-446655440000",
  "otp":              "123456"
}
```

**Validation rules:**
- `amount`: 0.01 – 100,000.00 (server-side range, not client-enforced)
- `currency`: USD, EUR, GBP, INR only
- `idempotency_key`: UUID — prevents duplicate transfers on network retry
- `to_account_token`: tokenized destination — never raw account/IBAN

**Success response (202):**
```json
{
  "transfer_id": "a3f9c12d...",
  "status":      "pending"
}
```

**Error responses:**

| Code | Reason |
|------|--------|
| 400 | Invalid amount, unsupported currency |
| 401 | Token expired or invalid |
| 403 | Step-up authentication required |
| 402 | Insufficient funds |
| 429 | Hourly transfer limit exceeded |

> **Security Note:** `from_account` is always sourced from the authenticated JWT (`g.user_id`). The request body cannot specify the source account, preventing IDOR on debit accounts.

---

#### `POST /api/payments/stripe/webhooks`
Receives Stripe payment events. Internally marks orders as paid after verified payment.

**Auth:** None (Stripe signs with HMAC-SHA256 — verified server-side)

**Security:**
- Verifies `Stripe-Signature` header using `stripe.Webhook.construct_event()`
- Validates timestamp tolerance (±300 seconds) against replay attacks
- Returns `400` immediately on signature mismatch — no order is marked paid

**Handled events:**

| Event | Action |
|---|---|
| `payment_intent.succeeded` | Mark order as `paid`, trigger fulfillment |
| `payment_intent.payment_failed` | Mark order as `failed`, notify customer |

> **Critical:** Order status `paid` must ONLY be set from this verified webhook handler — never from a return URL or client-side callback.

---

### Order Endpoints — `/api/orders`

#### `POST /api/orders/checkout`
Create a new order and initiate payment.

**Rate limit:** 20 requests / hour / user
**Auth:** `require_auth`

**Request body:**
```json
{
  "items": [
    { "product_id": "prod_abc", "quantity": 2 },
    { "product_id": "prod_xyz", "quantity": 1 }
  ],
  "shipping_address_id": "addr_123",
  "coupon_code":         "SAVE20",
  "idempotency_key":     "uuid-here"
}
```

> **Security Note — Price Manipulation Prevention:**
> The request body contains **no price or total fields**. Prices are fetched exclusively from the database using `product_id`. Client-submitted prices are never trusted.

**Server-side price calculation flow:**
```
For each item:
  product = DB.get(product_id)           ← fetch price from DB
  line_total = product.price * quantity  ← server calculates
  validate quantity ∈ [1, 99]            ← no negative quantities

order_total = sum(line_totals)
if coupon_code:
    apply discount via atomic DB lock
final_total = order_total - discount
assert final_total > 0                   ← prevent money-creation attacks
```

**Success response (201):**
```json
{
  "order_id":      "abc123...",
  "total":         "199.98",
  "status":        "pending_payment",
  "client_secret": "pi_xxx_secret_yyy"
}
```

---

#### `GET /api/orders/<order_id>`
Get a single order. Returns 404 if order belongs to a different user.

**Auth:** `require_auth`

**Security:** Query enforces `WHERE id = ? AND user_id = session.user_id`. Prevents IDOR.
Returns `404` for both "not found" and "not your order" (prevents order ID enumeration).

---

#### `POST /api/orders/<order_id>/refund`
Request a refund.

**Rate limit:** 5 requests / hour / user
**Auth:** `require_auth` + `require_step_up`

**Request body:**
```json
{ "amount": "99.99" }
```

**Validation:**
- `amount` is a positive Decimal (never float)
- `amount` ≤ `original_payment - already_refunded` (fetched from DB)
- Ownership check: order must belong to `g.user_id`

---

## 6. Authentication & Authorization Flow

### Registration → Login → Transfer (Full Flow)

```
1. REGISTER
   POST /api/auth/register
   { email, password (min 12 chars, bcrypt hashed), full_name, phone }

2. LOGIN
   POST /api/auth/login
   → Returns access_token (15 min JWT) + refresh_token (7 day, Redis)

3. USE PROTECTED ENDPOINT
   GET /api/orders/abc123
   Authorization: Bearer <access_token>

4. INITIATE TRANSFER (needs step-up)
   → Server returns 403:
     { "error": "Step-up authentication required",
       "action": "POST /api/auth/step-up with your OTP" }

5. GET OTP (out of band — SMS / TOTP app)

6. STEP-UP
   POST /api/auth/step-up { "otp": "123456" }
   Authorization: Bearer <access_token>
   → Returns new access_token with step_up=true (valid 5 min)

7. TRANSFER
   POST /api/payments/transfer
   Authorization: Bearer <step_up_access_token>
   { to_account_token, amount, currency, idempotency_key, otp }
   → 202 Accepted
```

### Role Hierarchy

```
┌──────────┐
│  admin   │  → All endpoints + user management
├──────────┤
│  staff   │  → Order management, refund approval, reports
├──────────┤
│ customer │  → Own orders, own transfers, own profile
└──────────┘
```

Decorator usage:
```python
@require_role("admin", "staff")
def get_all_orders(): ...

@require_role("admin")
def delete_user(): ...
```

---

## 7. Database Design Patterns

### 7.1 Race-Condition-Safe Balance Transfer

```sql
-- WRONG (vulnerable to TOCTOU race condition):
SELECT balance FROM accounts WHERE id = ?;
-- (check balance >= amount in application code)
UPDATE accounts SET balance = balance - ? WHERE id = ?;

-- CORRECT (atomic, race-condition safe):
BEGIN TRANSACTION;

  -- Acquire exclusive row lock — concurrent requests block here
  SELECT balance FROM accounts WHERE id = ? FOR UPDATE;

  -- Debit with guard — fails if balance insufficient
  UPDATE accounts
  SET balance = balance - ?
  WHERE id = ? AND balance >= ?;

  -- Check exactly 1 row affected (balance was sufficient)
  -- If rowcount != 1, ROLLBACK

  -- Credit destination
  UPDATE accounts SET balance = balance + ? WHERE token = ?;

  -- Record transfer
  INSERT INTO transfers (id, from_id, to_token, amount, idempotency_key)
  VALUES (?, ?, ?, ?, ?);

COMMIT;
```

### 7.2 Atomic Coupon Redemption

```sql
-- Single atomic UPDATE prevents race condition double-use:
UPDATE coupons
SET    used = 1,
       used_by = ?,
       used_at = NOW()
WHERE  code = ?
  AND  used = 0
  AND  expires_at > NOW();

-- Check affected_rows == 1 before applying discount.
-- If affected_rows == 0: coupon already used or expired.
```

### 7.3 Inventory Decrement (No Oversell)

```sql
UPDATE products
SET    stock = stock - ?
WHERE  id = ?
  AND  stock >= ?;  -- atomic guard

-- Check affected_rows == 1 before confirming purchase.
```

### 7.4 Recommended Table Schemas

#### `accounts` table
```sql
CREATE TABLE accounts (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users(id),
    token         VARCHAR(64) UNIQUE NOT NULL,  -- public reference (not account number)
    balance       NUMERIC(18, 2) NOT NULL DEFAULT 0 CHECK (balance >= 0),
    currency      CHAR(3) NOT NULL,
    version       INT NOT NULL DEFAULT 0,       -- optimistic locking
    created_at    TIMESTAMPTZ DEFAULT NOW()
);
-- NO raw account/IBAN stored in application DB — use tokenized reference
```

#### `transfers` table
```sql
CREATE TABLE transfers (
    id              UUID PRIMARY KEY,
    from_account_id UUID NOT NULL REFERENCES accounts(id),
    to_token        VARCHAR(64) NOT NULL,
    amount          NUMERIC(18, 2) NOT NULL CHECK (amount > 0),
    currency        CHAR(3) NOT NULL,
    status          VARCHAR(20) DEFAULT 'pending',
    idempotency_key VARCHAR(64) UNIQUE NOT NULL,  -- prevents duplicates
    created_at      TIMESTAMPTZ DEFAULT NOW()
    -- Do NOT store: PAN, CVV, full account number, PIN
);
```

#### `orders` table
```sql
CREATE TABLE orders (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id),
    status              VARCHAR(20) DEFAULT 'pending_payment',
    total               NUMERIC(12, 2) NOT NULL CHECK (total > 0),
    refunded_amount     NUMERIC(12, 2) DEFAULT 0,
    payment_intent_id   VARCHAR(100),           -- Stripe PI ID (not card data)
    idempotency_key     VARCHAR(64) UNIQUE,
    created_at          TIMESTAMPTZ DEFAULT NOW()
);
```

---

## 8. Payment Integration Guide

### 8.1 Stripe Integration (Recommended)

**Why Stripe?**
- Handles PCI-DSS card data — your backend never touches raw card numbers
- Hosted fields (Stripe Elements) run in Stripe's iframe — scope reduction
- Webhooks are HMAC-signed — fake events are rejected

**Flow:**

```
Frontend                Backend                 Stripe
   │                       │                      │
   │ POST /checkout ───────►│                      │
   │                       │ stripe.PaymentIntent.create()
   │                       │ ─────────────────────►│
   │                       │◄─ {client_secret} ────│
   │◄─ {client_secret} ────│                      │
   │                       │                      │
   │ stripe.confirmPayment(client_secret)          │
   │ ──────────────────────────────────────────────►│
   │                       │                      │ (card captured)
   │                       │◄── webhook: payment_intent.succeeded
   │                       │ verify Stripe-Signature
   │                       │ mark order as 'paid'
   │                       │                      │
```

### 8.2 Webhook Signature Verification

```python
# Required code pattern — never skip this:
event = stripe.Webhook.construct_event(
    payload    = request.get_data(as_text=True),
    sig_header = request.headers.get("Stripe-Signature"),
    secret     = os.environ["STRIPE_WEBHOOK_SECRET"]
)
# construct_event raises:
#   ValueError                       → invalid payload → return 400
#   SignatureVerificationError       → tampered/fake webhook → return 400
```

### 8.3 PCI-DSS Scope Reduction

Using Stripe Elements / Braintree Drop-in UI:

| Approach | Your PCI Scope | Card Data Touches Your Server? |
|---|---|---|
| Hosted fields (Stripe Elements) | SAQ-A (simplest) | No |
| Token API (collect token, send to server) | SAQ-A-EP | No (only token) |
| Direct API (send raw card to server) | SAQ-D (full assessment) | **Yes** — avoid |

**Recommendation:** Always use hosted fields. Your backend only ever sees Stripe `payment_method` IDs, never raw card data.

---

## 9. Environment Variables

| Variable | Required | Description | Example |
|---|---|---|---|
| `SECRET_KEY` | Yes | Flask session signing key (64-byte hex) | `openssl rand -hex 64` |
| `JWT_SECRET` | Yes | JWT signing key (64-byte hex) | `openssl rand -hex 64` |
| `DATABASE_URL` | Yes | PostgreSQL connection string | `postgresql://user:pass@host/db` |
| `REDIS_URL` | Yes | Redis for rate limits, OTPs, idempotency | `redis://localhost:6379/0` |
| `STRIPE_SECRET_KEY` | Yes | Stripe live/test secret key | `sk_live_...` or `sk_test_...` |
| `STRIPE_WEBHOOK_SECRET` | Yes | Stripe webhook endpoint signing secret | `whsec_...` |
| `FLASK_DEBUG` | No | Enable debug mode (never `true` in prod) | `false` |
| `FLASK_ENV` | No | Environment name | `production` |

> **Never hard-code any of these.** Use a `.env` file for local development and a secrets manager (AWS SSM Parameter Store, HashiCorp Vault, Azure Key Vault) in production.

### Generating Secrets

```bash
# Generate SECRET_KEY
python -c "import secrets; print(secrets.token_hex(64))"

# Generate JWT_SECRET
python -c "import secrets; print(secrets.token_hex(64))"
```

---

## 10. Installation & Setup

### Prerequisites

- Python 3.10+
- PostgreSQL 14+
- Redis 7+
- Stripe account (for payment endpoints)

### Step 1 — Install Dependencies

```bash
pip install flask flask-limiter flask-wtf PyJWT bcrypt marshmallow \
            stripe cryptography redis python-dotenv sqlalchemy psycopg2-binary
```

### Step 2 — Environment Configuration

```bash
# Create .env file (do NOT commit to version control)
cat > .env << EOF
SECRET_KEY=<output of: python -c "import secrets; print(secrets.token_hex(64))">
JWT_SECRET=<output of: python -c "import secrets; print(secrets.token_hex(64))">
DATABASE_URL=postgresql://user:password@localhost:5432/banking_db
REDIS_URL=redis://localhost:6379/0
STRIPE_SECRET_KEY=sk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
FLASK_DEBUG=true
EOF
```

### Step 3 — Initialize Database

```bash
# Create tables (run SQL from Section 7.4)
psql $DATABASE_URL -f schema.sql
```

### Step 4 — Start Services

```bash
# Start Redis (local dev)
redis-server

# Start Flask development server
python secure_backend_skeleton.py
# Server runs on http://127.0.0.1:5001
```

### Step 5 — Run Vulnerability Scan on Your Own Code

```bash
# Scan the backend for any introduced vulnerabilities
python banking_ecommerce_rules_engine.py --target secure_backend_skeleton.py --domain all
```

### Production (Gunicorn + Nginx)

```bash
# Install gunicorn
pip install gunicorn

# Run with multiple workers
gunicorn "secure_backend_skeleton:create_app()" \
    --bind 0.0.0.0:8000 \
    --workers 4 \
    --worker-class sync \
    --timeout 30 \
    --access-logfile - \
    --error-logfile -
```

Nginx configuration (TLS termination):
```nginx
server {
    listen 443 ssl http2;
    server_name yourdomain.com;

    ssl_certificate     /etc/letsencrypt/live/yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/yourdomain.com/privkey.pem;
    ssl_protocols       TLSv1.3 TLSv1.2;
    ssl_ciphers         ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload";

    location / {
        proxy_pass         http://127.0.0.1:8000;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}

# Redirect HTTP to HTTPS
server {
    listen 80;
    server_name yourdomain.com;
    return 301 https://$host$request_uri;
}
```

---

## 11. Security Controls Summary

| Control | Implementation | Compliance |
|---|---|---|
| HTTPS enforcement | `_check_https()` before_request hook | PCI-DSS 4.2.1 |
| HSTS header | `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` | PCI-DSS 4.2.1 |
| CSP header | Script-src allowlist (only `self` + Stripe SDK) | PCI-DSS 6.4.3, Magecart |
| Session cookie | `Secure; HttpOnly; SameSite=Strict` | PCI-DSS 6.2.4 |
| Session timeout | 15-minute idle timeout | PCI-DSS 8.2.8, RBI |
| JWT security | HS256 explicit, 15-min expiry, step_up flag | PCI-DSS 8, PSD2 |
| Password hashing | bcrypt work factor 12 | PCI-DSS 8.3.6 |
| OTP generation | `secrets.randbelow()` (CSPRNG) | PCI-DSS 8.3.6, CWE-338 |
| OTP verification | Constant-time comparison + 180s expiry | CWE-208 |
| Step-up auth | `@require_step_up` on transfers + refunds | PSD2 SCA, RBI |
| Rate limiting | Login 5/min, OTP 3/min, transfer 10/hr | PCI-DSS 8.3.4 |
| Input validation | Marshmallow schemas, `unknown=EXCLUDE` | OWASP A03/A04 |
| Mass assignment protection | `EXCLUDE` unknown fields in all schemas | CWE-915 |
| SQL injection | Parameterized queries via SQLAlchemy ORM | OWASP A03, PCI-DSS 6.2.4 |
| IDOR prevention | All queries include `AND user_id = g.user_id` | OWASP A01, CWE-639 |
| Race condition (transfers) | `SELECT ... FOR UPDATE` + atomic UPDATE | CWE-362 |
| Race condition (coupons) | Atomic `UPDATE WHERE used=0` | CWE-362 |
| Price manipulation | Prices always fetched from DB, never from request | OWASP A04 |
| Negative quantities | `validate.Range(min=1)` on all quantity fields | CWE-20 |
| Negative refunds | `refund_amount <= original - already_refunded` | CWE-20 |
| Idempotency | Idempotency key required on all financial mutations | PCI-DSS 6.2 |
| Webhook verification | `stripe.Webhook.construct_event()` HMAC check | OWASP A08, CWE-345 |
| Audit logging | Structured JSON, no PAN/CVV/password | PCI-DSS 10, SOX, GDPR |
| Error handling | Generic messages to client, full detail in logs | OWASP A05, CWE-209 |
| RBAC | `@require_role()` decorator with explicit role list | PCI-DSS 7 |
| No PII in logs | Log user_id + tokens only, never email/phone/address | GDPR Art. 32 |

---

## 12. Compliance Mapping

### PCI-DSS v4 Requirements Covered

| PCI-DSS Req | Requirement Description | Implementation |
|---|---|---|
| 3.2.1 | Do not store sensitive authentication data | No CVV/PIN/PAN storage patterns in skeleton |
| 3.3 | Mask PAN when displayed | Token references used instead of raw account numbers |
| 3.6 | Cryptographic key management | All keys from environment variables / secrets manager |
| 4.2.1 | Strong cryptography for data in transit | HTTPS enforcement + HSTS |
| 6.2.4 | Prevent common software attacks | Input validation, CSRF, SQLi, race condition protections |
| 6.4.3 | Payment page scripts management | CSP header restricts third-party scripts |
| 7 | Restrict access to system components | RBAC decorators |
| 8.3.4 | Invalid authentication attempt limits | Rate limiting on auth endpoints |
| 8.3.6 | Minimum password complexity | 12-char minimum + complexity in RegistrationSchema |
| 8.4 | MFA for access | Step-up OTP for high-value operations |
| 10 | Log and monitor all access | `_audit_log()` on all financial events |

### OWASP Top 10 (2021) Mitigations

| OWASP | Risk | Mitigation in Skeleton |
|---|---|---|
| A01 | Broken Access Control | `@require_auth`, `@require_role`, ownership checks in all queries |
| A02 | Cryptographic Failures | bcrypt passwords, AES keys from secrets manager, HTTPS-only |
| A03 | Injection | SQLAlchemy parameterized queries, no raw string SQL |
| A04 | Insecure Design | Server-side prices, atomic locks, idempotency keys, step-up auth |
| A05 | Security Misconfiguration | `debug=False` in prod, security headers, error handlers |
| A07 | Identification and Auth Failures | bcrypt, CSPRNG OTP, JWT with HS256, rate limits, lockout |
| A08 | Software and Data Integrity | Webhook HMAC verification, SRI pattern in CSP |
| A09 | Security Logging and Monitoring | Structured audit log, correlation IDs, PII-free logging |
| A10 | SSRF | (Applicable for image fetch endpoints — see ECOM-016 rule) |

### GDPR Considerations

| Requirement | Implementation |
|---|---|
| Art. 32 — Security of processing | No PII in logs; tokenized references |
| Art. 17 — Right to erasure | User_id reference design allows data deletion without breaking audit trail |
| Art. 25 — Privacy by design | Minimal data collection in audit logs |
| Breach notification (72h) | Audit logs enable breach timeline reconstruction |

---

## 13. Production Deployment Checklist

### Security

- [ ] `SECRET_KEY` and `JWT_SECRET` generated with `secrets.token_hex(64)` and stored in secrets manager
- [ ] `STRIPE_SECRET_KEY` is a live key (`sk_live_`), not a test key
- [ ] `FLASK_DEBUG=false` in production environment
- [ ] HTTPS-only via nginx — HTTP permanently redirected to HTTPS
- [ ] HSTS preload submitted at [hstspreload.org](https://hstspreload.org)
- [ ] CSP tested with report-only mode first (no legitimate content blocked)
- [ ] Rate limit storage backend is Redis (not memory — resets on restart)
- [ ] Database user has least-privilege access (no DROP/CREATE on production tables)
- [ ] PostgreSQL Row Level Security (RLS) enabled on `orders` and `accounts` tables
- [ ] All `TODO:` sections in `secure_backend_skeleton.py` implemented

### Payments

- [ ] Stripe webhook endpoint registered in Stripe Dashboard
- [ ] `STRIPE_WEBHOOK_SECRET` matches the endpoint's signing secret in Dashboard
- [ ] Test webhook delivery with `stripe trigger payment_intent.succeeded`
- [ ] Payment flow tested end-to-end with Stripe test cards

### Logging & Monitoring

- [ ] Audit logs shipped to SIEM in real-time (Splunk, Azure Sentinel, AWS CloudWatch)
- [ ] Alerts configured for: login failures > 10/min, CRITICAL audit events, 429 spikes
- [ ] Log retention policy set (PCI-DSS: 12 months, 3 months online)
- [ ] No PII or card data appearing in any log output (run a scan)

### Testing

- [ ] Run `banking_ecommerce_rules_engine.py --target .` on the final codebase
- [ ] Run OWASP ZAP or Burp Suite against staging environment
- [ ] Load test rate-limited endpoints to verify limits work under concurrency
- [ ] Test race condition protection: run 50 simultaneous transfer requests
- [ ] Test webhook rejection: POST fake event without `Stripe-Signature` header → must return 400
- [ ] Test price manipulation: submit checkout with price field → must be ignored

### Compliance

- [ ] Complete PCI-DSS SAQ-A (if using Stripe hosted fields) or engage QSA
- [ ] GDPR Data Processing Agreement (DPA) signed with all data processors
- [ ] RBI compliance review (if operating in India)
- [ ] Penetration test by certified firm before go-live

---

## 14. Common Attack Scenarios & Mitigations

### Attack 1 — Price Manipulation at Checkout

**What the attacker does:**
Intercepts POST /api/orders/checkout with Burp Suite and adds `"price": 0.01` to the request body.

**Why it fails with this skeleton:**
`CheckoutSchema` uses `unknown=EXCLUDE` — any field not defined in the schema is silently dropped. There is no `price` field in `CheckoutSchema`. The server fetches prices from the database for every `product_id` in the items list, ignoring anything the client submits.

---

### Attack 2 — Double-Spend via Concurrent Transfers

**What the attacker does:**
Sends 50 simultaneous transfer requests for $100 with a $150 balance, hoping all 50 pass the balance check before any deduction commits.

**Why it fails with this skeleton:**
The transfer uses `SELECT ... FOR UPDATE`. The first concurrent request acquires the row lock. All other 49 requests block at the database level until the first transaction commits. After commit, the balance is $50 — the next request's `UPDATE ... WHERE balance >= 100` fails, and `rowcount == 0` causes the transaction to roll back.

---

### Attack 3 — Fake Stripe Webhook (Payment Without Paying)

**What the attacker does:**
Posts `{"type": "payment_intent.succeeded", "data": {"object": {"metadata": {"order_id": "abc"}}}}` directly to `/api/payments/stripe/webhooks`.

**Why it fails with this skeleton:**
`stripe.Webhook.construct_event()` verifies the `Stripe-Signature` header using HMAC-SHA256 with the endpoint secret. A request without this header (or with an invalid signature) raises `SignatureVerificationError` and the handler returns 400 immediately — the order status is never updated.

---

### Attack 4 — JWT Algorithm Confusion (alg: none)

**What the attacker does:**
Crafts a JWT with `{"alg": "none"}` in the header and `{"role": "admin"}` in the payload.

**Why it fails with this skeleton:**
`_verify_access_token()` calls `jwt.decode()` with `algorithms=["HS256"]` — an explicit allowlist with a single algorithm. PyJWT will reject any token not signed with HS256, including `alg=none` tokens.

---

### Attack 5 — OTP Brute Force

**What the attacker does:**
Calls `POST /api/auth/step-up` repeatedly, trying all 1,000,000 possible 6-digit OTPs.

**Why it fails with this skeleton:**
Flask-Limiter restricts `/api/auth/step-up` to **3 requests per minute per IP**. At that rate, brute-forcing 1,000,000 combinations would take ~231 days. Additionally, the OTP expires after 180 seconds — long before any brute force makes meaningful progress.

---

### Attack 6 — Order IDOR (Viewing Another Customer's Order)

**What the attacker does:**
Calls `GET /api/orders/abc123` where `abc123` is an order belonging to a different user.

**Why it fails with this skeleton:**
The database query is always:
```sql
SELECT * FROM orders WHERE id = ? AND user_id = ?
```
The `user_id` parameter is sourced from the verified JWT (`g.user_id`), not from the request. If the order exists but belongs to another user, no row is returned and the endpoint returns 404 — indistinguishable from a genuinely missing order.

---

### Attack 7 — Coupon Race Condition (Double Redemption)

**What the attacker does:**
Sends 20 simultaneous checkout requests all using the same one-time coupon code, hoping multiple requests read the coupon as "unused" before any marks it as "used".

**Why it fails with this skeleton:**
The coupon redemption uses a single atomic SQL statement:
```sql
UPDATE coupons SET used=1 WHERE code=? AND used=0
```
Only one concurrent request can update a row where `used=0`. All others will find `used=1` (or the first has already flipped it) and return `affected_rows=0`, triggering a rejection before any discount is applied.

---

*Document version: 1.0 | Last updated: June 2026 | Based on: PCI-DSS v4, OWASP Top 10 2021, OWASP API Top 10 2023*
