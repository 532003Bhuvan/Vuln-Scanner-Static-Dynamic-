#!/usr/bin/env python3
"""
=============================================================================
  DYNAMIC ANALYSIS ENGINE — ARCHITECTURE-INFORMED SECURITY ANALYSIS (AISA)
=============================================================================

  Concept:
    Traditional DAST requires a live application. This engine performs
    "documentation-driven dynamic analysis": it extracts the INTENDED
    architecture and security requirements from design documents (HLD, LLD,
    architecture diagrams, API specs) and verifies those requirements are
    actually implemented in the codebase.

    Gap = INTENDED SECURITY (docs) — ACTUAL SECURITY (code)

  Supported Documentation Formats:
    • Markdown (.md)           — HLD / LLD narrative documents
    • Plain text (.txt)        — specification files
    • OpenAPI / Swagger        — .yaml, .yml, .json  API specs
    • PlantUML (.puml)         — architecture-as-code diagrams
    • draw.io XML (.drawio, .xml) — visual architecture diagrams
    • reStructuredText (.rst)  — alternative narrative docs

  Analysis Checks (20 categories — prefix DYNA-):
    DYNA-001  Authentication Coverage Gap
    DYNA-002  Authorization / RBAC Gap
    DYNA-003  Missing Rate Limiting
    DYNA-004  Sensitive Data Unprotected
    DYNA-005  Trust Boundary Violation
    DYNA-006  Missing Audit Logging
    DYNA-007  CSRF Protection Gap
    DYNA-008  CORS Policy Violation
    DYNA-009  Encryption Requirement Gap
    DYNA-010  Input Validation Gap
    DYNA-011  Session Management Gap
    DYNA-012  External Dependency Trust Gap
    DYNA-013  Privilege Escalation Path
    DYNA-014  Security Headers Gap
    DYNA-015  Webhook Signature Verification Gap
    DYNA-016  Component Isolation Violation
    DYNA-017  Open Redirect Path
    DYNA-018  Secrets Management Gap
    DYNA-019  Undocumented Endpoint Exposure
    DYNA-020  Data Flow Security Gap

  Usage:
    python dynamic_analysis_engine.py --code ./src --docs hld.md lld.md openapi.yaml
    python dynamic_analysis_engine.py --code ./src --docs ./docs/ --output report.json
=============================================================================
"""

import re
import os
import sys
import json
import hashlib
import argparse
import textwrap
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Optional, Tuple, Set

# PyYAML is optional — degrade gracefully
try:
    import yaml as _yaml
    _YAML_AVAILABLE = True
except ImportError:
    _YAML_AVAILABLE = False


# =============================================================================
# DOCUMENTATION PATTERN CONSTANTS
# =============================================================================

# -- Endpoint extraction from prose / markdown --------------------------------
_DOC_ENDPOINT_PATTERNS: List[str] = [
    r'\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(/[\w/{}:._\-]+)',
    r'(?:endpoint|route|path|url|uri)\s*[=:]\s*[`"\']?((?:/[\w/{}:._\-]+)+)[`"\']?',
    r'`((?:GET|POST|PUT|DELETE|PATCH)\s+/[\w/{}:._\-]+)`',
    r'(?:api|v\d+)\s*/\s*([\w/{}._\-]+)',
]

# -- Authentication requirements in prose -------------------------------------
_DOC_AUTH_REQUIRED = [
    r'(?:requires?|must\s+have|needs?)\s+(?:authentication|auth\b|login|token)',
    r'(?:authenticated|protected|secured|authorized)\s+(?:endpoint|route|api|resource)',
    r'(?:JWT|bearer\s+token|access\s+token|API\s+key)\s+(?:required|needed|must)',
    r'authentication\s*[=:]\s*(?:required|yes|true|mandatory)',
    r'@(?:jwt_required|login_required|auth_required)',
    r'user\s+must\s+be\s+(?:logged\s+in|authenticated)',
]
_DOC_AUTH_NOT_REQUIRED = [
    r'(?:public|no\s+auth|unauthenticated|anonymous)\s+(?:endpoint|route|api|access)',
    r'authentication\s*[=:]\s*(?:none|no|false|optional)',
    r'open\s+endpoint',
]

# -- Rate limiting mentions ---------------------------------------------------
_DOC_RATELIMIT_PATTERNS = [
    r'rate[_\s-]?limit',
    r'throttl(?:e|ing)',
    r'\d+\s+requests?\s+per\s+(?:second|minute|hour)',
    r'max(?:imum)?\s+\d+\s+(?:calls?|requests?|attempts?)',
    r'brute[_\s-]?force\s+protection',
]

# -- Sensitive data mentions --------------------------------------------------
_DOC_SENSITIVE_PATTERNS = [
    r'\b(?:PII|personally\s+identifiable|personal\s+data)\b',
    r'\b(?:password|passwd|passphrase|secret|credential)\b',
    r'\b(?:credit[_\s]?card|card\s+number|CVV|CVC|PAN)\b',
    r'\b(?:SSN|social\s+security|national\s+id|TIN|tax\s+id)\b',
    r'\b(?:bank[_\s]?account|IBAN|routing\s+number|SWIFT)\b',
    r'\b(?:health\s+(?:data|record)|medical|PHI|HIPAA)\b',
    r'\b(?:biometric|fingerprint|facial)\b',
    r'encrypt(?:ed)?\s+at\s+rest',
    r'(?:must|should)\s+(?:not\s+be\s+(?:logged|stored\s+in\s+plain)|be\s+(?:masked|redacted|hashed))',
]

# -- Encryption requirements -------------------------------------------------
_DOC_ENCRYPTION_PATTERNS = [
    r'\bencrypt(?:ed|ion|ing)?\b',
    r'\bTLS\s*(?:1\.[23])?\b',
    r'\bHTTPS\s+(?:only|required|mandatory)\b',
    r'\b(?:AES|RSA)\b',
    r'\bat\s+rest\b',
    r'\bin\s+transit\b',
    r'\bend[_\s-]to[_\s-]end\s+encrypt',
]

# -- Audit / activity logging requirements -----------------------------------
_DOC_AUDIT_PATTERNS = [
    r'audit\s+log',
    r'activity\s+log',
    r'security\s+log',
    r'access\s+log',
    r'(?:must|should)\s+(?:be\s+)?log(?:ged|ging)\b',
    r'(?:tracked|recorded)\s+for\s+(?:compliance|audit)',
    r'non[_\s-]?repudiation',
    r'trail\s+(?:of\s+)?(?:all\s+)?(?:action|transaction)',
    r'immutable\s+log',
]

# -- CSRF requirements -------------------------------------------------------
_DOC_CSRF_PATTERNS = [
    r'\bCSRF\b', r'\bXSRF\b',
    r'cross[_\s-]?site\s+request\s+forg',
    r'(?:anti[_\s-]?)?CSRF\s+token',
    r'state[_\s-]?changing\s+(?:operations?|requests?)',
]

# -- CORS requirements -------------------------------------------------------
_DOC_CORS_PATTERNS = [
    r'\bCORS\b',
    r'cross[_\s-]?origin',
    r'allowed?\s+origins?\b',
    r'Access-Control-Allow-Origin',
]

# -- Role / RBAC requirements ------------------------------------------------
_DOC_ROLE_PATTERNS = [
    r'\b(?:admin|administrator)\s+(?:role|access|only|required)\b',
    r'\b(?:role[s]?|permission[s]?|privilege[s]?)\s*[=:]\s*[\w,\s]+',
    r'\b(?:RBAC|role[_\s-]?based\s+access)\b',
    r'only\s+(?:admin|administrator|manager|staff)\s+can\b',
    r'\b(?:superuser|readonly|viewer|editor|operator)\b',
]

# -- Webhook integration mentions --------------------------------------------
_DOC_WEBHOOK_PATTERNS = [
    r'\bwebhook\b',
    r'\bcallback\s+(?:url|endpoint|route)\b',
    r'payment\s+(?:notification|callback|event)',
    r'\b(?:Stripe|PayPal|Braintree|Razorpay|Square)\s+(?:webhook|event)',
]

# -- Session management requirements -----------------------------------------
_DOC_SESSION_PATTERNS = [
    r'session\s+(?:timeout|expir|duration|lifetime)',
    r'(?:token|JWT)\s+(?:expir|TTL|lifetime)',
    r'(?:idle|inactivity)\s+timeout',
    r'auto[_\s-]?log(?:out|off)\s+after',
    r'session\s+(?:rotate|invalidat)',
]

# -- Component / trust boundary mentions -------------------------------------
_DOC_COMPONENT_HEADING = re.compile(
    r'^#{1,4}\s+(.{3,60}(?:service|gateway|server|api|layer|module|'
    r'component|database|db|cache|queue|proxy|load\s*balancer|auth|backend|frontend).*)',
    re.IGNORECASE | re.MULTILINE,
)
_DOC_TRUST_BOUNDARY_PATTERNS = [
    r'\b(?:internal|external)\s+(?:network|zone|service|API|component)\b',
    r'\bDMZ\b',
    r'\b(?:trust(?:ed)?|untrust(?:ed)?)\s+(?:zone|network|service)\b',
    r'\bpublic\s+(?:internet|facing|API)\b',
    r'\bprivate\s+(?:network|cloud|subnet)\b',
    r'trust\s+boundar(?:y|ies)',
]
_DOC_EXTERNAL_SERVICE_PATTERNS = [
    r'\b(?:third[_\s-]?party|3rd[_\s-]?party|external\s+(?:service|provider|API|vendor))\b',
    r'\b(?:Stripe|PayPal|Twilio|SendGrid|Firebase|Auth0|Okta|AWS|Azure|GCP)\b',
    r'\bpayment\s+(?:gateway|provider|processor)\b',
    r'\bSMS\s+(?:provider|gateway|service)\b',
    r'\bemail\s+(?:provider|service|gateway)\b',
]


# =============================================================================
# CODE CONTROL DETECTION PATTERNS  (multi-language)
#
# Coverage matrix:
#   Python  — Flask, Django, FastAPI, Starlette
#   Java    — Spring Boot / Spring Security, Jakarta EE, Micronaut, Quarkus
#   Go      — Gin, Echo, Chi, Fiber, net/http
#   Node.js — Express, Fastify, Koa, Hapi
#   TypeScript — NestJS, tRPC, Next.js API routes
#   PHP     — Laravel, Symfony, Slim
#   C#      — ASP.NET Core, Minimal API, MVC
#   Ruby    — Rails, Devise, Pundit, CanCanCan
# =============================================================================

_CODE_AUTH_PATTERNS = [
    # ── Python / Flask / Django / FastAPI ────────────────────────────────────
    r'@(?:jwt_required|login_required|token_required|auth_required|require_auth|authenticated|authorization_required)',
    r'jwt\.decode\s*\(',
    r'verify(?:_jwt|_token|_auth|_bearer)\s*\(',
    r'decode_access_token',
    r'request\.user.*(?:is_authenticated|is_active)',
    r'@requires_auth',
    r'current_user\b',
    r'get_jwt_identity',
    r'verify_jwt_in_request',
    r'token_required',
    r'Depends\s*\(\s*(?:get_current_user|oauth2_scheme|verify_token)',  # FastAPI
    r'HTTPBearer\s*\(',                                                   # FastAPI
    r'OAuth2PasswordBearer\s*\(',                                         # FastAPI
    r'@login_required',                                                   # Django
    r'IsAuthenticated\b',                                                 # Django REST
    r'permission_classes\s*=\s*\[',                                       # Django REST
    # ── Java / Spring Security ────────────────────────────────────────────────
    r'@PreAuthorize\b',
    r'@Secured\s*\(',
    r'@RolesAllowed\s*\(',
    r'SecurityContextHolder\.getContext\(\)',
    r'UsernamePasswordAuthenticationToken\b',
    r'OncePerRequestFilter\b',
    r'JwtAuthenticationFilter\b',
    r'HttpSecurity\b',
    r'WebSecurityConfigurerAdapter\b',
    r'SecurityFilterChain\b',
    r'\.authorizeRequests\(\)',
    r'\.authorizeHttpRequests\(\)',
    r'\.authenticated\(\)',
    r'\.permitAll\(\)',
    r'filterChain\b.*HttpSecurity',
    r'@WithMockUser\b',                                                   # test hint
    r'BasicAuthenticationFilter\b',
    r'BearerTokenAuthenticationFilter\b',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'jwt\.Parse\s*\(',                                                   # golang-jwt / dgrijalva
    r'jwt\.ParseWithClaims\s*\(',
    r'jwtmiddleware\.New\s*\(',                                           # Auth0 go-jwt-middleware
    r'c\.Get\s*\(\s*["\']user["\']',                                      # Gin/Echo context user
    r'r\.Context\(\)\.Value\s*\(',                                        # Chi / net/http context
    r'middleware\.JWT\s*\(',                                              # Echo JWT middleware
    r'ginJwt\.New\s*\(',                                                  # gin-jwt
    r'casbin\b',                                                          # Casbin authz
    # ── Node.js / Express ─────────────────────────────────────────────────────
    r'JWT\.verify\s*\(',
    r'jsonwebtoken\.verify\s*\(',
    r'passport\.authenticate\s*\(',
    r'passport\.use\s*\(',
    r'req\.user\b',
    r'req\.isAuthenticated\s*\(',
    r'express-jwt\b',
    r'Authorization.*Bearer',
    r'verifyToken\s*\(',
    r'authenticate\s*\(',
    # ── NestJS ────────────────────────────────────────────────────────────────
    r'@UseGuards\s*\(',
    r'@Guard\s*\(',
    r'AuthGuard\s*\(',
    r'JwtAuthGuard\b',
    r'@CurrentUser\b',
    r'PassportStrategy\b',
    r'canActivate\s*\(',
    # ── PHP / Laravel / Symfony ───────────────────────────────────────────────
    r'Auth::check\s*\(',
    r'Auth::user\s*\(',
    r'auth\(\)->check\s*\(',
    r'\$this->middleware\s*\(["\']auth',
    r'->middleware\s*\(["\'][^"\')]*auth',
    r'middleware\s*\(["\']auth',
    r'->middleware\s*\.+auth',
    r"middleware\('auth",
    r'"auth(?::api|:sanctum|:passport)?"',
    r"'auth(?::api|:sanctum|:passport)?'",
    r'Authenticate::class',
    r'denyAccessUnlessGranted\s*\(',                                      # Symfony
    r'isGranted\s*\(',                                                    # Symfony
    r'#\[IsGranted\b',                                                    # Symfony attribute
    r'tymon/jwt-auth\b',
    r'JWT::decode\s*\(',
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'\[Authorize\b',
    r'\[AllowAnonymous\b',
    r'\.RequireAuthorization\s*\(',
    r'AddAuthentication\s*\(',
    r'AddJwtBearer\s*\(',
    r'ValidateIssuerSigningKey\b',
    r'HttpContext\.User\b',
    r'ClaimsPrincipal\b',
    r'IAuthenticationService\b',
    r'AddIdentity\s*\(',
    r'UseAuthentication\s*\(',
    # ── Ruby / Rails / Devise ─────────────────────────────────────────────────
    r'before_action\s*:authenticate_user',
    r'authenticate_user!\s*\(',
    r'current_user\b',
    r'user_signed_in\?\s*\(',
    r'devise\b',
    r'warden\b',
    r'JWT\.decode\s*\(',                                                  # ruby-jwt
    r'Knock::AuthenticateUser\b',
]

_CODE_RATE_LIMIT_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'@limiter\.limit',
    r'@rate_limit',
    r'from\s+flask_limiter',
    r'slowapi\b',
    r'from\s+slowapi',
    r'redis.*expire\s*\(',
    r'incr\s*\(.*ttl\s*=',
    # ── Java ──────────────────────────────────────────────────────────────────
    r'RateLimiter\b',
    r'Bucket4j\b',
    r'@RateLimited\b',
    r'resilience4j.*ratelimiter',
    r'RateLimitInterceptor\b',
    r'RateLimitFilter\b',
    r'io\.github\.resilience4j',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'rate\.NewLimiter\s*\(',                                             # golang.org/x/time/rate
    r'limiter\.New\s*\(',
    r'tollbooth\b',
    r'ulule/limiter\b',
    r'didip/tollbooth\b',
    r'gin-contrib/ratelimit\b',
    r'Echo.*RateLimiter\b',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'express-rate-limit\b',
    r'rateLimit\s*\(',
    r'rateLimiter\b',
    r'bottleneck\b',
    r'p-limit\b',
    r'import.*rate.?limit',
    r'require.*rate.?limit',
    # ── NestJS ────────────────────────────────────────────────────────────────
    r'@Throttle\s*\(',
    r'ThrottlerGuard\b',
    r'ThrottlerModule\b',
    r'nestjs/throttler\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'->middleware\s*\(["\']throttle',
    r'RateLimiter::for\s*\(',
    r'RateLimiter::hit\s*\(',
    r'throttle:\d+',
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'AddRateLimiter\s*\(',
    r'RequireRateLimiting\s*\(',
    r'RateLimitingMiddleware\b',
    r'AspNetCoreRateLimit\b',
    r'IpRateLimiting\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'rack-attack\b',
    r'Rack::Attack\b',
    r'throttle\s*\(',
]

_CODE_CSRF_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'@csrf_protect',
    r'csrf\.protect',
    r'CSRFProtect',
    r'WTF_CSRF',
    r'X-CSRF-Token',
    r'csrf_token\s*\(',
    r'validate_csrf\s*\(',
    r'from\s+flask_wtf.*import.*[Cc][Ss][Rr][Ff]',
    r'csrf\.exempt',
    r'CSRF_ENABLED',
    r'CsrfMiddleware\b',                                                  # Django
    r'csrf_exempt\b',                                                     # Django
    r'@csrf_exempt\b',                                                    # Django
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'CsrfToken\b',
    r'\.csrf\(\)',
    r'CsrfFilter\b',
    r'CookieCsrfTokenRepository\b',
    r'\.csrf\(.*disable\(\)',                                             # NOTE: disabled CSRF
    r'csrfTokenRepository\b',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'csurf\b',
    r'csrf\s*\(\)',
    r'require\s*\(["\']csurf',
    r'csrfProtection\b',
    r'lusca\.csrf\b',
    r'helmet\.csrf\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'csrf_field\s*\(',
    r'csrf_token\s*\(',
    r'VerifyCsrfToken\b',
    r"@csrf\b",
    r'_token\s*.*csrf',
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'ValidateAntiForgeryToken\b',
    r'\[AutoValidateAntiforgeryToken\b',
    r'IAntiforgery\b',
    r'AddAntiforgery\s*\(',
    r'AntiforgeryOptions\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'protect_from_forgery\b',
    r'csrf_meta_tags\b',
    r'verified_request\?\b',
    r'form_authenticity_token\b',
]

_CODE_AUDIT_LOG_PATTERNS = [
    # ── Universal ─────────────────────────────────────────────────────────────
    r'audit[_\s]log\b',
    r'AuditLog\b',
    r'audit\.log\s*\(',
    r'security_logger\b',
    r'activity_log\b',
    r'AUDIT\b',
    r'log_security_event\s*\(',
    r'SecurityEvent\b',
    r'log_audit\s*\(',
    r'immutable_log\b',
    # ── Java ──────────────────────────────────────────────────────────────────
    r'AuditingEntityListener\b',
    r'@EntityListeners.*Audit',
    r'RevisionEntity\b',                                                  # Hibernate Envers
    r'@Audited\b',                                                        # Hibernate Envers
    r'AuditReader\b',
    r'AuditService\b',
    r'MDC\.put\s*\(',                                                     # Mapped Diagnostic Context
    # ── Go ────────────────────────────────────────────────────────────────────
    r'audit\.Log\s*\(',
    r'auditlog\b',
    r'logrus\.WithField.*(?:user|action|event)',
    r'zap\.Field.*(?:user|action|event)',
    # ── Node.js / TypeScript ──────────────────────────────────────────────────
    r'winston\.audit\b',
    r'auditLogger\b',
    r'AuditMiddleware\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'activity\(\)',                                                       # spatie/laravel-activitylog
    r'ActivityLog\b',
    r'LogActivity\b',
    r'AuditTrait\b',
    r'owen-it/laravel-auditing\b',
    # ── C# ────────────────────────────────────────────────────────────────────
    r'IAuditLogger\b',
    r'AuditEntry\b',
    r'AuditLog\.Add\b',
    r'EntityFramework.*Audit\b',
    # ── Ruby ──────────────────────────────────────────────────────────────────
    r'audited\b',                                                         # collectiveidea/audited
    r'PaperTrail\b',
    r'has_paper_trail\b',
    r'Logidze\b',
]

_CODE_ENCRYPTION_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'Fernet\s*\(',
    r'AES\.',
    r'\bencrypt\s*\(',
    r'cipher\.encrypt',
    r'bcrypt\.hash\b',
    r'bcrypt\.hashpw\b',
    r'argon2\b',
    r'pbkdf2\b',
    r'hashlib\.pbkdf2_hmac',
    r'cryptography\.fernet',
    r'nacl\b',
    r'EncryptedField\b',
    r'encrypt_field\s*\(',
    # ── Java ──────────────────────────────────────────────────────────────────
    r'Cipher\.getInstance\s*\(',
    r'MessageDigest\.getInstance\s*\(',
    r'BCryptPasswordEncoder\b',
    r'PasswordEncoder\b',
    r'KeyGenerator\.getInstance\s*\(',
    r'SecretKeySpec\b',
    r'GCMParameterSpec\b',
    r'AESUtil\b',
    r'jasypt\b',                                                          # Jasypt encryption
    r'@Column.*columnDefinition.*encrypted',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'aes\.NewCipher\s*\(',
    r'cipher\.NewGCM\s*\(',
    r'bcrypt\.GenerateFromPassword\s*\(',
    r'bcrypt\.CompareHashAndPassword\s*\(',
    r'golang\.org/x/crypto',
    r'crypto/aes\b',
    r'crypto/cipher\b',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'crypto\.createCipheriv\s*\(',
    r'crypto\.scryptSync\s*\(',
    r'bcrypt\.hash\s*\(',
    r'bcryptjs\.hash\s*\(',
    r'argon2\.hash\s*\(',
    r'require\s*\(["\']bcrypt',
    r'require\s*\(["\']crypto',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'Hash::make\s*\(',
    r'bcrypt\s*\(',
    r'Crypt::encrypt\s*\(',
    r'openssl_encrypt\s*\(',
    r'sodium_crypto_\w+\s*\(',
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'Aes\.Create\s*\(',
    r'SHA256\.Create\s*\(',
    r'PasswordHasher\b',
    r'DataProtector\b',
    r'IDataProtectionProvider\b',
    r'Rfc2898DeriveBytes\b',
    r'BCrypt\.Net\b',
    r'Microsoft\.AspNetCore\.Cryptography\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'BCrypt::Password\.create\b',
    r'ActiveSupport::MessageEncryptor\b',
    r'has_secure_password\b',
    r'OpenSSL::Cipher\b',
    r'attr_encrypted\b',                                                  # attr_encrypted gem
]

_CODE_VALIDATION_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'from\s+marshmallow',
    r'from\s+pydantic',
    r'class\s+\w+Schema\s*\(',
    r'class\s+\w+Model\s*\(BaseModel\)',
    r'\.validate\s*\(',
    r'validate_\w+\s*\(',
    r'validator\.',
    r'from\s+cerberus',
    r'from\s+jsonschema',
    r'@validates\b',
    r'fields\.Email\b',
    r'RequestParser\b',                                                   # Flask-RESTful
    # ── Java ──────────────────────────────────────────────────────────────────
    r'@Valid\b',
    r'@Validated\b',
    r'@NotNull\b',
    r'@NotBlank\b',
    r'@Size\s*\(',
    r'@Pattern\s*\(',
    r'@Min\s*\(',
    r'@Max\s*\(',
    r'@Email\b',
    r'BindingResult\b',
    r'javax\.validation\b',
    r'jakarta\.validation\b',
    r'ConstraintViolation\b',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'go-playground/validator\b',
    r'validate\.Struct\s*\(',
    r'validate\.Var\s*\(',
    r'binding:\\?["\']required\\?["\']',                              # Gin binding tag
    r'validate:\\?["\']required\\?["\']',
    r'ShouldBindJSON\s*\(',                                               # Gin
    r'ShouldBindQuery\s*\(',
    r'c\.Bind\s*\(',                                                      # Echo/Gin
    # ── Node.js / TypeScript ──────────────────────────────────────────────────
    r'express-validator\b',
    r'joi\.object\s*\(',
    r'Joi\.\w+\s*\(',
    r'yup\.object\s*\(',
    r'zod\.object\s*\(',
    r'z\.object\s*\(',
    r'class-validator\b',
    r'@IsEmail\b',
    r'@IsNotEmpty\b',
    r'@IsString\b',
    r'@IsInt\b',
    r'celebrate\s*\(',
    r'ajv\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'\$request->validate\s*\(',
    r'Validator::make\s*\(',
    r'FormRequest\b',
    r'rules\s*\(\s*\)\s*\{',
    r'->validated\s*\(',
    r'Assert\\\\NotBlank\b',                                              # Symfony
    r'#\[Assert\\\\',                                                     # Symfony attribute
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'\[Required\b',
    r'\[StringLength\b',
    r'\[Range\b',
    r'\[RegularExpression\b',
    r'ModelState\.IsValid\b',
    r'FluentValidation\b',
    r'AbstractValidator\b',
    r'RuleFor\s*\(',
    r'IValidatableObject\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'validates\s+:\w+',
    r'validates_presence_of\b',
    r'validates_format_of\b',
    r'validates_length_of\b',
    r'validates_uniqueness_of\b',
    r'ActiveModel::Validations\b',
]

_CODE_CORS_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'CORS\s*\(',
    r'from\s+flask_cors',
    r'Access-Control-Allow-Origin',
    r'cors\.init_app',
    r'add_header.*Access-Control',
    r'CORSMiddleware\b',                                                  # FastAPI / Starlette
    r'add_middleware.*CORSMiddleware',
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'@CrossOrigin\b',
    r'CorsConfiguration\b',
    r'CorsConfigurationSource\b',
    r'\.cors\(\)',
    r'addCorsMappings\s*\(',
    r'CorsRegistry\b',
    r'WebMvcConfigurer.*cors',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'cors\.New\s*\(',                                                    # rs/cors
    r'cors\.Default\s*\(',
    r'gin-contrib/cors\b',
    r'echo.*cors\b',
    r'AllowOrigins\s*:',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'require\s*\(["\']cors["\']',
    r'app\.use\s*\(\s*cors\b',
    r'cors\s*\(\s*\{',
    r'fastify-cors\b',
    r'@fastify/cors\b',
    r'hapi-cors\b',
    # ── NestJS ────────────────────────────────────────────────────────────────
    r'app\.enableCors\s*\(',
    r'EnableCors\s*\(',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'fruitcake/laravel-cors\b',
    r'HandleCors\b',
    r'cors\.php\b',
    r"'allowed_origins'",
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'AddCors\s*\(',
    r'UseCors\s*\(',
    r'\.AllowAnyOrigin\s*\(',
    r'WithOrigins\s*\(',
    r'\.AllowAnyHeader\s*\(',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'rack-cors\b',
    r'Rack::Cors\b',
    r'resource\s+["\'].*origins\b',
]

_CODE_CORS_WILDCARD_PATTERNS = [
    r"origins\s*=\s*['\"\[]?\s*['\"]?\*['\"\]]?",
    r'Access-Control-Allow-Origin["\s:]+\*',
    r'allow_all_origins\s*=\s*True',
    r'supports_credentials.*origins.*\*',
    r'\.AllowAnyOrigin\s*\(\)',                                           # C# — allow all
    r'AllowOrigins\s*:\s*\[\s*["\']?\*["\']?\s*\]',                     # Go
    r"allowedOrigins\s*:\s*\[['\"]?\s*\*",                               # Node
    r"'allowed_origins'\s*=>\s*\[\s*'\*'",                               # Laravel
    r'origins\s+["\']?\*["\']?',                                         # Rack::Cors
]

_CODE_SESSION_PATTERNS = [
    # ── Python / Flask ────────────────────────────────────────────────────────
    r'SESSION_COOKIE_SECURE',
    r'SESSION_COOKIE_HTTPONLY',
    r'PERMANENT_SESSION_LIFETIME',
    r'session\.permanent\s*=',
    r'SESSION_TIMEOUT',
    r'app\.config\[.*SESSION',
    r'session\.clear\s*\(',
    r'SESSION_COOKIE_SAMESITE',
    # ── Django ────────────────────────────────────────────────────────────────
    r'SESSION_EXPIRE_AT_BROWSER_CLOSE',
    r'SESSION_COOKIE_AGE',
    r'flush\s*\(\s*\)',                                                   # request.session.flush()
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'SessionCreationPolicy\b',
    r'HttpSession\b',
    r'\.sessionManagement\(\)',
    r'invalidate\s*\(\s*\)',
    r'setMaxInactiveInterval\s*\(',
    r'ConcurrentSessionControlAuthenticationStrategy\b',
    r'SessionFixationProtectionStrategy\b',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'gorilla/sessions\b',
    r'sessions\.NewCookieStore\s*\(',
    r'session\.Options\s*\{',
    r'MaxAge\s*:',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'express-session\b',
    r'session\s*\(\s*\{',
    r'cookie.*secure.*true',
    r'cookie.*httpOnly.*true',
    r'cookie.*sameSite',
    r'resave\s*:\s*false',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'Session::regenerate\s*\(',
    r'session\(\)->flush\s*\(',
    r"'lifetime'\s*=>",
    r"'secure'\s*=>\s*true",
    r"'http_only'\s*=>\s*true",
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'AddSession\s*\(',
    r'UseSession\s*\(',
    r'IdleTimeout\s*=',
    r'CookieHttpOnly\s*=',
    r'IsEssential\s*=',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'session_store\b',
    r'reset_session\b',
    r':expire_after\s*=>',
    r'httponly.*true',
    r'secure.*cookies',
]

_CODE_ROLE_PATTERNS = [
    # ── Python / Flask / Django ───────────────────────────────────────────────
    r'@(?:admin_required|staff_required|requires_role|role_required|permission_required)',
    r'current_user\.(?:is_admin|role|has_role|permissions)',
    r'check_permission\s*\(',
    r'has_role\s*\(',
    r'is_admin\s*\(',
    r'g\.user\.role',
    r'user\[.{0,10}role.{0,10}\]',
    r'user\.get\(["\']role["\']',
    r'require_permission\s*\(',
    r'@permission_required',
    r'permission_required\s*\(',                                          # Django
    r'user_passes_test\s*\(',                                             # Django
    r'IsAdminUser\b',                                                     # DRF
    r'DjangoModelPermissions\b',                                          # DRF
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'@PreAuthorize\s*\(["\']hasRole',
    r'@PreAuthorize\s*\(["\']hasAuthority',
    r'hasRole\s*\(',
    r'hasAuthority\s*\(',
    r'getAuthorities\s*\(\)',
    r'GrantedAuthority\b',
    r'SimpleGrantedAuthority\b',
    r'RoleHierarchy\b',
    r'@RolesAllowed\s*\(',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'casbin\.NewEnforcer\s*\(',
    r'e\.Enforce\s*\(',
    r'HasRole\s*\(',
    r'HasPermission\s*\(',
    r'rbac\b',
    # ── Node.js / TypeScript ──────────────────────────────────────────────────
    r'@Roles\s*\(',                                                       # NestJS
    r'RolesGuard\b',                                                      # NestJS
    r'casl\b',                                                            # CASL library
    r'ability\.can\s*\(',
    r'accessControl\b',
    r'acl\b',
    r'role.*check\b',
    # ── PHP / Laravel / Symfony ───────────────────────────────────────────────
    r'\$this->authorize\s*\(',
    r'Gate::allows\s*\(',
    r'Gate::denies\s*\(',
    r'->can\s*\(',
    r'Policy\b',
    r'denyAccessUnlessGranted\s*\(',                                      # Symfony
    r'voter\b',                                                           # Symfony Voter
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'\[Authorize\s*\(.*Role',
    r'User\.IsInRole\s*\(',
    r'ClaimsIdentity\b',
    r'AddPolicy\s*\(',
    r'RequireRole\s*\(',
    r'RequireClaim\s*\(',
    r'IAuthorizationService\b',
    r'AuthorizationHandler\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'\bauthorize\b',                                                     # Pundit
    r'\bpolicy\s*\(',                                                    # Pundit
    r'\bcan\?\s',                                                          # CanCanCan
    r'\bcannot\?\s',
    r'Ability\b',                                                         # CanCanCan
    r'load_and_authorize_resource\b',
    r'rolify\b',
]

_CODE_HMAC_PATTERNS = [
    # ── Universal ─────────────────────────────────────────────────────────────
    r'hmac\.compare_digest',
    r'verify_signature\s*\(',
    r'validate_webhook\s*\(',
    r'webhook_secret\b',
    r'STRIPE_WEBHOOK_SECRET',
    r'WEBHOOK_SECRET',
    r'compute_signature\s*\(',
    # ── Python ────────────────────────────────────────────────────────────────
    r'hmac\.new\s*\(',
    r'signature\s*=\s*hmac',
    # ── Java ──────────────────────────────────────────────────────────────────
    r'Mac\.getInstance\s*\(\s*["\']HmacSHA',
    r'HmacSHA\d+\b',
    r'MessageAuthenticationCode\b',
    r'WebhookSignature\b',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'hmac\.New\s*\(',
    r'hmac\.Equal\s*\(',
    r'crypto/hmac\b',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'crypto\.createHmac\s*\(',
    r'timingSafeEqual\s*\(',
    r'stripe\.webhooks\.constructEvent\s*\(',
    r'paypal\.notification\.verifyWebhookSignature\s*\(',
    # ── PHP ───────────────────────────────────────────────────────────────────
    r'hash_hmac\s*\(',
    r'hash_equals\s*\(',
    r'Webhook::constructEvent\s*\(',
    # ── C# ────────────────────────────────────────────────────────────────────
    r'HMACSHA\d+\s*\(',
    r'CryptographicOperations\.FixedTimeEquals\s*\(',
    # ── Ruby ──────────────────────────────────────────────────────────────────
    r'OpenSSL::HMAC\.digest\s*\(',
    r'ActiveSupport::SecurityUtils\.secure_compare\s*\(',
    r'Stripe::Webhook\.construct_event\s*\(',
]

_CODE_SECURITY_HEADERS_PATTERNS = [
    # ── Universal header names ────────────────────────────────────────────────
    r'Strict-Transport-Security',
    r'Content-Security-Policy',
    r'X-Frame-Options',
    r'X-Content-Type-Options',
    r'Referrer-Policy',
    r'Permissions-Policy',
    # ── Python ────────────────────────────────────────────────────────────────
    r'talisman\b',
    r'secure_headers\b',
    r"after_request.*header",
    r'HSTS\b',
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'HeaderWriterFilter\b',
    r'XContentTypeOptionsHeaderWriter\b',
    r'\.headers\(\)',
    r'\.frameOptions\(\)',
    r'\.httpStrictTransportSecurity\(\)',
    r'\.contentSecurityPolicy\s*\(',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'secure\.New\s*\(',                                                  # unrolled/secure
    r'negroni-secure\b',
    r'echo.*secure\b',
    r'gin-contrib/secure\b',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'helmet\s*\(',
    r'require\s*\(["\']helmet',
    r'app\.use\s*\(\s*helmet',
    r'fastify-helmet\b',
    r'@fastify/helmet\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'SecurityHeaders\b',
    r'bepsvpt/secure-headers\b',
    # ── C# / ASP.NET Core ─────────────────────────────────────────────────────
    r'AddHsts\s*\(',
    r'UseHsts\s*\(',
    r'app\.Use.*header',
    r'NWebsec\b',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'SecureHeaders\b',
    r'config\.force_ssl\b',
    r'config\.action_dispatch.*default_headers',
]

_CODE_REDIRECT_VALIDATION_PATTERNS = [
    # ── Python ────────────────────────────────────────────────────────────────
    r'is_safe_url\s*\(',
    r'safe_redirect\s*\(',
    r'validate_redirect\s*\(',
    r'urlparse.*netloc',
    r'url_for\s*\(',
    r'redirect_whitelist',
    r'allowed_hosts\b',
    r'ALLOWED_HOSTS',
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'RedirectAttributes\b',
    r'UriComponentsBuilder\.fromHttpUrl\b',
    r'isAllowedRedirect\s*\(',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'url\.Parse\s*\(.*redirect',
    r'trustedRedirect\s*\(',
    # ── Node.js ───────────────────────────────────────────────────────────────
    r'isSafeRedirect\s*\(',
    r'allowedRedirectUrls\b',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'redirect\(\).*route\s*\(',
    r'Redirect::route\s*\(',
    # ── C# ────────────────────────────────────────────────────────────────────
    r'LocalRedirect\s*\(',
    r'IsLocalUrl\s*\(',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'redirect_back.*fallback_location',
    r'url_for\s*\(',
    r'allowed_redirect_urls\b',
]

_CODE_HARDCODED_SECRET_PATTERNS = [
    # ── Language-agnostic assignment patterns ────────────────────────────────
    r'(?:password|passwd|secret|api_key|apikey|auth_token)\s*=\s*["\'][^"\'${}\s]{8,}["\']',
    r'(?:SECRET_KEY|JWT_SECRET|PRIVATE_KEY|SIGNING_KEY)\s*=\s*["\'][^"\'${}\s]{10,}["\']',
    # ── Known token formats ───────────────────────────────────────────────────
    r'(?:sk_live_|pk_live_|rk_live_)[A-Za-z0-9]{20,}',                  # Stripe
    r'(?:AKIA|ASIA)[A-Z0-9]{16}',                                        # AWS access key
    r'ghp_[A-Za-z0-9]{36}',                                              # GitHub PAT
    r'ghs_[A-Za-z0-9]{36}',                                              # GitHub App token
    r'xox[bpoa]-[A-Za-z0-9-]{10,}',                                      # Slack
    r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}',                        # SendGrid
    r'(?:AIza)[A-Za-z0-9_\-]{35}',                                       # Google API key
    r'(?:ya29\.)[A-Za-z0-9_\-]+',                                        # Google OAuth token
    # ── Java properties / YAML ────────────────────────────────────────────────
    r'(?:spring\.datasource\.password|spring\.security\.oauth2.*secret)\s*=\s*\S{6,}',
    # ── PHP ───────────────────────────────────────────────────────────────────
    r"define\s*\(\s*['\"](?:DB_PASSWORD|API_SECRET|AUTH_KEY)['\"],\s*['\"][^'\"]{8,}['\"]",
    # ── C# ────────────────────────────────────────────────────────────────────
    r'(?:Password|ApiKey|Secret)\s*=\s*["\'][^"\'${}\s]{8,}["\']',
    # ── Ruby ──────────────────────────────────────────────────────────────────
    r"(?:password|secret|api_key)\s*=\s*['\"][^'\"$#{}]{8,}['\"]",
]

_CODE_ROUTE_PATTERNS = [
    # ── Python / Flask / FastAPI ──────────────────────────────────────────────
    r'@app\.route\(["\'](.+?)["\']',
    r'@\w+\.route\(["\'](.+?)["\']',
    r'@(?:api|bp|ns|router)\.(?:get|post|put|delete|patch)\(["\'](.+?)["\']',
    r'path\(["\'](.+?)["\'].*views\.',
    r'url\(["\'](.+?)["\'].*views\.',
    # ── Java / Spring ─────────────────────────────────────────────────────────
    r'@RequestMapping\s*\(\s*(?:value\s*=\s*)?["\'](.+?)["\']',
    r'@GetMapping\s*\(\s*["\']?(.+?)["\']?\s*\)',
    r'@PostMapping\s*\(\s*["\']?(.+?)["\']?\s*\)',
    r'@PutMapping\s*\(\s*["\']?(.+?)["\']?\s*\)',
    r'@DeleteMapping\s*\(\s*["\']?(.+?)["\']?\s*\)',
    r'@PatchMapping\s*\(\s*["\']?(.+?)["\']?\s*\)',
    # ── Go ────────────────────────────────────────────────────────────────────
    r'router\.(?:GET|POST|PUT|DELETE|PATCH|Any)\s*\(\s*["\'](.+?)["\']',
    r'r\.(?:GET|POST|PUT|DELETE|PATCH)\s*\(\s*["\'](.+?)["\']',           # Chi
    r'e\.(?:GET|POST|PUT|DELETE|PATCH)\s*\(\s*["\'](.+?)["\']',           # Echo
    r'app\.(?:Get|Post|Put|Delete|Patch)\s*\(\s*["\'](.+?)["\']',         # Fiber
    r'mux\.HandleFunc\s*\(\s*["\'](.+?)["\']',                            # net/http ServeMux
    r'http\.HandleFunc\s*\(\s*["\'](.+?)["\']',
    # ── Node.js / Express ─────────────────────────────────────────────────────
    r'router\.(?:get|post|put|delete|patch)\(["\'](.+?)["\']',
    r"app\.(?:get|post|put|delete|patch)\(['\"](.+?)['\"]",
    r'fastify\.(?:get|post|put|delete|patch)\s*\(\s*["\'](.+?)["\']',
    r'server\.route\s*\(\s*\{[^}]*path\s*:\s*["\'](.+?)["\']',           # Hapi
    # ── NestJS ────────────────────────────────────────────────────────────────
    r'@(?:Get|Post|Put|Delete|Patch|Options|Head|All)\s*\(\s*["\']?(.+?)["\']?\s*\)',
    r'@Controller\s*\(\s*["\'](.+?)["\']',
    # ── PHP / Laravel ─────────────────────────────────────────────────────────
    r'Route::(?:get|post|put|delete|patch|any)\s*\(\s*["\'](.+?)["\']',
    r"Route::(?:get|post|put|delete|patch)\s*\(\s*'(.+?)'",
    # ── C# / ASP.NET ──────────────────────────────────────────────────────────
    r'\[Route\s*\(\s*["\'](.+?)["\']',
    r'app\.Map(?:Get|Post|Put|Delete)\s*\(\s*["\'](.+?)["\']',            # Minimal API
    r'MapControllerRoute\s*\(.*pattern.*["\'](.+?)["\']',
    # ── Ruby / Rails ──────────────────────────────────────────────────────────
    r'(?:get|post|put|delete|patch)\s+["\'](.+?)["\']',
    r'resources\s+:(\w+)',
    r'resource\s+:(\w+)',
    r'namespace\s+:(\w+)',
    r'Route\(["\'](.+?)["\']',
]


# =============================================================================
# DATA MODELS
# =============================================================================

@dataclass
class DocEndpoint:
    method: str
    path: str
    requires_auth: bool
    required_roles: List[str]
    rate_limited: bool
    has_sensitive_data: bool
    source_doc: str
    description: str = ""
    line_number: int = 0


@dataclass
class DocComponent:
    name: str
    component_type: str   # api|service|database|gateway|cache|external|frontend
    is_internal: bool
    source_doc: str
    description: str = ""


@dataclass
class DocSecurityRequirement:
    req_id: str
    description: str
    req_type: str         # auth|authz|crypto|logging|ratelimit|validation|csrf|cors|session|headers|webhook
    applies_to: str       # component / endpoint name or "*" (global)
    source_doc: str
    line_number: int = 0


@dataclass
class ArchitectureContext:
    endpoints: List[DocEndpoint] = field(default_factory=list)
    components: List[DocComponent] = field(default_factory=list)
    security_requirements: List[DocSecurityRequirement] = field(default_factory=list)
    sensitive_entities: List[str] = field(default_factory=list)
    external_services: List[str] = field(default_factory=list)
    trust_boundaries: List[str] = field(default_factory=list)
    webhook_mentioned: bool = False
    session_policy_mentioned: bool = False
    cors_mentioned: bool = False
    audit_required: bool = False
    encryption_required: bool = False
    csrf_required: bool = False
    rate_limit_required: bool = False
    security_headers_required: bool = False
    docs_parsed: List[str] = field(default_factory=list)
    raw_corpus: str = ""


@dataclass
class CodeMap:
    """Aggregated security control presence across entire codebase."""
    has_auth: bool = False
    has_rate_limit: bool = False
    has_csrf: bool = False
    has_audit_log: bool = False
    has_encryption: bool = False
    has_validation: bool = False
    has_cors: bool = False
    has_cors_wildcard: bool = False
    has_session_config: bool = False
    has_role_check: bool = False
    has_hmac: bool = False
    has_security_headers: bool = False
    has_redirect_validation: bool = False

    # Per-feature: files where control was found
    auth_files: List[str] = field(default_factory=list)
    rate_limit_files: List[str] = field(default_factory=list)
    validation_files: List[str] = field(default_factory=list)
    audit_files: List[str] = field(default_factory=list)
    role_files: List[str] = field(default_factory=list)
    hmac_files: List[str] = field(default_factory=list)

    # Hardcoded secrets found
    hardcoded_secrets: List[Tuple[str, int, str]] = field(default_factory=list)  # (file, line, snippet)

    # Routes found in code: path -> [file, ...]
    routes: Dict[str, List[str]] = field(default_factory=dict)

    # All code file paths
    code_files: List[str] = field(default_factory=list)

    # {filepath: content} for targeted searches
    file_contents: Dict[str, str] = field(default_factory=dict)


@dataclass
class DynamicFinding:
    finding_id: str
    check_id: str
    check_name: str
    category: str
    severity: str          # CRITICAL|HIGH|MEDIUM|LOW|INFO
    doc_source: str        # document that defined the requirement
    code_file: str         # code file where gap found ("N/A" if global)
    code_line: int         # 0 if not applicable
    title: str
    description: str
    doc_evidence: str      # what the doc says
    code_evidence: str     # what the code does / lacks
    recommendation: str
    owasp: str
    cwe: str
    confidence: str        # HIGH|MEDIUM|LOW
    impact: str = "Unknown"  # Potential impact: Data Breach, System Compromise, Privilege Escalation, etc.


@dataclass
class DynamicScanResult:
    scan_id: str
    timestamp: str
    docs_analyzed: int
    code_files_analyzed: int
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    endpoints_from_docs: int
    components_from_docs: int
    security_reqs_from_docs: int
    findings: List[DynamicFinding] = field(default_factory=list)
    architecture_summary: Dict = field(default_factory=dict)


# =============================================================================
# ARCHITECTURE PARSER
# =============================================================================

class ArchitectureParser:
    """Parses documentation files to extract an ArchitectureContext."""

    def parse_docs(self, doc_paths: List[str]) -> ArchitectureContext:
        ctx = ArchitectureContext()
        corpus_parts: List[str] = []

        for doc_path in doc_paths:
            try:
                suffix = Path(doc_path).suffix.lower()
                if suffix in (".md", ".txt", ".rst"):
                    self._parse_text_doc(doc_path, ctx)
                elif suffix in (".yaml", ".yml"):
                    self._parse_yaml_doc(doc_path, ctx)
                elif suffix == ".json":
                    self._parse_json_doc(doc_path, ctx)
                elif suffix == ".puml":
                    self._parse_plantuml(doc_path, ctx)
                elif suffix in (".drawio", ".xml"):
                    self._parse_drawio(doc_path, ctx)
                else:
                    # Fallback: treat as text
                    self._parse_text_doc(doc_path, ctx)

                ctx.docs_parsed.append(Path(doc_path).name)
                with open(doc_path, "r", encoding="utf-8", errors="replace") as fh:
                    corpus_parts.append(fh.read())
            except Exception:
                pass

        ctx.raw_corpus = "\n\n".join(corpus_parts)

        # Set global boolean flags based on full corpus
        corpus_lower = ctx.raw_corpus.lower()
        ctx.webhook_mentioned = bool(
            re.search("|".join(_DOC_WEBHOOK_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.session_policy_mentioned = bool(
            re.search("|".join(_DOC_SESSION_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.cors_mentioned = bool(
            re.search("|".join(_DOC_CORS_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.audit_required = bool(
            re.search("|".join(_DOC_AUDIT_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.encryption_required = bool(
            re.search("|".join(_DOC_ENCRYPTION_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.csrf_required = bool(
            re.search("|".join(_DOC_CSRF_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.rate_limit_required = bool(
            re.search("|".join(_DOC_RATELIMIT_PATTERNS), ctx.raw_corpus, re.IGNORECASE)
        )
        ctx.security_headers_required = bool(
            re.search(r'security\s+header|HSTS|CSP|X-Frame', ctx.raw_corpus, re.IGNORECASE)
        )

        # De-duplicate sensitive entities
        ctx.sensitive_entities = list(set(ctx.sensitive_entities))
        ctx.external_services = list(set(ctx.external_services))
        ctx.trust_boundaries = list(set(ctx.trust_boundaries))
        return ctx

    # -------------------------------------------------------------------------
    def _parse_text_doc(self, path: str, ctx: ArchitectureContext) -> None:
        doc_name = Path(path).name
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        lines = text.splitlines()

        # Extract endpoints
        for lineno, line in enumerate(lines, 1):
            for pat in _DOC_ENDPOINT_PATTERNS:
                for m in re.finditer(pat, line, re.IGNORECASE):
                    groups = m.groups()
                    method = groups[0].upper() if len(groups) >= 2 else "ANY"
                    path_val = groups[-1]
                    if not path_val.startswith("/"):
                        continue
                    # Check surrounding context (±5 lines) for auth hints
                    ctx_slice = "\n".join(lines[max(0, lineno - 6):lineno + 5])
                    requires_auth = self._text_has(ctx_slice, _DOC_AUTH_REQUIRED)
                    no_auth = self._text_has(ctx_slice, _DOC_AUTH_NOT_REQUIRED)
                    rate_limited = self._text_has(ctx_slice, _DOC_RATELIMIT_PATTERNS)
                    sensitive = self._text_has(ctx_slice, _DOC_SENSITIVE_PATTERNS)

                    roles: List[str] = []
                    rm = re.search(r'(?:role[s]?|permission[s]?)\s*[=:]\s*([\w,\s]+)', ctx_slice, re.IGNORECASE)
                    if rm:
                        roles = [r.strip() for r in rm.group(1).split(",") if r.strip()]

                    ep = DocEndpoint(
                        method=method,
                        path=path_val,
                        requires_auth=requires_auth and not no_auth,
                        required_roles=roles,
                        rate_limited=rate_limited,
                        has_sensitive_data=sensitive,
                        source_doc=doc_name,
                        line_number=lineno,
                    )
                    if not any(e.path == ep.path and e.method == ep.method for e in ctx.endpoints):
                        ctx.endpoints.append(ep)

        # Extract security requirements
        req_count = len(ctx.security_requirements)
        _req_matchers = [
            (_DOC_AUTH_REQUIRED,       "auth",      "HIGH"),
            (_DOC_RATELIMIT_PATTERNS,  "ratelimit", "HIGH"),
            (_DOC_ENCRYPTION_PATTERNS, "crypto",    "HIGH"),
            (_DOC_AUDIT_PATTERNS,      "logging",   "MEDIUM"),
            (_DOC_CSRF_PATTERNS,       "csrf",      "HIGH"),
            (_DOC_CORS_PATTERNS,       "cors",      "MEDIUM"),
            (_DOC_ROLE_PATTERNS,       "authz",     "HIGH"),
            (_DOC_SESSION_PATTERNS,    "session",   "MEDIUM"),
            (_DOC_WEBHOOK_PATTERNS,    "webhook",   "HIGH"),
        ]
        for lineno, line in enumerate(lines, 1):
            for patterns, req_type, _ in _req_matchers:
                if self._text_has(line, patterns):
                    ctx.security_requirements.append(DocSecurityRequirement(
                        req_id=f"REQ-{len(ctx.security_requirements) + 1:04d}",
                        description=line.strip()[:200],
                        req_type=req_type,
                        applies_to="*",
                        source_doc=doc_name,
                        line_number=lineno,
                    ))

        # Extract components from headings
        for m in _DOC_COMPONENT_HEADING.finditer(text):
            name = m.group(1).strip()
            is_internal = not bool(re.search(r'\bexternal\b', name, re.IGNORECASE))
            ctype = "service"
            if re.search(r'database|db\b|mysql|postgres|mongo|redis', name, re.IGNORECASE):
                ctype = "database"
            elif re.search(r'gateway|proxy|lb|load\s*balancer', name, re.IGNORECASE):
                ctype = "gateway"
            elif re.search(r'cache|redis|memcache', name, re.IGNORECASE):
                ctype = "cache"
            elif re.search(r'queue|broker|kafka|rabbit|sqs', name, re.IGNORECASE):
                ctype = "queue"
            elif re.search(r'frontend|ui\b|client', name, re.IGNORECASE):
                ctype = "frontend"
            elif re.search(r'external|third[_\s-]?party', name, re.IGNORECASE):
                ctype = "external"
                is_internal = False
            ctx.components.append(DocComponent(
                name=name, component_type=ctype,
                is_internal=is_internal, source_doc=doc_name,
            ))

        # Extract sensitive entities
        for pat in _DOC_SENSITIVE_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                ctx.sensitive_entities.append(m.group(0).strip()[:60])

        # Extract external services
        for pat in _DOC_EXTERNAL_SERVICE_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                ctx.external_services.append(m.group(0).strip()[:60])

        # Extract trust boundaries
        for pat in _DOC_TRUST_BOUNDARY_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                ctx.trust_boundaries.append(m.group(0).strip()[:80])

    # -------------------------------------------------------------------------
    def _parse_yaml_doc(self, path: str, ctx: ArchitectureContext) -> None:
        doc_name = Path(path).name
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()

        # Always try text-based extraction first
        self._parse_text_doc(path, ctx)

        if not _YAML_AVAILABLE:
            return

        try:
            data = _yaml.safe_load(raw_text) or {}
        except Exception:
            return

        # OpenAPI 3.x / Swagger 2.x
        paths_obj = data.get("paths", {})
        if not paths_obj:
            return

        security_schemes = (
            data.get("components", {}).get("securitySchemes", {})
            or data.get("securityDefinitions", {})
        )

        for ep_path, path_item in paths_obj.items():
            if not isinstance(path_item, dict):
                continue
            for http_method in ("get", "post", "put", "delete", "patch", "head", "options"):
                op = path_item.get(http_method)
                if not isinstance(op, dict):
                    continue

                # Determine auth requirement
                op_security = op.get("security", data.get("security"))
                requires_auth = op_security is not None and len(op_security) > 0

                # Extract roles from scopes
                roles: List[str] = []
                if requires_auth and isinstance(op_security, list):
                    for sec_entry in op_security:
                        if isinstance(sec_entry, dict):
                            for scopes in sec_entry.values():
                                if isinstance(scopes, list):
                                    roles.extend(scopes)

                rate_limited = bool(
                    op.get("x-ratelimit") or op.get("x-rate-limit") or op.get("x-throttle")
                )
                sensitive = bool(
                    re.search(r'(?:password|credit|ssn|pii|sensitive)', str(op), re.IGNORECASE)
                )
                description = op.get("summary", op.get("description", ""))[:200]

                ep = DocEndpoint(
                    method=http_method.upper(),
                    path=ep_path,
                    requires_auth=requires_auth,
                    required_roles=roles,
                    rate_limited=rate_limited,
                    has_sensitive_data=sensitive,
                    source_doc=doc_name,
                    description=description,
                )
                if not any(e.path == ep.path and e.method == ep.method for e in ctx.endpoints):
                    ctx.endpoints.append(ep)

    # -------------------------------------------------------------------------
    def _parse_json_doc(self, path: str, ctx: ArchitectureContext) -> None:
        doc_name = Path(path).name
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
        try:
            data = json.loads(raw_text)
        except Exception:
            # Not valid JSON — treat as text
            self._parse_text_doc(path, ctx)
            return

        # OpenAPI JSON
        if "paths" in data:
            # Temporarily write to a fake yaml path — reuse yaml parser logic
            # by directly processing the dict
            paths_obj = data.get("paths", {})
            for ep_path, path_item in paths_obj.items():
                if not isinstance(path_item, dict):
                    continue
                for http_method in ("get", "post", "put", "delete", "patch"):
                    op = path_item.get(http_method)
                    if not isinstance(op, dict):
                        continue
                    op_security = op.get("security", data.get("security"))
                    requires_auth = op_security is not None and len(op_security) > 0
                    ep = DocEndpoint(
                        method=http_method.upper(), path=ep_path,
                        requires_auth=requires_auth, required_roles=[],
                        rate_limited=False, has_sensitive_data=False,
                        source_doc=doc_name,
                    )
                    if not any(e.path == ep.path and e.method == ep.method for e in ctx.endpoints):
                        ctx.endpoints.append(ep)
        else:
            # Generic JSON — extract text and parse
            self._parse_text_doc(path, ctx)

    # -------------------------------------------------------------------------
    def _parse_plantuml(self, path: str, ctx: ArchitectureContext) -> None:
        doc_name = Path(path).name
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()

        # Extract actor / component / boundary / database declarations
        for m in re.finditer(
            r'\b(?:actor|component|boundary|database|node|queue|collections|package)\s+'
            r'"?([^"\n]{2,50})"?\s+as\s+\w+',
            text, re.IGNORECASE,
        ):
            name = m.group(1).strip()
            ctype = "service"
            if re.search(r'database|db\b', name, re.IGNORECASE): ctype = "database"
            elif re.search(r'gateway|proxy', name, re.IGNORECASE): ctype = "gateway"
            elif re.search(r'queue|broker', name, re.IGNORECASE): ctype = "queue"
            ctx.components.append(DocComponent(
                name=name, component_type=ctype,
                is_internal=not bool(re.search(r'\bexternal\b', name, re.IGNORECASE)),
                source_doc=doc_name,
            ))

        # Extract trust boundary / package zones
        for m in re.finditer(
            r'(?:package|frame|cloud|node)\s+"?([^"\n]{2,60})"?\s*\{', text, re.IGNORECASE
        ):
            ctx.trust_boundaries.append(m.group(1).strip())

        # Also run text-based extraction for notes/comments
        for pat in _DOC_SENSITIVE_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                ctx.sensitive_entities.append(m.group(0).strip()[:60])

    # -------------------------------------------------------------------------
    def _parse_drawio(self, path: str, ctx: ArchitectureContext) -> None:
        doc_name = Path(path).name
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()

        # Extract cell values (component names)
        for m in re.finditer(r'value="([^"]{2,80})"', text):
            name = m.group(1).strip()
            if name and not re.search(r'[<>&]', name):
                ctype = "service"
                if re.search(r'database|db\b|sql', name, re.IGNORECASE): ctype = "database"
                elif re.search(r'gateway|proxy|lb', name, re.IGNORECASE): ctype = "gateway"
                elif re.search(r'external|3rd|third', name, re.IGNORECASE): ctype = "external"
                ctx.components.append(DocComponent(
                    name=name, component_type=ctype,
                    is_internal=(ctype != "external"),
                    source_doc=doc_name,
                ))

        # Text extraction for security mentions
        for pat in _DOC_SENSITIVE_PATTERNS + _DOC_TRUST_BOUNDARY_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                ctx.sensitive_entities.append(m.group(0).strip()[:60])

    # -------------------------------------------------------------------------
    @staticmethod
    def _text_has(text: str, patterns: List[str]) -> bool:
        return any(re.search(p, text, re.IGNORECASE) for p in patterns)


# =============================================================================
# CODE INSPECTOR
# =============================================================================

class CodeInspector:
    """Scans code files and builds a CodeMap of detected security controls."""

    # Source code file extensions to analyse
    CODE_EXTENSIONS = {
        # Python
        ".py", ".pyw",
        # JavaScript / TypeScript
        ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
        # Java / JVM
        ".java", ".kt", ".kts", ".scala", ".groovy",
        # Go
        ".go",
        # C / C++ / C#
        ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".cs",
        # Ruby
        ".rb", ".rake", ".gemspec",
        # PHP
        ".php", ".phtml",
        # Rust
        ".rs",
        # Swift
        ".swift",
        # Lua / Perl / R / Shell
        ".lua", ".pl", ".pm", ".r", ".sh", ".bash", ".zsh", ".fish",
        # Config / Infrastructure
        ".yaml", ".yml", ".json", ".toml", ".ini", ".properties",
        ".conf", ".config", ".xml", ".env",
        # .NET project files (may contain secrets)
        ".csproj", ".vbproj",
    }
    # Directories to skip
    SKIP_DIRS = {
        # JS/TS
        "node_modules", "bower_components", ".next", ".nuxt", "dist", "build", "out",
        # Python
        "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache",
        # Java / Maven / Gradle
        "target", ".gradle", ".mvn",
        # Go
        "vendor",
        # Ruby
        ".bundle",
        # .NET
        "bin", "obj", "packages",
        # Version control / coverage
        ".git", ".svn", "coverage", ".coverage", "htmlcov",
        # Misc
        "tmp", "temp", "logs", "log",
    }

    def build_code_map(self, code_dir: str) -> CodeMap:
        cm = CodeMap()

        for root, dirs, files in os.walk(code_dir):
            dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS and not d.startswith(".")]
            for fname in files:
                fpath = os.path.join(root, fname)
                if Path(fname).suffix.lower() not in self.CODE_EXTENSIONS:
                    continue
                try:
                    with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                        content = fh.read()
                except Exception:
                    continue

                rel_path = os.path.relpath(fpath, code_dir).replace("\\", "/")
                cm.code_files.append(rel_path)
                cm.file_contents[rel_path] = content

                self._check_file(rel_path, content, cm)

        return cm

    # -------------------------------------------------------------------------
    def _check_file(self, rel_path: str, content: str, cm: CodeMap) -> None:
        lines = content.splitlines()

        def _match_any(patterns: List[str]) -> bool:
            return any(re.search(p, content, re.IGNORECASE) for p in patterns)

        def _match_line(patterns: List[str]) -> Optional[int]:
            for lineno, line in enumerate(lines, 1):
                for p in patterns:
                    if re.search(p, line, re.IGNORECASE):
                        return lineno
            return None

        if _match_any(_CODE_AUTH_PATTERNS):
            cm.has_auth = True
            if rel_path not in cm.auth_files:
                cm.auth_files.append(rel_path)

        if _match_any(_CODE_RATE_LIMIT_PATTERNS):
            cm.has_rate_limit = True
            if rel_path not in cm.rate_limit_files:
                cm.rate_limit_files.append(rel_path)

        if _match_any(_CODE_CSRF_PATTERNS):
            cm.has_csrf = True

        if _match_any(_CODE_AUDIT_LOG_PATTERNS):
            cm.has_audit_log = True
            if rel_path not in cm.audit_files:
                cm.audit_files.append(rel_path)

        if _match_any(_CODE_ENCRYPTION_PATTERNS):
            cm.has_encryption = True

        if _match_any(_CODE_VALIDATION_PATTERNS):
            cm.has_validation = True
            if rel_path not in cm.validation_files:
                cm.validation_files.append(rel_path)

        if _match_any(_CODE_CORS_PATTERNS):
            cm.has_cors = True

        if _match_any(_CODE_CORS_WILDCARD_PATTERNS):
            cm.has_cors_wildcard = True

        if _match_any(_CODE_SESSION_PATTERNS):
            cm.has_session_config = True

        if _match_any(_CODE_ROLE_PATTERNS):
            cm.has_role_check = True
            if rel_path not in cm.role_files:
                cm.role_files.append(rel_path)

        if _match_any(_CODE_HMAC_PATTERNS):
            cm.has_hmac = True
            if rel_path not in cm.hmac_files:
                cm.hmac_files.append(rel_path)

        if _match_any(_CODE_SECURITY_HEADERS_PATTERNS):
            cm.has_security_headers = True

        if _match_any(_CODE_REDIRECT_VALIDATION_PATTERNS):
            cm.has_redirect_validation = True

        # Hardcoded secrets
        for lineno, line in enumerate(lines, 1):
            for pat in _CODE_HARDCODED_SECRET_PATTERNS:
                if re.search(pat, line, re.IGNORECASE):
                    snippet = line.strip()[:120]
                    if (rel_path, lineno, snippet) not in cm.hardcoded_secrets:
                        cm.hardcoded_secrets.append((rel_path, lineno, snippet))

        # Route detection
        for pat in _CODE_ROUTE_PATTERNS:
            for m in re.finditer(pat, content):
                route_path = m.group(1)
                if route_path not in cm.routes:
                    cm.routes[route_path] = []
                if rel_path not in cm.routes[route_path]:
                    cm.routes[route_path].append(rel_path)

    # -------------------------------------------------------------------------
    def find_files_for_endpoint(self, endpoint_path: str, cm: CodeMap) -> List[str]:
        """Return code files that likely implement the given endpoint path."""
        results: List[str] = []

        # 1. Exact route match
        if endpoint_path in cm.routes:
            results.extend(cm.routes[endpoint_path])

        # 2. Path segment match (e.g., /api/v1/login → "login")
        segments = [s for s in endpoint_path.split("/") if s and not s.startswith("{")]
        key_segment = segments[-1] if segments else ""

        for fpath, content in cm.file_contents.items():
            if fpath in results:
                continue
            if key_segment and re.search(r'\b' + re.escape(key_segment) + r'\b', content):
                results.append(fpath)
                continue
            if endpoint_path in content:
                results.append(fpath)

        return results[:5]  # limit noise


# =============================================================================
# DYNAMIC ANALYSIS ENGINE
# =============================================================================

class DynamicAnalysisEngine:
    """
    Orchestrates documentation-informed security analysis.

    Usage:
        engine = DynamicAnalysisEngine()
        result = engine.analyze(doc_files=["hld.md", "lld.md"], code_dir="./src")
    """

    SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def __init__(self):
        self.parser = ArchitectureParser()
        self.inspector = CodeInspector()
        self._finding_counter = 0

    # -------------------------------------------------------------------------
    def analyze(
        self,
        doc_files: List[str],
        code_dir: str,
    ) -> DynamicScanResult:
        ctx = self.parser.parse_docs(doc_files)
        cm  = self.inspector.build_code_map(code_dir)
        self._finding_counter = 0

        findings: List[DynamicFinding] = []

        findings += self._check_auth_coverage(ctx, cm)           # DYNA-001
        findings += self._check_authz_coverage(ctx, cm)          # DYNA-002
        findings += self._check_rate_limiting(ctx, cm)           # DYNA-003
        findings += self._check_sensitive_data(ctx, cm)          # DYNA-004
        findings += self._check_trust_boundaries(ctx, cm)        # DYNA-005
        findings += self._check_audit_logging(ctx, cm)           # DYNA-006
        findings += self._check_csrf(ctx, cm)                    # DYNA-007
        findings += self._check_cors(ctx, cm)                    # DYNA-008
        findings += self._check_encryption(ctx, cm)              # DYNA-009
        findings += self._check_input_validation(ctx, cm)        # DYNA-010
        findings += self._check_session_management(ctx, cm)      # DYNA-011
        findings += self._check_external_trust(ctx, cm)          # DYNA-012
        findings += self._check_privilege_escalation(ctx, cm)    # DYNA-013
        findings += self._check_security_headers(ctx, cm)        # DYNA-014
        findings += self._check_webhook_security(ctx, cm)        # DYNA-015
        findings += self._check_component_isolation(ctx, cm)     # DYNA-016
        findings += self._check_open_redirect(ctx, cm)           # DYNA-017
        findings += self._check_secrets_management(ctx, cm)      # DYNA-018
        findings += self._check_undocumented_endpoints(ctx, cm)  # DYNA-019
        findings += self._check_data_flow_security(ctx, cm)      # DYNA-020

        # Deduplicate and sort
        seen: Set[str] = set()
        unique_findings: List[DynamicFinding] = []
        for f in findings:
            key = f"{f.check_id}|{f.code_file}|{f.title[:40]}"
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        unique_findings.sort(key=lambda f: self.SEV_ORDER.get(f.severity, 9))

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in unique_findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        return DynamicScanResult(
            scan_id=_make_scan_id("DYN"),
            timestamp=datetime.now(timezone.utc).isoformat(),
            docs_analyzed=len(ctx.docs_parsed),
            code_files_analyzed=len(cm.code_files),
            total_findings=len(unique_findings),
            critical=sev_counts["CRITICAL"],
            high=sev_counts["HIGH"],
            medium=sev_counts["MEDIUM"],
            low=sev_counts["LOW"],
            info=sev_counts["INFO"],
            endpoints_from_docs=len(ctx.endpoints),
            components_from_docs=len(ctx.components),
            security_reqs_from_docs=len(ctx.security_requirements),
            findings=unique_findings,
            architecture_summary={
                "docs_parsed": ctx.docs_parsed,
                "endpoints_extracted": len(ctx.endpoints),
                "components_extracted": len(ctx.components),
                "security_requirements": len(ctx.security_requirements),
                "sensitive_entities": ctx.sensitive_entities[:20],
                "external_services": ctx.external_services[:10],
                "trust_boundaries": ctx.trust_boundaries[:10],
                "flags": {
                    "audit_required": ctx.audit_required,
                    "encryption_required": ctx.encryption_required,
                    "csrf_required": ctx.csrf_required,
                    "rate_limit_required": ctx.rate_limit_required,
                    "webhook_mentioned": ctx.webhook_mentioned,
                    "cors_mentioned": ctx.cors_mentioned,
                    "session_policy_mentioned": ctx.session_policy_mentioned,
                },
            },
        )

    # =========================================================================
    # INDIVIDUAL CHECKS
    # =========================================================================

    def _new_finding(
        self, check_id: str, check_name: str, category: str, severity: str,
        doc_source: str, code_file: str, code_line: int, title: str,
        description: str, doc_evidence: str, code_evidence: str,
        recommendation: str, owasp: str, cwe: str, confidence: str,
    ) -> DynamicFinding:
        self._finding_counter += 1
        return DynamicFinding(
            finding_id=f"DYNA-{self._finding_counter:04d}",
            check_id=check_id, check_name=check_name, category=category,
            severity=severity, doc_source=doc_source, code_file=code_file,
            code_line=code_line, title=title, description=description,
            doc_evidence=doc_evidence, code_evidence=code_evidence,
            recommendation=recommendation, owasp=owasp, cwe=cwe,
            confidence=confidence,
        )

    # ── DYNA-001: Authentication Coverage Gap ────────────────────────────────
    def _check_auth_coverage(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        auth_endpoints = [ep for ep in ctx.endpoints if ep.requires_auth]

        if not auth_endpoints and not ctx.raw_corpus:
            # No docs — infer: if code has routes but no auth, flag it
            if cm.routes and not cm.has_auth:
                findings.append(self._new_finding(
                    "DYNA-001", "Authentication Coverage Gap",
                    "Authentication", "HIGH",
                    doc_source="(inferred from code)",
                    code_file="(global)",
                    code_line=0,
                    title="No authentication mechanism found in codebase",
                    description=(
                        "The codebase exposes routes but no authentication controls "
                        "(JWT decode, session checks, auth decorators) were detected."
                    ),
                    doc_evidence="No architecture docs provided — gap inferred from code analysis.",
                    code_evidence=f"Routes detected: {list(cm.routes.keys())[:5]}. No auth patterns found.",
                    recommendation=(
                        "Implement authentication using JWT, OAuth2, or session-based auth. "
                        "Apply @login_required / @jwt_required to all protected endpoints."
                    ),
                    owasp="A07:2021 – Identification and Authentication Failures",
                    cwe="CWE-306",
                    confidence="MEDIUM",
                ))
            return findings

        # Doc-informed: check each auth-required endpoint
        if auth_endpoints and not cm.has_auth:
            ep_list = ", ".join(f"{e.method} {e.path}" for e in auth_endpoints[:5])
            findings.append(self._new_finding(
                "DYNA-001", "Authentication Coverage Gap",
                "Authentication", "CRITICAL",
                doc_source=auth_endpoints[0].source_doc,
                code_file="(global)",
                code_line=0,
                title="Docs require authentication but no auth code found",
                description=(
                    f"{len(auth_endpoints)} endpoint(s) in the design docs require "
                    "authentication, but no authentication mechanism was detected in the codebase."
                ),
                doc_evidence=f"Auth-required endpoints from docs: {ep_list}",
                code_evidence="No JWT decode, @login_required, or auth middleware detected in any code file.",
                recommendation=(
                    "Implement an authentication middleware or decorator and apply it to all "
                    "endpoints marked as requiring authentication in the design."
                ),
                owasp="A07:2021 – Identification and Authentication Failures",
                cwe="CWE-306",
                confidence="HIGH",
            ))
        elif auth_endpoints:
            # Per-endpoint check: look for auth in the implementing file
            missing = []
            for ep in auth_endpoints:
                files = self.inspector.find_files_for_endpoint(ep.path, cm)
                ep_has_auth = any(
                    any(re.search(p, cm.file_contents.get(f, ""), re.IGNORECASE)
                        for p in _CODE_AUTH_PATTERNS)
                    for f in files
                )
                if not ep_has_auth and files:
                    missing.append((ep, files[0]))

            for ep, impl_file in missing[:3]:  # cap at 3 per-endpoint findings
                findings.append(self._new_finding(
                    "DYNA-001", "Authentication Coverage Gap",
                    "Authentication", "HIGH",
                    doc_source=ep.source_doc,
                    code_file=impl_file,
                    code_line=0,
                    title=f"Auth-required endpoint lacks auth check: {ep.method} {ep.path}",
                    description=(
                        f"The design document specifies that {ep.method} {ep.path} "
                        "requires authentication, but the implementing code file does not "
                        "contain recognizable authentication controls."
                    ),
                    doc_evidence=f"{ep.source_doc} — {ep.method} {ep.path} requires_auth=True",
                    code_evidence=f"File {impl_file} has no @jwt_required / @login_required / token decode.",
                    recommendation=(
                        f"Add authentication guard to the handler for {ep.method} {ep.path}. "
                        "Use @jwt_required, @login_required, or equivalent middleware."
                    ),
                    owasp="A07:2021 – Identification and Authentication Failures",
                    cwe="CWE-306",
                    confidence="MEDIUM",
                ))
        return findings

    # ── DYNA-002: Authorization / RBAC Gap ───────────────────────────────────
    def _check_authz_coverage(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        role_required_eps = [ep for ep in ctx.endpoints if ep.required_roles]
        role_reqs = [r for r in ctx.security_requirements if r.req_type == "authz"]

        if (role_required_eps or role_reqs) and not cm.has_role_check:
            ep_list = ", ".join(f"{e.method} {e.path}" for e in role_required_eps[:5])
            req_desc = "; ".join(r.description[:80] for r in role_reqs[:3])
            findings.append(self._new_finding(
                "DYNA-002", "Authorization / RBAC Gap",
                "Authorization", "HIGH",
                doc_source=(role_required_eps[0].source_doc if role_required_eps
                            else role_reqs[0].source_doc),
                code_file="(global)",
                code_line=0,
                title="Design specifies RBAC but no role-check code found",
                description=(
                    "Architecture documents define role-based access requirements "
                    "but no role/permission checks were detected in the codebase."
                ),
                doc_evidence=(
                    (f"Role-restricted endpoints: {ep_list}. " if ep_list else "") +
                    (f"RBAC requirements: {req_desc}" if req_desc else "")
                ),
                code_evidence=(
                    "No @admin_required, @requires_role, has_role(), check_permission() "
                    "or equivalent patterns found."
                ),
                recommendation=(
                    "Implement RBAC using decorators or middleware. Apply role checks to "
                    "all admin/privileged endpoints. Log authorization failures."
                ),
                owasp="A01:2021 – Broken Access Control",
                cwe="CWE-285",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-003: Missing Rate Limiting ──────────────────────────────────────
    def _check_rate_limiting(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        rl_reqs = [r for r in ctx.security_requirements if r.req_type == "ratelimit"]
        rl_eps  = [ep for ep in ctx.endpoints if ep.rate_limited]
        has_doc_evidence = rl_reqs or rl_eps or ctx.rate_limit_required

        if has_doc_evidence and not cm.has_rate_limit:
            source = (rl_reqs[0].source_doc if rl_reqs
                      else rl_eps[0].source_doc if rl_eps
                      else ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)")
            findings.append(self._new_finding(
                "DYNA-003", "Missing Rate Limiting",
                "Denial of Service", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="Docs require rate limiting but no rate-limit code found",
                description=(
                    "Design documents mandate rate limiting (likely for login, OTP, or payment "
                    "endpoints) but no rate-limiting mechanism was found in the codebase."
                ),
                doc_evidence=(
                    ("; ".join(r.description[:100] for r in rl_reqs[:2])) or
                    f"Rate-limited endpoints in docs: {', '.join(ep.path for ep in rl_eps[:3])}"
                ),
                code_evidence=(
                    "No @limiter.limit, flask_limiter, RateLimiter, or throttle patterns detected."
                ),
                recommendation=(
                    "Use flask-limiter or a Redis-backed token-bucket implementation. "
                    "Apply limits to auth endpoints (e.g., 5 attempts/minute) and payment flows."
                ),
                owasp="A05:2021 – Security Misconfiguration",
                cwe="CWE-770",
                confidence="HIGH",
            ))
        elif not cm.has_rate_limit and cm.routes:
            # Infer: login / password / otp routes without rate limiting
            sensitive_routes = [
                r for r in cm.routes
                if re.search(r'login|auth|token|otp|password|reset|verify', r, re.IGNORECASE)
            ]
            if sensitive_routes:
                findings.append(self._new_finding(
                    "DYNA-003", "Missing Rate Limiting",
                    "Denial of Service", "MEDIUM",
                    doc_source="(inferred from code)",
                    code_file="(global)",
                    code_line=0,
                    title="Sensitive routes found without rate limiting",
                    description=(
                        "Routes matching authentication / password-reset patterns were detected, "
                        "but no rate-limiting mechanism is present. This enables brute-force attacks."
                    ),
                    doc_evidence="Inferred from route names in codebase.",
                    code_evidence=f"Routes: {sensitive_routes[:5]}. No rate-limiter detected.",
                    recommendation=(
                        "Apply per-IP rate limits to all authentication and password-reset endpoints."
                    ),
                    owasp="A05:2021 – Security Misconfiguration",
                    cwe="CWE-307",
                    confidence="MEDIUM",
                ))
        return findings

    # ── DYNA-004: Sensitive Data Unprotected ─────────────────────────────────
    def _check_sensitive_data(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        sensitive_items = ctx.sensitive_entities[:10]

        if not sensitive_items:
            return findings

        if not cm.has_encryption:
            findings.append(self._new_finding(
                "DYNA-004", "Sensitive Data Unprotected",
                "Sensitive Data Exposure", "CRITICAL",
                doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                code_file="(global)",
                code_line=0,
                title="Sensitive data identified in docs but no encryption found in code",
                description=(
                    "Design documents identify sensitive data elements (PII, credentials, "
                    "financial data) but no encryption, hashing, or field-level protection "
                    "was detected in the codebase."
                ),
                doc_evidence=f"Sensitive entities from docs: {', '.join(sensitive_items[:8])}",
                code_evidence=(
                    "No Fernet, AES, bcrypt, argon2, pbkdf2, or EncryptedField patterns detected."
                ),
                recommendation=(
                    "Encrypt PII at rest using AES-256 or column-level encryption. "
                    "Hash passwords with bcrypt or argon2id. "
                    "Mask sensitive fields in logs. Use TLS 1.2+ for data in transit."
                ),
                owasp="A02:2021 – Cryptographic Failures",
                cwe="CWE-312",
                confidence="HIGH",
            ))

        # Check if sensitive fields appear in logs (code search)
        for rel_path, content in list(cm.file_contents.items())[:100]:
            for entity in sensitive_items[:5]:
                short = entity.split()[0]  # first word
                if len(short) < 4:
                    continue
                if re.search(
                    r'(?:log|print|console\.log|logger)\s*[.(].*' + re.escape(short),
                    content, re.IGNORECASE
                ):
                    findings.append(self._new_finding(
                        "DYNA-004", "Sensitive Data Unprotected",
                        "Sensitive Data Exposure", "HIGH",
                        doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                        code_file=rel_path,
                        code_line=0,
                        title=f"Sensitive field '{short}' may be logged in {rel_path}",
                        description=(
                            f"The sensitive data element '{short}' (identified in design docs) "
                            "appears near a logging statement. This risks PII leakage in logs."
                        ),
                        doc_evidence=f"'{entity}' classified as sensitive in design docs.",
                        code_evidence=f"Logging call near '{short}' in {rel_path}.",
                        recommendation=(
                            f"Remove '{short}' from log output. Use log scrubbing or "
                            "structured logging with field masking for sensitive attributes."
                        ),
                        owasp="A02:2021 – Cryptographic Failures",
                        cwe="CWE-532",
                        confidence="LOW",
                    ))
                    break  # one finding per file

        return findings

    # ── DYNA-005: Trust Boundary Violation ───────────────────────────────────
    def _check_trust_boundaries(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        internal_components = [c for c in ctx.components if c.is_internal and c.component_type != "external"]

        for comp in internal_components[:10]:
            comp_word = comp.name.split()[0].lower()
            if len(comp_word) < 4:
                continue
            for rel_path, content in cm.file_contents.items():
                # Look for internal component name directly referenced in non-internal files
                if re.search(r'(?:route|app\.route|blueprint)', content, re.IGNORECASE):
                    if re.search(r'\b' + re.escape(comp_word) + r'\b', content, re.IGNORECASE):
                        # Check if same file has BOTH a route declaration AND a direct call to an internal component
                        has_route = bool(re.search(r'@(?:app|bp|api|router)\.route|@(?:get|post|put|delete|patch)', content, re.IGNORECASE))
                        if has_route and not re.search(r'#.*trust|trust.*boundary|internal.*call', content, re.IGNORECASE):
                            findings.append(self._new_finding(
                                "DYNA-005", "Trust Boundary Violation",
                                "Architecture Security", "MEDIUM",
                                doc_source=comp.source_doc,
                                code_file=rel_path,
                                code_line=0,
                                title=f"External-facing route may directly call internal component '{comp.name}'",
                                description=(
                                    f"An external-facing route file references '{comp_word}', "
                                    f"which is classified as an internal component in the design docs. "
                                    "Direct calls without a trust-boundary control may bypass security layers."
                                ),
                                doc_evidence=f"'{comp.name}' classified as internal in {comp.source_doc}.",
                                code_evidence=f"{rel_path} has route declarations and references '{comp_word}'.",
                                recommendation=(
                                    "Ensure internal components are only called through authorised "
                                    "service channels. Add input validation and auth checks at "
                                    "every trust-boundary crossing point."
                                ),
                                owasp="A01:2021 – Broken Access Control",
                                cwe="CWE-284",
                                confidence="LOW",
                            ))
                            break

        return findings

    # ── DYNA-006: Missing Audit Logging ──────────────────────────────────────
    def _check_audit_logging(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        audit_reqs = [r for r in ctx.security_requirements if r.req_type == "logging"]

        if (audit_reqs or ctx.audit_required) and not cm.has_audit_log:
            source = audit_reqs[0].source_doc if audit_reqs else (ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)")
            findings.append(self._new_finding(
                "DYNA-006", "Missing Audit Logging",
                "Logging & Monitoring", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="Audit logging required by docs but not implemented in code",
                description=(
                    "Architecture documents require audit or activity logging for security-sensitive "
                    "operations, but no audit logging mechanism was found in the codebase."
                ),
                doc_evidence=(
                    "; ".join(r.description[:100] for r in audit_reqs[:3]) or
                    "Audit logging explicitly mentioned in design docs."
                ),
                code_evidence=(
                    "No audit_log, AuditLog, security_logger, or immutable log patterns detected."
                ),
                recommendation=(
                    "Implement immutable audit logging for: authentication events, "
                    "privilege changes, financial transactions, and data access. "
                    "Store logs in a tamper-resistant, append-only store."
                ),
                owasp="A09:2021 – Security Logging and Monitoring Failures",
                cwe="CWE-778",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-007: CSRF Protection Gap ────────────────────────────────────────
    def _check_csrf(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        csrf_reqs = [r for r in ctx.security_requirements if r.req_type == "csrf"]

        # Look for state-changing routes without CSRF
        state_routes = [
            r for r in cm.routes
            if re.search(r'(?:create|update|delete|change|reset|submit|pay|transfer|withdraw)', r, re.IGNORECASE)
        ]

        if (csrf_reqs or ctx.csrf_required or state_routes) and not cm.has_csrf:
            source = (csrf_reqs[0].source_doc if csrf_reqs
                      else ctx.docs_parsed[0] if ctx.docs_parsed else "(inferred)")
            findings.append(self._new_finding(
                "DYNA-007", "CSRF Protection Gap",
                "CSRF", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="State-changing operations lack CSRF protection",
                description=(
                    "State-changing routes (create/update/delete/payment) are present, "
                    "but no CSRF protection mechanism was detected. This enables cross-site "
                    "request forgery attacks against authenticated users."
                ),
                doc_evidence=(
                    ("; ".join(r.description[:80] for r in csrf_reqs[:2])) or
                    f"State-changing routes in code: {state_routes[:3]}"
                ),
                code_evidence=(
                    "No CSRFProtect, @csrf_protect, validate_csrf, or WTForms CSRF token patterns found."
                ),
                recommendation=(
                    "Use Flask-WTF's CSRFProtect or implement the SameSite=Strict cookie policy. "
                    "Validate CSRF tokens on all state-changing requests."
                ),
                owasp="A01:2021 – Broken Access Control",
                cwe="CWE-352",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-008: CORS Policy Violation ──────────────────────────────────────
    def _check_cors(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []

        if ctx.cors_mentioned and not cm.has_cors:
            findings.append(self._new_finding(
                "DYNA-008", "CORS Policy Violation",
                "CORS", "MEDIUM",
                doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                code_file="(global)",
                code_line=0,
                title="CORS policy defined in docs but not configured in code",
                description=(
                    "The architecture documents specify a CORS policy (allowed origins), "
                    "but no CORS configuration was found in the codebase."
                ),
                doc_evidence="CORS / cross-origin policy mentioned in design docs.",
                code_evidence="No CORS(), flask_cors, or Access-Control-Allow-Origin found.",
                recommendation=(
                    "Use flask-cors: CORS(app, origins=['https://yourdomain.com']). "
                    "Never use wildcard (*) origins with credentials=True."
                ),
                owasp="A05:2021 – Security Misconfiguration",
                cwe="CWE-942",
                confidence="MEDIUM",
            ))

        if cm.has_cors_wildcard:
            findings.append(self._new_finding(
                "DYNA-008", "CORS Policy Violation",
                "CORS", "HIGH",
                doc_source="(inferred from code)",
                code_file="(global)",
                code_line=0,
                title="CORS configured with wildcard origin (*)",
                description=(
                    "The code sets Access-Control-Allow-Origin: * which allows any origin "
                    "to make cross-origin requests. If combined with credentials, this is a "
                    "critical vulnerability; even without credentials it expands attack surface."
                ),
                doc_evidence="Wildcard CORS violates principle of least privilege regardless of docs.",
                code_evidence="origins=* or Access-Control-Allow-Origin: * pattern found in code.",
                recommendation=(
                    "Replace wildcard with an explicit allowlist: "
                    "CORS(app, origins=['https://app.example.com']). "
                    "Never combine wildcard origins with supports_credentials=True."
                ),
                owasp="A05:2021 – Security Misconfiguration",
                cwe="CWE-942",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-009: Encryption Requirement Gap ─────────────────────────────────
    def _check_encryption(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        crypto_reqs = [r for r in ctx.security_requirements if r.req_type == "crypto"]

        if (crypto_reqs or ctx.encryption_required) and not cm.has_encryption:
            source = crypto_reqs[0].source_doc if crypto_reqs else (ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)")
            findings.append(self._new_finding(
                "DYNA-009", "Encryption Requirement Gap",
                "Cryptographic Failures", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="Encryption required by design but not implemented in code",
                description=(
                    "Design documents mandate data encryption (at rest or in transit), "
                    "but no encryption implementation was found in the codebase."
                ),
                doc_evidence=(
                    "; ".join(r.description[:100] for r in crypto_reqs[:3]) or
                    "Encryption requirement mentioned in design docs."
                ),
                code_evidence=(
                    "No Fernet, AES, bcrypt, argon2, pbkdf2, or cryptography library usage detected."
                ),
                recommendation=(
                    "Use cryptography.fernet for symmetric encryption of sensitive fields. "
                    "Use bcrypt or argon2id for password hashing. "
                    "Enforce TLS 1.2+ for all data in transit."
                ),
                owasp="A02:2021 – Cryptographic Failures",
                cwe="CWE-311",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-010: Input Validation Gap ───────────────────────────────────────
    def _check_input_validation(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        validation_reqs = [r for r in ctx.security_requirements if r.req_type == "validation"]

        if ctx.endpoints and not cm.has_validation:
            source = (validation_reqs[0].source_doc if validation_reqs
                      else ctx.docs_parsed[0] if ctx.docs_parsed else "(inferred)")
            findings.append(self._new_finding(
                "DYNA-010", "Input Validation Gap",
                "Injection", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="API endpoints defined but no input validation framework found",
                description=(
                    f"{len(ctx.endpoints)} API endpoint(s) are documented, but no input "
                    "validation library (marshmallow, pydantic, cerberus, jsonschema) was "
                    "detected. Unvalidated input is the root cause of injection attacks."
                ),
                doc_evidence=f"Documented endpoints: {len(ctx.endpoints)}.",
                code_evidence=(
                    "No Schema, Validator, marshmallow, pydantic, @validates, or similar "
                    "validation patterns found in codebase."
                ),
                recommendation=(
                    "Use marshmallow or pydantic to define input schemas for all API endpoints. "
                    "Validate and sanitize all user-supplied data at the controller layer "
                    "before passing to business logic or database."
                ),
                owasp="A03:2021 – Injection",
                cwe="CWE-20",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-011: Session Management Gap ─────────────────────────────────────
    def _check_session_management(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []

        if ctx.session_policy_mentioned and not cm.has_session_config:
            findings.append(self._new_finding(
                "DYNA-011", "Session Management Gap",
                "Session Management", "MEDIUM",
                doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                code_file="(global)",
                code_line=0,
                title="Session management policy defined in docs but not configured in code",
                description=(
                    "Architecture documents define session management requirements "
                    "(timeout, rotation, expiry) but no corresponding session configuration "
                    "was found in the codebase."
                ),
                doc_evidence="Session timeout / token expiry policy mentioned in design docs.",
                code_evidence=(
                    "No SESSION_COOKIE_SECURE, PERMANENT_SESSION_LIFETIME, "
                    "or session.permanent configuration detected."
                ),
                recommendation=(
                    "Configure: SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, "
                    "SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=timedelta(hours=1). "
                    "Implement session invalidation on logout."
                ),
                owasp="A07:2021 – Identification and Authentication Failures",
                cwe="CWE-613",
                confidence="MEDIUM",
            ))
        return findings

    # ── DYNA-012: External Dependency Trust Gap ───────────────────────────────
    def _check_external_trust(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if not ctx.external_services:
            return findings

        # Check if code imports/uses external services but has no validation patterns
        for service in ctx.external_services[:5]:
            service_word = service.split()[0].lower()
            for rel_path, content in cm.file_contents.items():
                if re.search(r'\b' + re.escape(service_word) + r'\b', content, re.IGNORECASE):
                    # Third-party service referenced — check for response validation
                    has_validation = any(
                        re.search(p, content, re.IGNORECASE)
                        for p in _CODE_VALIDATION_PATTERNS + [r'\.status_code', r'\.raise_for_status', r'if\s+response']
                    )
                    if not has_validation:
                        findings.append(self._new_finding(
                            "DYNA-012", "External Dependency Trust Gap",
                            "Third-Party Integration", "MEDIUM",
                            doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                            code_file=rel_path,
                            code_line=0,
                            title=f"Third-party '{service_word}' response not validated in {rel_path}",
                            description=(
                                f"The design docs mention '{service}' as an external integration. "
                                f"The file {rel_path} references this service but no response "
                                "validation or error handling was detected."
                            ),
                            doc_evidence=f"External service '{service}' defined in design docs.",
                            code_evidence=f"{rel_path} references '{service_word}' but lacks response validation.",
                            recommendation=(
                                "Always validate responses from third-party services: check status codes, "
                                "validate response schema, handle errors gracefully, "
                                "and never trust external data without validation."
                            ),
                            owasp="A08:2021 – Software and Data Integrity Failures",
                            cwe="CWE-345",
                            confidence="LOW",
                        ))
                    break  # one finding per service
        return findings

    # ── DYNA-013: Privilege Escalation Path ──────────────────────────────────
    def _check_privilege_escalation(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        role_reqs = [r for r in ctx.security_requirements if r.req_type == "authz"]

        if not role_reqs:
            return findings

        # Look for role/privilege assignment from user-controlled input
        priv_esc_patterns = [
            r'(?:role|permission|privilege|is_admin)\s*=\s*request\.',
            r'(?:role|permission|privilege|is_admin)\s*=\s*(?:data|body|json|form|args)\[',
            r'user\.(?:role|permission|is_admin)\s*=\s*request\.',
            r'setattr\(.*(?:role|permission|admin)',
        ]
        for rel_path, content in cm.file_contents.items():
            for pat in priv_esc_patterns:
                if re.search(pat, content, re.IGNORECASE):
                    findings.append(self._new_finding(
                        "DYNA-013", "Privilege Escalation Path",
                        "Broken Access Control", "CRITICAL",
                        doc_source=role_reqs[0].source_doc,
                        code_file=rel_path,
                        code_line=0,
                        title=f"User-controlled input may set role/privilege in {rel_path}",
                        description=(
                            "Design docs define a role hierarchy. Code appears to allow "
                            "user-controlled data to influence role or privilege assignments, "
                            "which could enable privilege escalation."
                        ),
                        doc_evidence=f"RBAC defined in {role_reqs[0].source_doc}.",
                        code_evidence=f"Pattern '{pat}' matched in {rel_path}.",
                        recommendation=(
                            "Never accept role or permission values from user-supplied input. "
                            "Roles must be assigned by admin-only server-side logic only. "
                            "Validate all attribute assignments against a strict allowlist."
                        ),
                        owasp="A01:2021 – Broken Access Control",
                        cwe="CWE-269",
                        confidence="MEDIUM",
                    ))
                    break
        return findings

    # ── DYNA-014: Security Headers Gap ───────────────────────────────────────
    def _check_security_headers(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if cm.has_security_headers:
            return findings

        severity = "HIGH" if ctx.security_headers_required else "MEDIUM"
        source = (ctx.docs_parsed[0] if ctx.docs_parsed and ctx.security_headers_required
                  else "(inferred from best practice)")
        findings.append(self._new_finding(
            "DYNA-014", "Security Headers Gap",
            "Security Misconfiguration", severity,
            doc_source=source,
            code_file="(global)",
            code_line=0,
            title="No HTTP security headers configured",
            description=(
                "No HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options) "
                "were detected. These headers are required for web application security and "
                "in many compliance frameworks (PCI-DSS, SOC 2)."
            ),
            doc_evidence=(
                "Security headers mentioned in design docs." if ctx.security_headers_required
                else "Best practice — required regardless of documentation."
            ),
            code_evidence=(
                "No Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, "
                "Flask-Talisman, or after_request header-setting patterns detected."
            ),
            recommendation=(
                "Use Flask-Talisman or set headers in an after_request hook:\n"
                "  Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
                "  Content-Security-Policy: default-src 'self'\n"
                "  X-Frame-Options: DENY\n"
                "  X-Content-Type-Options: nosniff"
            ),
            owasp="A05:2021 – Security Misconfiguration",
            cwe="CWE-693",
            confidence="HIGH",
        ))
        return findings

    # ── DYNA-015: Webhook Signature Verification Gap ──────────────────────────
    def _check_webhook_security(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if not ctx.webhook_mentioned:
            return findings

        if not cm.has_hmac:
            source = ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)"
            findings.append(self._new_finding(
                "DYNA-015", "Webhook Signature Verification Gap",
                "Data Integrity", "HIGH",
                doc_source=source,
                code_file="(global)",
                code_line=0,
                title="Webhook integration defined in docs but no HMAC signature verification found",
                description=(
                    "Architecture documents mention webhook/callback integrations "
                    "(e.g., payment provider events). Without HMAC signature verification, "
                    "attackers can forge webhook requests to trigger payment callbacks, "
                    "order fulfillment, or other sensitive flows."
                ),
                doc_evidence="Webhook / payment callback mentioned in design docs.",
                code_evidence=(
                    "No hmac.compare_digest, verify_signature, WEBHOOK_SECRET, "
                    "or STRIPE_WEBHOOK_SECRET patterns detected."
                ),
                recommendation=(
                    "Verify webhook signatures using HMAC-SHA256: compare the provider-sent "
                    "signature against hmac.new(secret, payload, sha256).hexdigest(). "
                    "Use hmac.compare_digest() to prevent timing attacks."
                ),
                owasp="A08:2021 – Software and Data Integrity Failures",
                cwe="CWE-345",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-016: Component Isolation Violation ───────────────────────────────
    def _check_component_isolation(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if len(ctx.components) < 2:
            return findings

        # Identify pairs of components that should be isolated
        internal = [c for c in ctx.components if c.is_internal and c.component_type == "service"]
        db_components = [c for c in ctx.components if c.component_type == "database"]

        if db_components:
            # Look for direct DB access from route/controller files
            for rel_path, content in cm.file_contents.items():
                if re.search(r'@(?:app|bp)\.route', content, re.IGNORECASE):
                    for db_comp in db_components[:2]:
                        db_word = db_comp.name.split()[0].lower()
                        if (re.search(r'\b' + re.escape(db_word) + r'\b', content, re.IGNORECASE)
                                or re.search(r'(?:execute|cursor|session\.query|db\.query|Model\.query)', content)):
                            findings.append(self._new_finding(
                                "DYNA-016", "Component Isolation Violation",
                                "Architecture Security", "MEDIUM",
                                doc_source=db_comp.source_doc,
                                code_file=rel_path,
                                code_line=0,
                                title=f"Route controller may directly query database in {rel_path}",
                                description=(
                                    "The design defines separate database and service layers. "
                                    "A route/controller file appears to directly access the database, "
                                    "violating layer isolation and making security controls harder to enforce."
                                ),
                                doc_evidence=f"Database component '{db_comp.name}' defined as separate layer in {db_comp.source_doc}.",
                                code_evidence=f"{rel_path} has route decorators AND direct DB access patterns.",
                                recommendation=(
                                    "Introduce a service/repository layer between routes and database. "
                                    "Routes should call service methods; services call repositories; "
                                    "repositories handle DB access. This enables centralized security controls."
                                ),
                                owasp="A01:2021 – Broken Access Control",
                                cwe="CWE-284",
                                confidence="LOW",
                            ))
                            break
        return findings

    # ── DYNA-017: Open Redirect Path ─────────────────────────────────────────
    def _check_open_redirect(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        redirect_patterns = [
            r'redirect\s*\(\s*request\.',
            r'redirect\s*\(\s*(?:args|params|form|json)\s*\[',
            r'return\s+(?:redirect|HttpResponseRedirect)\s*\(\s*request\.',
            r'window\.location\s*=\s*(?:url|redirect|next)',
        ]
        for rel_path, content in cm.file_contents.items():
            for pat in redirect_patterns:
                if re.search(pat, content, re.IGNORECASE):
                    if not cm.has_redirect_validation:
                        findings.append(self._new_finding(
                            "DYNA-017", "Open Redirect Path",
                            "Open Redirect", "HIGH",
                            doc_source="(inferred from code)",
                            code_file=rel_path,
                            code_line=0,
                            title=f"Potential open redirect using user-supplied URL in {rel_path}",
                            description=(
                                "A redirect call uses a value from the request (query param, form, "
                                "or JSON body) without URL validation. Attackers can craft phishing "
                                "links: yourapp.com/login?next=https://evil.com."
                            ),
                            doc_evidence="Redirect flows expected to use safe/validated URLs.",
                            code_evidence=f"Pattern '{pat[:60]}' found in {rel_path}.",
                            recommendation=(
                                "Validate redirect URLs against an allowlist of trusted domains. "
                                "Use Flask's url_for() for internal redirects. "
                                "Implement an is_safe_url() check before any external redirect."
                            ),
                            owasp="A01:2021 – Broken Access Control",
                            cwe="CWE-601",
                            confidence="MEDIUM",
                        ))
                    break
        return findings

    # ── DYNA-018: Secrets Management Gap ─────────────────────────────────────
    def _check_secrets_management(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []

        for rel_path, lineno, snippet in cm.hardcoded_secrets[:10]:
            findings.append(self._new_finding(
                "DYNA-018", "Secrets Management Gap",
                "Sensitive Data Exposure", "CRITICAL",
                doc_source="(detected in code)",
                code_file=rel_path,
                code_line=lineno,
                title=f"Hardcoded secret / credential in {rel_path}:{lineno}",
                description=(
                    "A hardcoded secret, API key, or credential was found directly in source code. "
                    "Any developer with repository access can read this secret, and it will be "
                    "exposed if the repository is made public or if source code leaks."
                ),
                doc_evidence="Secrets management via environment variables / vault mandated by security best practice.",
                code_evidence=f"Line {lineno}: {snippet[:100]}",
                recommendation=(
                    "Move secrets to environment variables or a secrets manager (HashiCorp Vault, "
                    "AWS Secrets Manager, Azure Key Vault). "
                    "Add .env to .gitignore. Rotate any exposed credentials immediately."
                ),
                owasp="A02:2021 – Cryptographic Failures",
                cwe="CWE-798",
                confidence="HIGH",
            ))
        return findings

    # ── DYNA-019: Undocumented Endpoint Exposure ──────────────────────────────
    def _check_undocumented_endpoints(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if not ctx.docs_parsed or not ctx.endpoints:
            return findings

        doc_paths = {ep.path for ep in ctx.endpoints}

        for code_route in list(cm.routes.keys())[:50]:
            # Normalize: strip variable placeholders to compare base paths
            normalized = re.sub(r'<[^>]+>', '{param}', code_route)
            if not any(
                normalized == ep_path or
                re.sub(r'\{[^}]+\}', '{param}', ep_path) == normalized
                for ep_path in doc_paths
            ):
                impl_files = cm.routes.get(code_route, ["unknown"])
                findings.append(self._new_finding(
                    "DYNA-019", "Undocumented Endpoint Exposure",
                    "Attack Surface Management", "LOW",
                    doc_source="(not found in any doc)",
                    code_file=impl_files[0] if impl_files else "unknown",
                    code_line=0,
                    title=f"Code route '{code_route}' not documented in HLD/LLD",
                    description=(
                        f"The route '{code_route}' exists in the code but was not found in any "
                        "of the provided architecture or design documents. Undocumented endpoints "
                        "are blind spots in threat modeling and security review."
                    ),
                    doc_evidence="Route not present in any provided HLD/LLD/API spec document.",
                    code_evidence=f"Route defined in: {', '.join(impl_files[:2])}.",
                    recommendation=(
                        "Document all routes in the HLD/LLD or OpenAPI spec. "
                        "Include authentication requirements, input/output schemas, and rate limit policy. "
                        "Remove or deprecate any routes no longer needed."
                    ),
                    owasp="A05:2021 – Security Misconfiguration",
                    cwe="CWE-200",
                    confidence="MEDIUM",
                ))

        return findings[:15]  # cap to avoid noise

    # ── DYNA-020: Data Flow Security Gap ─────────────────────────────────────
    def _check_data_flow_security(self, ctx: ArchitectureContext, cm: CodeMap) -> List[DynamicFinding]:
        findings = []
        if not ctx.encryption_required:
            return findings

        # Look for HTTP (not HTTPS) connections or plaintext transmission patterns
        insecure_transmission_patterns = [
            r'http://',
            r"requests\.get\s*\(['\"]http://",
            r"urllib\.request\.urlopen\s*\(['\"]http://",
            r'socket\.connect\s*\(',
        ]
        for rel_path, content in cm.file_contents.items():
            for pat in insecure_transmission_patterns:
                if re.search(pat, content, re.IGNORECASE):
                    # Exclude localhost/127.0.0.1 references
                    for m in re.finditer(pat, content, re.IGNORECASE):
                        context_str = content[max(0, m.start() - 30): m.end() + 80]
                        if not re.search(r'localhost|127\.0\.0\.1|0\.0\.0\.0', context_str):
                            findings.append(self._new_finding(
                                "DYNA-020", "Data Flow Security Gap",
                                "Cryptographic Failures", "HIGH",
                                doc_source=ctx.docs_parsed[0] if ctx.docs_parsed else "(doc)",
                                code_file=rel_path,
                                code_line=0,
                                title=f"Unencrypted HTTP connection found in {rel_path}",
                                description=(
                                    "Design docs require encrypted data flows, but plaintext HTTP "
                                    "connections were detected in the code. Data transmitted over "
                                    "HTTP is visible to network attackers (MITM)."
                                ),
                                doc_evidence="Encryption in transit required by design docs.",
                                code_evidence=f"Pattern '{pat[:60]}' found in {rel_path}.",
                                recommendation=(
                                    "Replace all http:// URLs with https://. "
                                    "Enforce HTTPS-only connections in HTTP clients. "
                                    "Use ssl_context or verify=True (default) in requests."
                                ),
                                owasp="A02:2021 – Cryptographic Failures",
                                cwe="CWE-319",
                                confidence="MEDIUM",
                            ))
                        break  # one finding per file per pattern
                    break
        return findings


# =============================================================================
# HELPERS
# =============================================================================

def _make_scan_id(prefix: str = "DYN") -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    rand = hashlib.sha1(ts.encode()).hexdigest()[:6].upper()
    return f"{prefix}-{ts}-{rand}"


def collect_doc_files(paths: List[str]) -> List[str]:
    """Expand directories and return list of doc file paths."""
    doc_exts = {".md", ".txt", ".rst", ".yaml", ".yml", ".json", ".puml", ".drawio", ".xml"}
    result: List[str] = []
    for p in paths:
        fp = Path(p)
        if fp.is_file() and fp.suffix.lower() in doc_exts:
            result.append(str(fp))
        elif fp.is_dir():
            for f in fp.rglob("*"):
                if f.suffix.lower() in doc_exts and f.is_file():
                    result.append(str(f))
    return result


# =============================================================================
# CLI ENTRY POINT
# =============================================================================

def _cli_main():
    parser = argparse.ArgumentParser(
        description="Dynamic Analysis Engine — Architecture-Informed Security Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
            Examples:
              python dynamic_analysis_engine.py --code ./src --docs hld.md lld.md
              python dynamic_analysis_engine.py --code ./src --docs ./docs/ --output report.json
              python dynamic_analysis_engine.py --code ./src --docs openapi.yaml --format text
        """),
    )
    parser.add_argument("--code", required=True, help="Path to code directory to analyse")
    parser.add_argument("--docs", nargs="+", default=[], help="Doc files or directory (HLD, LLD, OpenAPI, etc.)")
    parser.add_argument("--output", default=None, help="Output JSON report file path")
    parser.add_argument("--format", choices=["json", "text"], default="text", help="Output format")
    args = parser.parse_args()

    if not os.path.isdir(args.code):
        print(f"[ERROR] --code path does not exist or is not a directory: {args.code}")
        sys.exit(1)

    doc_files = collect_doc_files(args.docs)
    print(f"[INFO] Docs found  : {len(doc_files)}")
    print(f"[INFO] Code dir    : {args.code}")

    engine = DynamicAnalysisEngine()
    result = engine.analyze(doc_files=doc_files, code_dir=args.code)

    if args.format == "json" or args.output:
        out = json.dumps(asdict(result), indent=2, default=str)
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
            print(f"[INFO] Report saved: {args.output}")
        else:
            print(out)
    else:
        # Text summary
        print("=" * 70)
        print("  DYNAMIC ANALYSIS REPORT")
        print("=" * 70)
        print(f"  Scan ID          : {result.scan_id}")
        print(f"  Docs Analyzed    : {result.docs_analyzed}")
        print(f"  Code Files       : {result.code_files_analyzed}")
        print(f"  Endpoints (docs) : {result.endpoints_from_docs}")
        print(f"  Findings         : {result.total_findings}")
        print(f"    CRITICAL       : {result.critical}")
        print(f"    HIGH           : {result.high}")
        print(f"    MEDIUM         : {result.medium}")
        print(f"    LOW            : {result.low}")
        print("=" * 70)
        for f in result.findings:
            print(f"\n[{f.severity}] {f.check_id} — {f.title}")
            print(f"  File       : {f.code_file}")
            print(f"  Doc Source : {f.doc_source}")
            print(f"  Doc Says   : {f.doc_evidence[:120]}")
            print(f"  Code Shows : {f.code_evidence[:120]}")
            print(f"  Fix        : {f.recommendation[:140]}")
            print(f"  OWASP      : {f.owasp} | CWE: {f.cwe} | Confidence: {f.confidence}")


if __name__ == "__main__":
    _cli_main()