#!/usr/bin/env python3
"""
=============================================================================
  VULNERABILITY SCANNER WEB APP
  ZIP Upload  ──▶  Rules Engine Scan  ──▶  LLM Security Report
=============================================================================
  Requirements:
    pip install flask

  Quick Start:
    set OPENAI_API_KEY=sk-...         # optional, or enter in the UI
    py web_scanner_app.py
    Browse: http://localhost:5000

  Supported LLM Providers:
    Azure OpenAI — gpt-4o, gpt-4o-mini, gpt-4.1, gpt-4.1-mini, o3, o4-mini
                   Endpoint: https://foundry-k-dev.openai.azure.com/openai/v1/
                   Env var : OPENAI_API_KEY
    OpenAI       — gpt-4o, gpt-4o-mini, gpt-4-turbo
    Anthropic    — claude-opus-4-5, claude-sonnet-4-5, claude-3-5-haiku-20241022

  Security Controls:
    • ZIP slip / path traversal prevention
    • Zip bomb guard (500 MB uncompressed limit)
    • 10 000 file count limit per ZIP
    • API keys never stored or logged
    • Temp directory always cleaned up
=============================================================================
"""

import os
import sys
import re
import json
import math
import mimetypes
import shutil
import zipfile
import tempfile
import html as _html
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import datetime, timezone

try:
    from flask import Flask, request, render_template_string
except ImportError:
    sys.exit("[ERROR] Flask not installed. Run:  pip install flask")

# Pull in the rules engine sitting next to this file
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vulnerability_rules_engine import VulnerabilityRulesEngine, RULES, ScanResult, RuleMatch

try:
  from dynamic_analysis_engine import DynamicAnalysisEngine
except Exception:
  DynamicAnalysisEngine = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024   # 100 MB HTTP body limit

MAX_ZIP_FILES      = 10_000
MAX_EXTRACT_BYTES  = 500 * 1024 * 1024    # 500 MB uncompressed (zip-bomb guard)

AZURE_FOUNDRY_ENDPOINT_DEFAULT = "https://foundry-k-dev.openai.azure.com/openai/v1/"
TEXT_METADATA_EXTENSIONS = {
  ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rb", ".php",
  ".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".md", ".txt",
  ".html", ".htm", ".sql", ".xml", ".csv",
}

DOMAIN_HINT_PATTERNS = {
  "e-commerce": [
    r"\bcart\b", r"\bcheckout\b", r"\bproduct\b", r"\bcatalog\b",
    r"\border\b", r"\binventory\b", r"\bsku\b", r"\bprice\b",
    r"\bcoupon\b", r"\bshipping\b", r"\bpayment\b", r"\brefund\b",
  ],
  "governance-policy": [
    r"\bpolicy\b", r"\bgovernance\b", r"\bcompliance\b", r"\bcontrol\b",
    r"\baudit\b", r"\brisk\s+register\b", r"\bstandard\b", r"\bregulation\b",
    r"\bexception\b", r"\battestation\b", r"\biso\s*27001\b", r"\bsoc\s*2\b",
    r"\bgdpr\b", r"\bpci\b", r"\bhipaa\b",
  ],
  "banking": [
    r"\baccount\b", r"\btransaction\b", r"\bbeneficiary\b", r"\btransfer\b",
    r"\bledger\b", r"\biban\b", r"\bswift\b", r"\bstatement\b",
    r"\bwallet\b", r"\bkyc\b", r"\baml\b",
  ],
  "healthcare": [
    r"\bpatient\b", r"\bclinic\b", r"\bmedical\b", r"\behr\b",
    r"\bdoctor\b", r"\bappointment\b", r"\bprescription\b",
  ],
  "saas": [
    r"\bworkspace\b", r"\btenant\b", r"\bsubscription\b", r"\bbilling\b",
    r"\borganization\b", r"\bteam\b", r"\bseat\b",
  ],
  "fintech": [
    r"\bmerchant\b", r"\bpayout\b", r"\bsettlement\b", r"\bpayment\s+gateway\b",
    r"\bchargeback\b", r"\bprocessor\b",
  ],
  "insurance": [
    r"\bpolicyholder\b", r"\bunderwriting\b", r"\bclaim\b", r"\bpremium\b",
    r"\bactuarial\b", r"\bendorsement\b",
  ],
}

DOC_EXTENSIONS = {".md", ".txt", ".rst", ".pdf", ".doc", ".docx", ".ppt", ".pptx"}

# Web pipeline performance controls (override via environment when needed).
WEB_SCAN_MAX_WORKERS = int(os.environ.get("WEB_SCAN_MAX_WORKERS", "0") or "0")
WEB_SCAN_MAX_FILE_KB = int(os.environ.get("WEB_SCAN_MAX_FILE_KB", "768") or "768")
WEB_SCAN_INVENTORY_LIMIT = int(os.environ.get("WEB_SCAN_INVENTORY_LIMIT", "4500") or "4500")
WEB_SCAN_METADATA_WALK_LIMIT = int(os.environ.get("WEB_SCAN_METADATA_WALK_LIMIT", "5500") or "5500")


def _normalize_foundry_endpoint(endpoint: str) -> str:
  endpoint = (endpoint or "").strip()
  if not endpoint:
    endpoint = AZURE_FOUNDRY_ENDPOINT_DEFAULT
  if not endpoint.endswith("/"):
    endpoint += "/"
  return endpoint


def ensure_dynamic_scan_placeholder_structure() -> None:
  """Create dynamic scan placeholder folders/files without implementation code."""
  base = Path(__file__).resolve().parent / "dynamic_scan"
  (base / "config").mkdir(parents=True, exist_ok=True)
  (base / "engines").mkdir(parents=True, exist_ok=True)
  (base / "workflows").mkdir(parents=True, exist_ok=True)
  (base / "reports").mkdir(parents=True, exist_ok=True)

  placeholders = {
    base / "README.txt": (
      "Dynamic scan module placeholder.\n"
      "Current status: intentionally not implemented.\n"
      "UI allows skipping this step.\n"
    ),
    base / "config" / "settings.example.json": (
      "{\n"
      "  \"enabled\": false,\n"
      "  \"status\": \"placeholder\",\n"
      "  \"notes\": \"Dynamic scan implementation will be added in a later phase.\"\n"
      "}\n"
    ),
    base / "engines" / ".keep": "placeholder\n",
    base / "workflows" / ".keep": "placeholder\n",
    base / "reports" / ".keep": "placeholder\n",
  }

  for path, content in placeholders.items():
    if not path.exists():
      path.write_text(content, encoding="utf-8")


def _collect_dynamic_doc_paths(docs_dir: str) -> list[str]:
  """Collect docs supported by dynamic analysis parser."""
  allowed = {".md", ".txt", ".yaml", ".yml", ".json", ".puml", ".drawio", ".xml", ".rst"}
  out: list[str] = []
  base = Path(docs_dir)
  if not base.exists():
    return out
  for p in base.rglob("*"):
    if p.is_file() and p.suffix.lower() in allowed:
      out.append(str(p))
  return out


def _compute_finding_impact(check_id: str, category: str, severity: str) -> str:
  """
  Determine the potential impact of a security finding based on its check ID,
  category, and severity level.
  
  Returns impact string like "Data Breach", "Privilege Escalation", etc.
  """
  check_id_upper = (check_id or "").upper()
  category_lower = (category or "").lower()
  severity_upper = (severity or "").upper()
  
  # Impact mapping by check ID / rule ID
  impact_by_check = {
    # SQL Injection variants
    "SQL-001": "Data Breach, Unauthorized Access",
    "SQL-002": "Data Breach, Data Manipulation",
    "NOSQL-001": "Data Breach, Unauthorized Access",
    # Authentication & Authorization
    "AUTH-001": "Unauthorized Access",
    "AUTH-002": "Account Takeover",
    "AUTH-003": "Session Hijacking",
    "AUTHZ-001": "Privilege Escalation",
    "AUTHZ-002": "Unauthorized Resource Access",
    # Cryptography
    "CRYPT-001": "Data Breach, Confidentiality Loss",
    "CRYPT-002": "Data Integrity Compromise",
    "CRYPT-003": "Weak Password Compromise",
    # Sensitive Data
    "DATA-001": "Data Exposure, Privacy Violation",
    "DATA-002": "PII Disclosure",
    # OWASP / Attack vectors
    "XSS-001": "Client-side code execution, Session theft",
    "XSS-002": "Client-side code execution, Data theft",
    "CSRF-001": "Unauthorized Action Execution",
    "LDAP-001": "Data Breach, Authentication Bypass",
    "XXE-001": "Data Breach, System Compromise",
    "DESERIAL-001": "Remote Code Execution",
    # Rate limiting
    "RATELIMIT-001": "Brute Force Attack Success",
    "RATELIMIT-002": "DoS Attack Success",
    # Audit & Logging
    "AUDIT-001": "Compliance Violation, Security Breach Concealment",
    "AUDIT-002": "Forensic Evidence Loss",
    # Injection attacks
    "INJECT-001": "Remote Code Execution",
    "INJECT-002": "System Compromise",
    "INJECT-003": "Command Execution",
    # Dynamic analysis checks
    "DYNA-001": "Unauthorized Access",
    "DYNA-002": "Privilege Escalation",
    "DYNA-003": "Brute Force Attack Success",
    "DYNA-004": "Data Breach, Privacy Violation",
    "DYNA-005": "Unauthorized System Access",
    "DYNA-006": "Security Breach Concealment",
    "DYNA-007": "Unauthorized Action Execution",
    "DYNA-008": "Cross-origin Attack Success",
    "DYNA-009": "Data Exposure, Confidentiality Loss",
    "DYNA-010": "Input-based Attack Success",
    "DYNA-011": "Session Hijacking, Account Takeover",
    "DYNA-012": "Third-party Compromise",
    "DYNA-013": "Privilege Escalation",
    "DYNA-014": "Security Bypass",
    "DYNA-015": "Webhook Manipulation, Data Compromise",
    "DYNA-016": "Component Compromise",
    "DYNA-017": "Attacker-controlled Redirect",
    "DYNA-018": "Secret Exposure, Account Compromise",
    "DYNA-019": "Unauthorized Endpoint Access",
    "DYNA-020": "Data Flow Compromise, Unauthorized Access",
  }
  
  # Category-based impact mapping (fallback)
  impact_by_category = {
    "sql injection": "Data Breach, Unauthorized Access",
    "authentication": "Unauthorized Access, Account Takeover",
    "authorization": "Privilege Escalation",
    "cryptography": "Data Exposure, Confidentiality Loss",
    "sensitive data": "Data Breach, Privacy Violation",
    "xss": "Client-side code execution, Session theft",
    "csrf": "Unauthorized Action Execution",
    "injection": "Remote Code Execution, System Compromise",
    "deserialization": "Remote Code Execution",
    "xxe": "Data Breach, System Compromise",
    "ldap": "Data Breach, Authentication Bypass",
    "rate limiting": "Brute Force Attack Success, DoS",
    "audit logging": "Security Breach Concealment",
    "secrets management": "Credential Exposure, Account Compromise",
    "dynamic analysis": "Security Gap in Architecture Implementation",
  }
  
  # Try exact check ID match first
  if check_id_upper in impact_by_check:
    return impact_by_check[check_id_upper]
  
  # Try category match
  for cat_key, impact in impact_by_category.items():
    if cat_key in category_lower:
      return impact
  
  # Fallback based on severity
  if severity_upper == "CRITICAL":
    return "Critical System Compromise"
  elif severity_upper == "HIGH":
    return "Significant Security Risk"
  elif severity_upper == "MEDIUM":
    return "Moderate Security Risk"
  else:
    return "Information Security Issue"


def _compute_user_friendly_impact(check_id: str, category: str, severity: str) -> str:
  """
  Generate a non-technical, user-friendly explanation of what could happen
  if this vulnerability is exploited.
  """
  check_id_upper = (check_id or "").upper()
  category_lower = (category or "").lower()
  
  # Non-technical impact explanations
  user_friendly_impacts = {
    # SQL Injection
    "SQL-001": "Attackers could steal customer data, passwords, credit card information, or modify database records. They could also delete or corrupt your entire database.",
    "SQL-002": "Attackers could change prices, delete orders, modify customer accounts, or commit fraud by manipulating your data.",
    "NOSQL-001": "Attackers could steal sensitive information from your database without proper authorization.",
    
    # Authentication
    "AUTH-001": "Unauthorized users could access sensitive areas without logging in, seeing information they shouldn't see.",
    "AUTH-002": "Attackers could take over customer accounts and impersonate them, access their data, or make transactions in their name.",
    "AUTH-003": "Attackers could hijack an active user session and pretend to be that user without needing their password.",
    
    # Authorization
    "AUTHZ-001": "Regular users could gain admin powers and do things they shouldn't be able to do, like delete data or access sensitive features.",
    "AUTHZ-002": "Users could access other people's private information, orders, or accounts they shouldn't have access to.",
    
    # Cryptography
    "CRYPT-001": "Sensitive information like passwords or credit cards could be exposed if stored without encryption.",
    "CRYPT-002": "Attackers could change important data without anyone knowing it was modified.",
    "CRYPT-003": "Weak password encryption means attackers could easily guess or crack user passwords.",
    
    # Sensitive Data
    "DATA-001": "Private customer information (names, emails, addresses) could be exposed publicly.",
    "DATA-002": "Personal identification information could be stolen and used for identity theft.",
    
    # XSS
    "XSS-001": "Attackers could inject malicious code that runs in your browser, stealing cookies, passwords, or redirecting you to fake websites.",
    "XSS-002": "Attackers could steal your session information and pretend to be you.",
    
    # CSRF
    "CSRF-001": "Attackers could trick you into performing actions you didn't intend to do, like transferring money or deleting data.",
    
    # Injection
    "INJECT-001": "Attackers could run malicious code on your server, potentially taking complete control of your system.",
    "INJECT-002": "Attackers could take over your entire system and install malware or ransomware.",
    "INJECT-003": "Attackers could execute dangerous system commands and compromise your server.",
    
    # Rate Limiting
    "RATELIMIT-001": "Attackers could repeatedly try passwords until they guess the correct one and break into accounts.",
    "RATELIMIT-002": "Attackers could overwhelm your system with requests, making it unavailable to legitimate users.",
    
    # Audit
    "AUDIT-001": "When a security breach happens, you won't have records to investigate what happened or who did it.",
    "AUDIT-002": "You'll lose the ability to track who accessed what data, making investigations impossible.",
    
    # Dynamic Analysis
    "DYNA-001": "Users could access the system without proper authentication, seeing data they shouldn't see.",
    "DYNA-002": "Regular users could gain higher privileges and perform actions only admins should be able to do.",
    "DYNA-003": "Attackers could continuously guess passwords until they break into accounts.",
    "DYNA-004": "Sensitive customer data could be exposed due to missing security controls.",
    "DYNA-005": "Attackers could bypass security measures and access your internal systems.",
    "DYNA-006": "Security breaches might go undetected because there are no logs to review.",
    "DYNA-007": "Attackers could trick users into performing unwanted actions.",
    "DYNA-008": "Attackers from other websites could interact with your application in unexpected ways.",
    "DYNA-009": "Sensitive information could be exposed to people who shouldn't see it.",
    "DYNA-010": "User inputs are not properly validated, allowing attackers to do unexpected things.",
    "DYNA-011": "Attackers could take over user sessions or compromise their accounts.",
    "DYNA-012": "Third-party services you depend on could be compromised, affecting your security.",
    "DYNA-013": "Users could gain more power than they should have, performing restricted actions.",
    "DYNA-014": "Attackers could bypass security controls you thought were protecting your system.",
    "DYNA-015": "Attackers could manipulate payment notifications and commit fraud.",
    "DYNA-016": "Parts of your system could be compromised if not properly isolated.",
    "DYNA-017": "Attackers could redirect users to fake websites that look like yours.",
    "DYNA-018": "Passwords and API keys could be exposed, allowing attackers to break into accounts.",
    "DYNA-019": "Hidden API endpoints could be found and exploited by attackers.",
    "DYNA-020": "Data could flow to unintended places, exposing it to unauthorized access.",
  }
  
  # Category-based user-friendly explanations
  category_friendly = {
    "sql injection": "Attackers could steal or modify your database, potentially exposing customer information.",
    "authentication": "Users could bypass login or impersonate others without credentials.",
    "authorization": "Regular users could gain unauthorized access to admin features or other people's data.",
    "cryptography": "Sensitive information could be exposed or modified without encryption protection.",
    "sensitive data": "Private customer information could leak publicly.",
    "xss": "Attackers could inject malicious code that steals your information or redirects you to fake sites.",
    "csrf": "You could be tricked into performing unwanted actions without realizing it.",
    "injection": "Attackers could run dangerous code on the server, taking complete control.",
    "deserialization": "Attackers could execute malicious code through specially crafted data.",
    "xxe": "Attackers could read sensitive files or crash your system.",
    "ldap": "Attackers could bypass authentication and access directory information.",
    "rate limiting": "Attackers could repeatedly try to break in, or overload your system.",
    "audit logging": "You wouldn't be able to investigate or prove what happened during a security incident.",
    "secrets management": "Passwords and API keys could be exposed, allowing account takeovers.",
    "pci-dss": "Credit card information could be exposed, violating payment industry regulations.",
    "dynamic analysis": "The application doesn't match its documented security architecture.",
  }
  
  # Try exact check ID match first
  if check_id_upper in user_friendly_impacts:
    return user_friendly_impacts[check_id_upper]
  
  # Try category match
  for cat_key, explanation in category_friendly.items():
    if cat_key in category_lower:
      return explanation
  
  # Fallback based on severity
  if severity.upper() == "CRITICAL":
    return "This is a critical security issue that could lead to complete system compromise, data theft, or unauthorized access. Fix this immediately."
  elif severity.upper() == "HIGH":
    return "This is a serious security issue that attackers could exploit to steal data or gain unauthorized access. Fix this as soon as possible."
  elif severity.upper() == "MEDIUM":
    return "This is a moderate security issue that could potentially be exploited. Plan to fix this in your next update."
  else:
    return "This is a minor security issue worth noting and fixing when you have time."


def _convert_dynamic_finding_to_rule_match(finding) -> RuleMatch:
  """Convert a dynamic finding into RuleMatch so report UI can render both uniformly."""
  check_id = getattr(finding, "check_id", getattr(finding, "finding_id", "DYNA-000"))
  category = getattr(finding, "category", "Dynamic Analysis")
  severity = getattr(finding, "severity", "MEDIUM")
  impact = _compute_finding_impact(check_id, category, severity)
  
  return RuleMatch(
    rule_id=check_id,
    rule_name=getattr(finding, "check_name", getattr(finding, "title", "Dynamic Analysis Finding")),
    category=category,
    severity=severity,
    file_path=getattr(finding, "code_file", "(dynamic-analysis)"),
    line_number=int(getattr(finding, "code_line", 0) or 0),
    line_content=getattr(finding, "title", "Architecture-code security gap"),
    matched_pattern=getattr(finding, "doc_evidence", "Architecture-informed dynamic analysis"),
    description=getattr(finding, "description", "Documentation-to-code security mismatch detected."),
    remediation=getattr(finding, "recommendation", "Review and implement missing control."),
    owasp=getattr(finding, "owasp", "A04:2021 – Insecure Design"),
    mitre_attack="N/A",
    cwe=getattr(finding, "cwe", "N/A"),
    nist_csf="ID.RA-01",
    confidence=getattr(finding, "confidence", "MEDIUM"),
    impact=impact,
  )


def _recompute_scan_counts(result: ScanResult) -> None:
  """Recompute summary counters after merging additional findings."""
  counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
  for f in result.findings:
    sev = (f.severity or "INFO").upper()
    counts[sev] = counts.get(sev, 0) + 1
  result.total_findings = len(result.findings)
  result.critical = counts.get("CRITICAL", 0)
  result.high = counts.get("HIGH", 0)
  result.medium = counts.get("MEDIUM", 0)
  result.low = counts.get("LOW", 0)
  result.info = counts.get("INFO", 0)
  result.findings.sort(key=lambda x: SEV_ORDER.get((x.severity or "INFO").upper(), 9))


# =============================================================================
# INDEX PAGE TEMPLATE
# =============================================================================

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Security Orchestrator</title>
  <style>
    :root{
      --ink:#060913;
      --panel:#12192b;
      --panel-2:#1a2338;
      --line:#283754;
      --text:#edf3ff;
      --muted:#93a7cb;
      --cyan:#39d0ff;
      --mint:#45ffc8;
      --violet:#769bff;
      --amber:#f5bf61;
    }
    *{box-sizing:border-box;margin:0;padding:0}
    body{
      font-family:'Bahnschrift','Century Gothic','Trebuchet MS',sans-serif;
      color:var(--text);
      min-height:100vh;
      background:
        radial-gradient(1200px 760px at -10% -30%, rgba(57,208,255,.18), transparent 58%),
        radial-gradient(1100px 680px at 110% -20%, rgba(118,155,255,.2), transparent 62%),
        linear-gradient(155deg,#040710 0%,#0a1020 35%,#0f1829 100%);
      padding:34px 18px 44px;
      overflow-x:hidden;
    }
    .bg-grid{position:fixed;inset:0;pointer-events:none;z-index:0}
    .bg-grid:before{
      content:'';
      position:absolute;
      inset:0;
      background-image:
        linear-gradient(rgba(57,208,255,.08) 1px, transparent 1px),
        linear-gradient(90deg, rgba(57,208,255,.08) 1px, transparent 1px);
      background-size:42px 42px;
      mask-image:radial-gradient(circle at center, black 40%, transparent 100%);
      opacity:.35;
    }
    .bg-grid:after{
      content:'';
      position:absolute;
      inset:0;
      background:linear-gradient(180deg, transparent 0%, rgba(57,208,255,.06) 45%, transparent 100%);
      animation:sweep 8s linear infinite;
    }
    @keyframes sweep{from{transform:translateY(-100%)}to{transform:translateY(100%)}}
    .shell{max-width:1120px;margin:0 auto}
    .hero{
      position:relative;
      z-index:2;
      border:1px solid rgba(57,208,255,.35);
      border-radius:24px;
      padding:28px;
      margin-bottom:22px;
      background:linear-gradient(130deg, rgba(18,25,43,.86), rgba(19,31,54,.7));
      box-shadow:0 24px 60px rgba(2,8,20,.66), inset 0 0 0 1px rgba(69,255,200,.08);
      animation:rise .7s ease both;
      overflow:hidden;
    }
    .hero:before{
      content:'';
      position:absolute;
      width:420px;
      height:420px;
      right:-120px;
      top:-210px;
      background:radial-gradient(circle, rgba(57,208,255,.3), transparent 68%);
      pointer-events:none;
    }
    .hero:after{
      content:'';
      position:absolute;
      width:340px;
      height:340px;
      left:-140px;
      bottom:-180px;
      background:radial-gradient(circle, rgba(69,255,200,.26), transparent 70%);
      pointer-events:none;
    }
    @keyframes rise{from{transform:translateY(12px);opacity:0}to{transform:translateY(0);opacity:1}}
    .brand{display:flex;align-items:center;gap:12px;position:relative;z-index:3}
    .brand-logo{width:40px;height:40px;filter:drop-shadow(0 0 12px rgba(57,208,255,.45))}
    .brand-kicker{font-size:11px;letter-spacing:.2em;text-transform:uppercase;color:#9adfff;font-weight:800}
    .brand-name{font-size:20px;letter-spacing:.07em;color:#f3fbff;font-weight:800;line-height:1}
    .eyebrow{font-size:12px;letter-spacing:.18em;text-transform:uppercase;color:var(--mint);font-weight:700;margin-top:14px}
    h1{margin-top:10px;font-size:35px;line-height:1.18;color:#fff;max-width:760px}
    .sub{margin-top:10px;color:var(--muted);font-size:15px;line-height:1.7;max-width:820px}
    .status-grid{display:grid;grid-template-columns:repeat(5,minmax(140px,1fr));gap:10px;margin-top:20px}
    .status-pill{border:1px solid var(--line);background:rgba(11,17,32,.78);padding:10px 12px;border-radius:12px;font-size:12px;color:var(--muted);text-align:center;animation:rise .8s ease both}
    .status-pill b{display:block;color:#fff;font-size:13px;margin-top:2px}
    .status-pill:nth-child(1){animation-delay:.05s}
    .status-pill:nth-child(2){animation-delay:.12s}
    .status-pill:nth-child(3){animation-delay:.19s}
    .status-pill:nth-child(4){animation-delay:.26s}
    .status-pill:nth-child(5){animation-delay:.33s}

    .wrap{display:grid;grid-template-columns:minmax(320px, 860px);justify-content:center;gap:16px;position:relative;z-index:2}
    .card{
      background:linear-gradient(160deg, rgba(13,20,36,.93), rgba(16,27,47,.9));
      border:1px solid var(--line);
      border-radius:18px;
      padding:22px;
      box-shadow:0 16px 34px rgba(6,10,20,.55), inset 0 0 0 1px rgba(57,208,255,.08);
      animation:rise .75s ease both;
    }
    .card:hover{box-shadow:0 20px 38px rgba(6,10,20,.62), inset 0 0 0 1px rgba(57,208,255,.16)}
    .section-title{font-size:16px;font-weight:800;color:#fff;margin-bottom:12px;display:flex;align-items:center;gap:8px}
    .section-note{font-size:12px;color:var(--muted);line-height:1.6;margin-bottom:10px}
    .drop{border:2px dashed #385780;border-radius:14px;padding:28px 20px;text-align:center;cursor:pointer;transition:.25s;background:rgba(7,13,23,.45)}
    .drop:hover,.drop.over{border-color:var(--cyan);background:rgba(57,208,255,.08)}
    .drop .icon{width:44px;height:44px;margin:0 auto 10px;color:var(--cyan)}
    .drop p{font-size:14px;color:var(--muted);line-height:1.7}
    .browse{color:#9dddff;cursor:pointer;text-decoration:underline}
    .ok{color:#7be5cf;font-weight:700;margin-top:8px;font-size:13px}
    .docs-list{margin-top:10px;font-size:12px;color:var(--muted)}
    #fi,#docsFi{display:none}

    .field{margin-bottom:14px}
    .field label{display:block;font-size:11px;color:#b7c7e4;margin-bottom:6px;text-transform:uppercase;letter-spacing:.08em;font-weight:700}
    input[type=password],input[type=text],select{
      width:100%;background:#0f1522;border:1px solid #334464;border-radius:10px;color:#edf4ff;padding:10px 12px;font-size:14px;outline:none;transition:.2s;
    }
    input:focus,select:focus{border-color:var(--gold);box-shadow:0 0 0 2px rgba(212,175,55,.18)}
    .hint{font-size:11px;color:#8aa0c5;margin-top:5px;line-height:1.45}
    .row{display:flex;gap:10px}
    .row .field{flex:1}
    .switch{display:flex;align-items:center;justify-content:space-between;border:1px solid #314f77;background:rgba(9,17,31,.8);border-radius:12px;padding:10px 12px;margin-bottom:10px}
    .switch small{color:#8fb0d6}
    .switch input{accent-color:var(--teal)}

    .err{display:none;background:rgba(255,106,95,.12);border:1px solid rgba(255,106,95,.5);border-radius:10px;padding:10px 12px;color:#ffd6d3;font-size:13px;margin-bottom:12px}
    .err.on{display:block}
    .btn{
      width:100%;
      border:none;
      border-radius:12px;
      padding:13px 14px;
      font-size:15px;
      font-weight:800;
      letter-spacing:.03em;
      color:#07121c;
      background:linear-gradient(120deg,var(--cyan),var(--mint));
      cursor:pointer;
      transition:.2s;
      margin-top:6px;
    }
    .btn:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 12px 28px rgba(57,208,255,.34)}
    .btn:disabled{background:#3a4255;color:#8f9db9;cursor:not-allowed;box-shadow:none}

    .overlay{display:none;position:fixed;inset:0;background:rgba(8,12,21,.92);z-index:99;flex-direction:column;align-items:center;justify-content:center;gap:14px}
    .overlay.on{display:flex}
    .spin{width:56px;height:56px;border:3px solid #3b4861;border-top-color:var(--cyan);border-radius:50%;animation:sp 1s linear infinite}
    @keyframes sp{to{transform:rotate(360deg)}}
    .pt{color:#fff;font-size:18px;font-weight:700;text-align:center}
    .ps{color:#9db0d1;font-size:13px}

    @media (max-width:980px){
      .wrap{grid-template-columns:1fr}
      .status-grid{grid-template-columns:repeat(2,minmax(120px,1fr))}
    }
  </style>
</head>
<body>
  <div class="bg-grid"></div>
  <div class="shell">
    <div class="hero">
      <div class="brand">
        <svg class="brand-logo" viewBox="0 0 64 64" fill="none" aria-hidden="true">
          <path d="M32 4L56 18V46L32 60L8 46V18L32 4Z" stroke="currentColor" stroke-width="3"/>
          <path d="M20 24L32 17L44 24V40L32 47L20 40V24Z" stroke="currentColor" stroke-width="3"/>
          <circle cx="32" cy="32" r="4" fill="currentColor"/>
        </svg>
        <div>
          <div class="brand-kicker">Neural Defense Grid</div>
          <div class="brand-name">Aegis Sentinel</div>
        </div>
      </div>
      <div class="eyebrow">Enterprise Security Workflow</div>
      <h1>Code Risk Orchestrator</h1>
      <p class="sub">
        Upload code, run security analysis, and get a clean report instantly.
      </p>
      <div class="status-grid">
        <div class="status-pill">Step 1<b>Ingestion</b></div>
        <div class="status-pill">Step 2<b>Metadata Extraction</b></div>
        <div class="status-pill">Step 3<b>Static Analysis</b></div>
        <div class="status-pill">Step 4<b>Dynamic Scan (Skip)</b></div>
        <div class="status-pill">Step 5<b>Report Generation</b></div>
      </div>
    </div>

    <form id="frm" action="/scan" method="POST" enctype="multipart/form-data">
      <div class="wrap">
        <div class="card">
          <div class="section-title">Ingestion</div>
          <div class="section-note">Upload code ZIP and optional architecture docs.</div>
          <div class="err" id="err"></div>

          <div class="drop" id="drop">
            <svg class="icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path d="M4 16.5V18.5C4 19.6 4.9 20.5 6 20.5H18C19.1 20.5 20 19.6 20 18.5V16.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
              <path d="M12 4.5V14.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
              <path d="M8.5 8L12 4.5L15.5 8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <p>Drag and drop your <strong>.zip</strong> codebase</p>
            <p>or <span class="browse" onclick="document.getElementById('fi').click()">browse to upload</span></p>
            <div class="hint">ZIP only · Max 100 MB</div>
            <div class="ok" id="ok"></div>
            <input type="file" id="fi" name="zipfile" accept=".zip">
          </div>

          <div class="field" style="margin-top:14px">
            <label>Optional Project Documents</label>
            <input type="file" id="docsFi" name="project_docs" multiple accept=".txt,.md,.rst,.pdf,.doc,.docx,.ppt,.pptx,.odt,.rtf,.json,.yaml,.yml">
            <button type="button" class="btn" style="margin-top:0;background:linear-gradient(120deg,var(--violet),#9fb6ff);color:#050d1d" onclick="document.getElementById('docsFi').click()">Upload LLD / HLD / Architecture Docs</button>
            <div class="docs-list" id="docsList">No documents selected.</div>
          </div>

          <div class="switch">
            <div>
              <strong style="font-size:13px">Run Metadata Extraction</strong>
            </div>
            <input type="checkbox" name="enable_metadata_llm" id="enableMeta" checked>
          </div>

          <div class="switch">
            <div>
              <strong style="font-size:13px">Skip Dynamic Scan</strong>
            </div>
            <input type="checkbox" name="skip_dynamic_scan" id="skipDyn" checked>
          </div>

          <button type="submit" class="btn" id="btn" disabled>Run 5-Step Security Pipeline</button>
        </div>
      </div>
    </form>
  </div>

  <!-- Scanning Overlay -->
  <div class="overlay" id="ov">
    <div class="spin"></div>
    <div class="pt" id="pt">Step 1/5: Ingestion...</div>
    <div class="ps">Enterprise workflow in progress</div>
  </div>

  <script>
    const drop = document.getElementById('drop');
    const fi   = document.getElementById('fi');
    const docs = document.getElementById('docsFi');
    const ok   = document.getElementById('ok');
    const btn  = document.getElementById('btn');
    const err  = document.getElementById('err');
    const docsList = document.getElementById('docsList');

    function setFile(f) {
      if (!f) return;
      if (!f.name.toLowerCase().endsWith('.zip')) {
        showErr('Only .zip files are accepted.'); return;
      }
      if (f.size > 100 * 1024 * 1024) {
        showErr('File exceeds 100 MB limit.'); return;
      }
      ok.textContent = '✓ ' + f.name + ' (' + (f.size / 1024 / 1024).toFixed(2) + ' MB)';
      btn.disabled = false;
      hideErr();
    }
    function showErr(m) { err.textContent = m; err.classList.add('on'); }
    function hideErr()  { err.classList.remove('on'); }

    fi.addEventListener('change', () => setFile(fi.files[0]));
    docs.addEventListener('change', () => {
      if (!docs.files || !docs.files.length) {
        docsList.textContent = 'No documents selected.';
        return;
      }
      const names = Array.from(docs.files).map(f => f.name);
      docsList.textContent = names.length <= 4
        ? names.join(', ')
        : names.slice(0, 4).join(', ') + ' +' + (names.length - 4) + ' more';
    });
    drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
    drop.addEventListener('dragleave', ()  => drop.classList.remove('over'));
    drop.addEventListener('drop', e => {
      e.preventDefault(); drop.classList.remove('over');
      const f = e.dataTransfer.files[0];
      try {
        const dt = new DataTransfer(); dt.items.add(f); fi.files = dt.files;
      } catch(_) {}
      setFile(f);
    });

    const STEPS = [
      'Step 1/5: Ingestion...',
      'Step 2/5: Metadata extraction...',
      'Step 3/5: Static analysis...',
      'Step 4/5: Dynamic scan (placeholder / skip)...',
      'Step 5/5: Report generation...'
    ];
    let si = 0;
    document.getElementById('frm').addEventListener('submit', e => {
      if (!fi.files[0]) { e.preventDefault(); showErr('Please select a ZIP file first.'); return; }
      document.getElementById('ov').classList.add('on');
      setInterval(() => {
        si = (si + 1) % STEPS.length;
        document.getElementById('pt').textContent = STEPS[si];
      }, 6000);
    });
  </script>
</body>
</html>"""


# =============================================================================
# REPORT PAGE TEMPLATE
# =============================================================================

REPORT_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Security Report &mdash; {{ scan_id }}</title>
  <style>
    *{box-sizing:border-box;margin:0;padding:0}
        body{font-family:'Segoe UI',system-ui,sans-serif;background:
          radial-gradient(1200px 600px at -10% -20%, rgba(56,139,253,.18), transparent 62%),
          radial-gradient(900px 500px at 110% -30%, rgba(121,192,255,.12), transparent 65%),
          #0d1117;
          color:#c9d1d9;font-size:14px;line-height:1.6;overflow-x:hidden}
        body:before,body:after{content:'';position:fixed;z-index:0;pointer-events:none;border-radius:999px;filter:blur(40px)}
        body:before{width:280px;height:280px;left:-90px;top:120px;background:rgba(31,111,235,.22);animation:floatGlow 8s ease-in-out infinite}
        body:after{width:220px;height:220px;right:-70px;top:260px;background:rgba(56,139,253,.18);animation:floatGlow 10s ease-in-out infinite reverse}
    a{color:#58a6ff;text-decoration:none}
    a:hover{text-decoration:underline}

    /* NAV */
        .nav{background:#161b22cc;backdrop-filter:blur(8px);border-bottom:1px solid #30363d;padding:12px 40px;
          display:flex;align-items:center;gap:12px;position:sticky;top:0;z-index:50}
    .nav-title{color:#f0f6fc;font-size:15px;font-weight:700;flex:1}
    .nav-meta{color:#8b949e;font-size:12px}
    .nav-btn{background:#21262d;border:1px solid #30363d;color:#c9d1d9;border-radius:6px;
             padding:6px 14px;font-size:12px;cursor:pointer;transition:.2s;white-space:nowrap}
    .nav-btn:hover{background:#30363d}

    /* CONTENT */
    .content{max-width:1280px;margin:0 auto;padding:32px 40px;position:relative;z-index:1}

    /* STATS GRID */
    .stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:14px;margin-bottom:32px}
    .stat{position:relative;overflow:hidden;background:linear-gradient(160deg,#161b22,#121822);border:1px solid #2f3b4f;border-radius:12px;padding:18px 16px;text-align:center;animation:rise .75s ease both}
    .stat:before{content:'';position:absolute;inset:-1px;left:-140%;background:linear-gradient(95deg,transparent,rgba(121,192,255,.16),transparent);animation:shimmer 3.8s linear infinite}
    .stat:hover{transform:translateY(-4px);box-shadow:0 16px 34px rgba(0,0,0,.32),0 0 0 1px rgba(121,192,255,.18)}
    .stat .num{font-size:30px;font-weight:800;line-height:1}
    .stat .lbl{font-size:11px;color:#8b949e;margin-top:5px;text-transform:uppercase;letter-spacing:.06em}
    .stat.crit .num{color:#f85149}
    .stat.high .num{color:#f0883e}
    .stat.med  .num{color:#d29922}
    .stat.low  .num{color:#3fb950}
    .risk-num{font-size:48px!important;text-shadow:0 0 20px rgba(248,81,73,.25)}
    .risk-lbl{font-size:13px!important;font-weight:700}
    .stats .stat:nth-child(1){animation-delay:.02s}
    .stats .stat:nth-child(2){animation-delay:.08s}
    .stats .stat:nth-child(3){animation-delay:.14s}
    .stats .stat:nth-child(4){animation-delay:.2s}
    .stats .stat:nth-child(5){animation-delay:.26s}
    .stats .stat:nth-child(6){animation-delay:.32s}
    .stats .stat:nth-child(7){animation-delay:.38s}

    /* RISK BADGE */
    .risk-badge{display:inline-block;padding:3px 12px;border-radius:20px;font-size:12px;
                font-weight:700;margin-top:6px}
    .rb-critical{background:rgba(248,81,73,.2);color:#f85149;border:1px solid rgba(248,81,73,.4)}
    .rb-high    {background:rgba(240,136,62,.2);color:#f0883e;border:1px solid rgba(240,136,62,.4)}
    .rb-medium  {background:rgba(210,153,34,.2);color:#d29922;border:1px solid rgba(210,153,34,.4)}
    .rb-low     {background:rgba(63,185,80,.2); color:#3fb950;border:1px solid rgba(63,185,80,.4)}

    /* SECTION CARDS */
        .section{background:#161b22;border:1px solid #30363d;border-radius:10px;
          padding:24px 28px;margin-bottom:22px;animation:rise .75s ease both;box-shadow:0 12px 24px rgba(0,0,0,.2)}
    .section-title{font-size:16px;font-weight:700;color:#f0f6fc;margin-bottom:18px;
                   display:flex;align-items:center;gap:8px}
    .section-title .badge{background:#21262d;border:1px solid #30363d;border-radius:4px;
                          padding:2px 8px;font-size:11px;color:#8b949e;font-weight:400}

    /* LLM REPORT */
    .llm-body h2{font-size:17px;color:#f0f6fc;margin:20px 0 10px;border-bottom:1px solid #21262d;
                 padding-bottom:6px}
    .llm-body h3{font-size:15px;color:#e6edf3;margin:16px 0 8px}
    .llm-body h4{font-size:14px;color:#e6edf3;margin:12px 0 6px;font-style:italic}
    .llm-body p{color:#c9d1d9;margin-bottom:10px}
    .llm-body ul,.llm-body ol{padding-left:22px;margin-bottom:12px}
    .llm-body li{margin-bottom:4px;color:#c9d1d9}
    .llm-body strong{color:#f0f6fc}
    .llm-body em{color:#d29922}
    .llm-body code{background:#0d1117;border:1px solid #30363d;border-radius:4px;
                   padding:1px 5px;font-family:monospace;font-size:12px;color:#79c0ff}
    .llm-body blockquote{border-left:3px solid #30363d;padding-left:14px;color:#8b949e;margin:10px 0}

    .llm-warn{background:rgba(210,153,34,.08);border:1px solid rgba(210,153,34,.3);
              border-radius:6px;padding:12px 16px;color:#d29922;font-size:13px}
    .llm-err {background:rgba(248,81,73,.08); border:1px solid rgba(248,81,73,.3);
              border-radius:6px;padding:12px 16px;color:#f85149;font-size:13px}

    /* CATEGORY CHART */
    .bar-row{display:flex;align-items:center;gap:10px;margin-bottom:8px}
    .bar-cat{width:220px;font-size:12px;color:#c9d1d9;text-align:right;white-space:nowrap;
             overflow:hidden;text-overflow:ellipsis;flex-shrink:0}
    .bar-track{flex:1;background:#21262d;border-radius:4px;height:18px;overflow:hidden}
    .bar-fill{height:100%;background:linear-gradient(90deg,#1f6feb,#388bfd);border-radius:4px;
              min-width:4px;transition:width .4s ease}
    .bar-count{width:32px;text-align:right;font-size:12px;color:#8b949e;font-weight:600;flex-shrink:0}

    /* FINDINGS TABLE */
    .tbl-controls{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}
    .tbl-ctrl{background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;
              padding:7px 12px;font-size:13px;outline:none;transition:.2s}
    .tbl-ctrl:focus{border-color:#58a6ff}
    #searchBox{flex:1;min-width:160px}

        .tbl-wrap{overflow-x:auto;border-radius:8px;border:1px solid #30363d}
        table{width:100%;border-collapse:collapse;table-layout:fixed}
    thead th{background:#21262d;color:#8b949e;font-size:11px;font-weight:700;
             text-transform:uppercase;letter-spacing:.05em;padding:10px 12px;
             text-align:left;white-space:nowrap;cursor:pointer;user-select:none}
    thead th:hover{color:#f0f6fc}
    tbody tr{border-top:1px solid #21262d;transition:.15s;height:auto}
    tbody tr:hover td{background:rgba(88,166,255,.04)}
        td{padding:8px 10px;font-size:12px;vertical-align:top;overflow-wrap:break-word;word-break:break-word;white-space:normal}
    td code{background:#0d1117;border:1px solid #30363d;border-radius:3px;
            padding:1px 5px;font-family:monospace;font-size:11px;color:#79c0ff}
    .sev-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;
               font-weight:700;white-space:nowrap}
    .sev-CRITICAL{background:rgba(248,81,73,.2); color:#f85149}
    .sev-HIGH    {background:rgba(240,136,62,.2);color:#f0883e}
    .sev-MEDIUM  {background:rgba(210,153,34,.2);color:#d29922}
    .sev-LOW     {background:rgba(63,185,80,.2); color:#3fb950}
    .sev-INFO    {background:rgba(139,148,158,.2);color:#8b949e}
    .col-severity{width:80px;min-width:80px}
    .col-issue{width:180px;min-width:180px}
    .col-file{width:200px;min-width:200px}
    .col-line{width:50px;min-width:50px}
    .col-confidence{width:80px;min-width:80px}
    .col-impact{width:140px;min-width:140px}
    .col-language{width:90px;min-width:90px}
    .col-attack{width:140px;min-width:140px}
    .col-impact-text{width:280px;min-width:280px}
    .col-remediation{width:240px;min-width:240px}
    .lang-badge{display:inline-block;padding:4px 10px;border-radius:4px;font-size:11px;font-weight:600;color:#fff;white-space:nowrap}
    .impact-cell{color:#39d0ff;font-size:12px;font-weight:600;line-height:1.4;white-space:normal;word-break:break-word;overflow-wrap:break-word}
    .attack-badge{display:inline-block;background:rgba(121,192,255,.15);border:1px solid rgba(121,192,255,.35);
                  color:#79c0ff;padding:4px 8px;border-radius:6px;font-size:11px;font-weight:600;
                  white-space:nowrap;line-height:1.3}
    .impact-explanation{color:#c9d1d9;font-size:12px;line-height:1.5;margin:2px 0;
                       padding:6px;background:rgba(48,54,61,.3);border-left:2px solid #79c0ff;
                       border-radius:4px;white-space:normal;word-break:break-word;overflow-wrap:break-word}
    .findings-section{background:#0d1117;border:1px solid #30363d;border-radius:10px;
                      padding:20px 24px;margin-bottom:24px;animation:rise .75s ease both}
    .findings-section:nth-child(1){animation-delay:.1s}
    .findings-section:nth-child(2){animation-delay:.2s}
    .section-header{font-size:16px;font-weight:700;color:#f0f6fc;margin-bottom:6px;display:flex;align-items:center;gap:8px}
    .section-desc{font-size:12px;color:#8b949e;margin-bottom:16px;line-height:1.4}
    .findings-table{width:100%;border-collapse:collapse;table-layout:auto;min-width:1200px}
    .finding-title{font-weight:700;color:#f0f6fc;display:block;margin-bottom:3px}
    .finding-rule{font-size:11px;color:#8b949e}
    .src-badge{display:inline-block;margin-top:6px;padding:1px 8px;border-radius:999px;font-size:10px;font-weight:700;letter-spacing:.03em;text-transform:uppercase}
    .src-static{background:rgba(56,139,253,.18);border:1px solid rgba(56,139,253,.45);color:#79c0ff}
    .src-dynamic{background:rgba(63,185,80,.18);border:1px solid rgba(63,185,80,.45);color:#7ee787}
    tr.source-static td:first-child{border-left:3px solid rgba(56,139,253,.55)}
    tr.source-dynamic td:first-child{border-left:3px solid rgba(63,185,80,.65)}
    tr.source-static:hover td{background:rgba(56,139,253,.07)}
    tr.source-dynamic:hover td{background:rgba(63,185,80,.07)}
    .subtle{color:#8b949e;font-size:11px}

    .no-results{text-align:center;padding:40px;color:#8b949e;display:none}
    @keyframes shimmer{to{left:140%}}
    @keyframes floatGlow{0%,100%{transform:translateY(0) scale(1)}50%{transform:translateY(-20px) scale(1.05)}}
    @keyframes rise{from{transform:translateY(10px);opacity:0}to{transform:translateY(0);opacity:1}}

    /* PRINT */
    @media print{
      .nav-btn,.tbl-controls{display:none!important}
      body{background:#fff;color:#000}
      .content{padding:20px}
      .nav{position:static;border-bottom:1px solid #ccc;background:#fff;color:#000;padding:0 0 14px}
      .nav-title,.nav-meta,.section-title,.stat .lbl{color:#000!important}
      .section,.stat,.tbl-wrap{border:1px solid #ccc;page-break-inside:avoid;background:#fff;box-shadow:none}
      .stat:before{display:none}
      table{table-layout:auto}
      thead th{background:#f2f2f2;color:#000!important;border-bottom:1px solid #ccc}
      td,th{color:#000!important}
      td code{background:#f8f8f8;border:1px solid #ddd;color:#000}
      .sev-badge{border:1px solid #aaa;color:#000!important;background:#fff!important}
    }
  </style>
</head>
<body>

<!-- NAV BAR -->
<div class="nav">
  <span class="nav-title">Security Assessment Report</span>
  <span class="nav-meta">Scan ID:&nbsp;{{ scan_id }}&nbsp;&middot;&nbsp;{{ timestamp }}</span>
  <button class="nav-btn" onclick="window.location.href='/'">Back to New Scan</button>
  <button class="nav-btn" onclick="window.print()">Print / PDF</button>
  <button class="nav-btn" onclick="downloadJSON()">Download JSON</button>
</div>

<!-- MAIN CONTENT -->
<div class="content">

  <!-- ── STATS ROW ── -->
  <div class="stats">
    <div class="stat">
      <div class="num risk-num metric-num" data-value="{{ risk_score }}" style="color:{{ risk_color }}">{{ risk_score }}</div>
      <div class="lbl">Risk Score</div>
      <div class="risk-badge rb-{{ risk_class }}">{{ risk_label }}</div>
    </div>
    <div class="stat">
      <div class="num metric-num" data-value="{{ files_scanned }}" style="color:#79c0ff">{{ files_scanned }}</div>
      <div class="lbl">Files Scanned</div>
    </div>
    <div class="stat">
      <div class="num metric-num" data-value="{{ total }}" style="color:#e6edf3">{{ total }}</div>
      <div class="lbl">Total Findings</div>
    </div>
    <div class="stat crit">
      <div class="num metric-num" data-value="{{ critical }}">{{ critical }}</div>
      <div class="lbl">Critical</div>
    </div>
    <div class="stat high">
      <div class="num metric-num" data-value="{{ high }}">{{ high }}</div>
      <div class="lbl">High</div>
    </div>
    <div class="stat med">
      <div class="num metric-num" data-value="{{ medium }}">{{ medium }}</div>
      <div class="lbl">Medium</div>
    </div>
    <div class="stat low">
      <div class="num metric-num" data-value="{{ low }}">{{ low }}</div>
      <div class="lbl">Low</div>
    </div>
  </div>

  <div class="section" style="padding:16px 18px">
    <div class="section-title">
      Pipeline Metadata
      <span class="badge">Step 2 + Step 4</span>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px">
      <div style="background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:12px">
        <div style="font-size:11px;color:#8b949e;text-transform:uppercase;letter-spacing:.06em">Detected Domain</div>
        <div style="font-size:18px;color:#f0f6fc;font-weight:700;margin-top:4px">{{ metadata_domain }}</div>
        <div style="font-size:12px;color:#8b949e;margin-top:4px">Confidence: {{ metadata_confidence }}</div>
      </div>
      <div style="background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:12px">
        <div style="font-size:11px;color:#8b949e;text-transform:uppercase;letter-spacing:.06em">Dynamic Scan</div>
        <div style="font-size:18px;color:#f0f6fc;font-weight:700;margin-top:4px">{{ dynamic_scan_status }}</div>
        <div style="font-size:12px;color:#8b949e;margin-top:4px">{{ dynamic_scan_note }}</div>
        <div style="font-size:12px;color:#8b949e;margin-top:4px">Dynamic findings: {{ dynamic_findings_count }}</div>
      </div>
      <div style="background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:12px">
        <div style="font-size:11px;color:#8b949e;text-transform:uppercase;letter-spacing:.06em">Ingested Docs</div>
        <div style="font-size:18px;color:#f0f6fc;font-weight:700;margin-top:4px">{{ docs_count }}</div>
        <div style="font-size:12px;color:#8b949e;margin-top:4px">Optional LLD/HLD/Architecture files</div>
      </div>
    </div>
    <div style="margin-top:6px;color:#8b949e;font-size:12px">{{ metadata_context }}</div>
    {% if metadata_error %}
      <div class="llm-warn" style="margin-top:10px">Metadata extraction note: {{ metadata_error }}</div>
    {% endif %}
  </div>

  <!-- ── LLM REPORT ── -->
  <div class="section">
    <div class="section-title">
      AI Security Assessment
      <span class="badge">{{ provider }} &middot; {{ model }}</span>
    </div>

    {% if llm_available %}
      <div class="llm-body">{{ llm_html | safe }}</div>
    {% elif llm_error %}
      <div class="llm-err">Warning: LLM call failed: {{ llm_error }}</div>
    {% else %}
      <div class="llm-warn">
        LLM summary unavailable. Core findings are shown below.
      </div>
    {% endif %}
  </div>

  <!-- ── CATEGORY BREAKDOWN ── -->
  {% if chart_html %}
  <div class="section">
    <div class="section-title">Findings by Category</div>
    {{ chart_html | safe }}
  </div>
  {% endif %}

  <!-- ── DETAILED FINDINGS ── -->
  <div class="section">
    <div class="section-title">
      Detailed Findings
      <span class="badge">{{ total }} total</span>
    </div>

    <div class="tbl-controls">
      <select class="tbl-ctrl" id="sevFilter" onchange="filterTable()">
        <option value="">All Severities</option>
        <option value="CRITICAL">Critical</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
      </select>
      <select class="tbl-ctrl" id="catFilter" onchange="filterTable()">
        <option value="">All Categories</option>
      </select>
      <input class="tbl-ctrl" id="searchBox" type="text"
             placeholder="Search issue, file, or impact..." oninput="filterTable()">
    </div>

    <!-- Findings are now rendered as separate static and dynamic tables -->
    {{ findings_html | safe }}
  </div>

</div><!-- /content -->

<script>
// ── Category filter population ──────────────────────────────────────────────
const CATEGORIES = {{ categories_json | safe }};
const catSel = document.getElementById('catFilter');
CATEGORIES.forEach(c => {
  const o = document.createElement('option');
  o.value = c; o.textContent = c;
  catSel.appendChild(o);
});

// ── Table filtering ─────────────────────────────────────────────────────────
function filterTable() {
  const sev  = document.getElementById('sevFilter').value;
  const cat  = document.getElementById('catFilter').value;
  const q    = document.getElementById('searchBox').value.toLowerCase();
  const rows = document.querySelectorAll('.findings-section tbody tr');
  let visible = 0;

  rows.forEach(row => {
    const rSev = row.dataset.severity || '';
    const rCat = row.dataset.category || '';
    const rTxt = row.textContent.toLowerCase();
    const show = (!sev || rSev === sev)
              && (!cat || rCat === cat)
              && (!q   || rTxt.includes(q));
    row.style.display = show ? '' : 'none';
    if (show) visible++;
  });

  // Show/hide sections if they have no visible rows
  document.querySelectorAll('.findings-section').forEach(section => {
    const visibleRows = section.querySelectorAll('tbody tr[style=""]').length;
    section.style.display = visibleRows > 0 ? '' : 'none';
  });
}

// ── Table sorting ────────────────────────────────────────────────────────────
let sortDir = {};
function sortTable(col) {
  // Sort within each section separately
  document.querySelectorAll('.findings-section tbody').forEach(tbody => {
    const rows  = Array.from(tbody.querySelectorAll('tr'));
    const dir   = sortDir[col] = -(sortDir[col] || -1);
    const SEV_ORD = {CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4};

    rows.sort((a, b) => {
      let av = a.cells[col]?.textContent.trim() || '';
      let bv = b.cells[col]?.textContent.trim() || '';
      if (col === 0) { av = SEV_ORD[av] ?? 9; bv = SEV_ORD[bv] ?? 9; return dir*(av-bv); }
      if (col === 3) return dir*((parseInt(av)||0) - ((parseInt(bv)||0)));
      return dir * av.localeCompare(bv);
    });
    rows.forEach(r => tbody.appendChild(r));
  });
}

// ── JSON download ────────────────────────────────────────────────────────────
const REPORT_JSON = {{ report_json | safe }};
function downloadJSON() {
  const blob = new Blob([JSON.stringify(REPORT_JSON, null, 2)], {type:'application/json'});
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = 'vuln-report-' + REPORT_JSON.scan_id + '.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function animateNumbers() {
  const nums = Array.from(document.querySelectorAll('.metric-num'));
  const dur = 1200;
  const start = performance.now();
  const targets = nums.map(n => parseInt(n.dataset.value || '0', 10) || 0);

  function frame(now) {
    const t = Math.min(1, (now - start) / dur);
    const eased = 1 - Math.pow(1 - t, 3);
    nums.forEach((n, idx) => {
      n.textContent = Math.round(targets[idx] * eased).toString();
    });
    if (t < 1) requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

document.addEventListener('DOMContentLoaded', animateNumbers);
</script>
</body>
</html>"""


# =============================================================================
# ZIP SAFETY
# =============================================================================

def safe_extract_zip(zip_path: str, extract_to: str) -> tuple:
    """
    Extract ZIP file with protection against:
      • Zip slip / path traversal  (member path escapes extract_to)
      • Zip bombs                  (uncompressed size > MAX_EXTRACT_BYTES)
      • Excessive file count       (> MAX_ZIP_FILES entries)
    Returns (True, "OK") or (False, reason_string).
    """
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()

            if len(infos) > MAX_ZIP_FILES:
                return False, f"ZIP contains {len(infos):,} files (limit: {MAX_ZIP_FILES:,})"

            total_size = sum(info.file_size for info in infos)
            if total_size > MAX_EXTRACT_BYTES:
                return False, (
                    f"Uncompressed size {total_size // 1024 // 1024} MB "
                    f"exceeds {MAX_EXTRACT_BYTES // 1024 // 1024} MB limit"
                )

            abs_extract = os.path.abspath(extract_to)
            for info in infos:
                # Normalize the member path to remove ../ etc.
                member = os.path.normpath(info.filename.replace("\\", "/"))
                if os.path.isabs(member):
                    return False, f"Absolute path in ZIP: {info.filename!r}"
                target = os.path.abspath(os.path.join(abs_extract, member))
                # Path must stay within extract_to
                if not (target.startswith(abs_extract + os.sep) or target == abs_extract):
                    return False, f"Path traversal detected in ZIP: {info.filename!r}"

            zf.extractall(extract_to)
        return True, "OK"

    except zipfile.BadZipFile:
        return False, "Invalid or corrupted ZIP file"
    except Exception as exc:
        return False, str(exc)


# =============================================================================
# LLM INTEGRATION
# =============================================================================

def _read_text_sample(path: Path, limit: int = 2400) -> str:
  try:
    return path.read_text(encoding="utf-8", errors="ignore")[:limit]
  except Exception:
    return ""


def _walk_source_files_limited(source_dir: Path, limit: int) -> list[Path]:
  """Fast bounded file walk that skips heavyweight folders."""
  paths: list[Path] = []
  skip_dirs = set(VulnerabilityRulesEngine.DEFAULT_SKIP_DIRS)
  for root, dirs, files in os.walk(source_dir):
    dirs[:] = [d for d in dirs if d not in skip_dirs and not d.startswith(".")]
    for fname in files:
      p = Path(root) / fname
      paths.append(p)
      if len(paths) >= limit:
        return paths
  return paths


def build_file_inventory_fast(source_dir: Path, max_files: int = WEB_SCAN_INVENTORY_LIMIT) -> list[dict]:
  """Build bounded inventory quickly for metadata inference."""
  inventory: list[dict] = []
  for p in _walk_source_files_limited(source_dir, max_files):
    try:
      rel = p.relative_to(source_dir).as_posix()
      ext = p.suffix.lower()
      size = p.stat().st_size
    except Exception:
      continue
    kind = "doc" if ext in DOC_EXTENSIONS else "code"
    inventory.append({"path": rel, "ext": ext or "none", "size": size, "kind": kind})
  return inventory


def collect_metadata_samples(source_dir: Path, docs_dir: Path | None = None) -> list[dict]:
  """Collect small, high-signal file content snippets for domain inference."""
  candidates: list[Path] = []
  preferred_names = [
    "readme.md", "package.json", "requirements.txt", "pyproject.toml", "pom.xml",
    "build.gradle", "docker-compose.yml", "docker-compose.yaml", "app.py",
    "routes.py", "urls.py", "settings.py", "schema.sql",
  ]
  preferred_set = {n.lower() for n in preferred_names}
  source_paths = _walk_source_files_limited(source_dir, WEB_SCAN_METADATA_WALK_LIMIT)

  for path in source_paths:
    if len(candidates) >= 20:
      break
    name_l = path.name.lower()
    if name_l in preferred_set:
      candidates.append(path)
      continue
    if path.suffix.lower() not in TEXT_METADATA_EXTENSIONS:
      continue
    lowered = path.as_posix().lower()
    if any(token in lowered for token in [
      "route", "controller", "service", "model", "order", "payment", "cart",
      "account", "product", "policy", "compliance", "governance", "audit",
    ]):
      candidates.append(path)

  if docs_dir and docs_dir.exists():
    for path in _walk_source_files_limited(docs_dir, 120):
      if len(candidates) >= 18:
        break
      if path.suffix.lower() not in TEXT_METADATA_EXTENSIONS:
        continue
      candidates.append(path)

  seen = set()
  samples = []
  for path in candidates:
    rel = path.name if docs_dir and docs_dir in path.parents else path.relative_to(source_dir).as_posix()
    if rel in seen:
      continue
    seen.add(rel)
    content = _read_text_sample(path)
    if not content.strip():
      continue
    samples.append({"path": rel, "content": content})
  return samples[:18]


def heuristic_domain_inference(file_inventory: list[dict], samples: list[dict], doc_hints: list[str]) -> dict:
  """Fallback heuristic domain detection when LLM is unavailable or uncertain."""
  path_text = "\n".join(item["path"] for item in file_inventory[:500]).lower()
  docs_text = "\n".join(doc_hints[:80]).lower()
  content_text = "\n".join(sample["content"][:1600] for sample in samples[:16]).lower()

  scored = []
  for domain, patterns in DOMAIN_HINT_PATTERNS.items():
    weighted_score = 0.0
    signals = []
    for pattern in patterns:
      path_hits = len(re.findall(pattern, path_text, flags=re.IGNORECASE))
      docs_hits = len(re.findall(pattern, docs_text, flags=re.IGNORECASE))
      content_hits = len(re.findall(pattern, content_text, flags=re.IGNORECASE))
      if path_hits or docs_hits or content_hits:
        weighted_score += (1.8 * path_hits) + (1.4 * docs_hits) + (1.0 * content_hits)
        signals.append(pattern.replace(r"\b", "").replace(r"\s+", " "))
    if weighted_score > 0:
      scored.append((weighted_score, domain, signals))

  if not scored:
    return {
      "domain": "unknown",
      "confidence": "LOW",
      "signals": ["No strong domain keywords found in file names or sampled content"],
      "business_context": "Domain inference remains inconclusive from available code and docs.",
      "suggested_rule_focus": [],
    }

  scored.sort(key=lambda item: item[0], reverse=True)
  top_score, top_domain, top_signals = scored[0]
  second_score = scored[1][0] if len(scored) > 1 else 0.0
  margin = top_score - second_score

  if top_score < 3.2:
    confidence = "LOW"
    top_domain = "unknown"
  elif top_score >= 8.0 and margin >= 2.5:
    confidence = "HIGH"
  elif top_score >= 4.5:
    confidence = "MEDIUM"
  else:
    confidence = "LOW"

  focus = ["authentication", "access control", "sensitive data"]
  if top_domain != "unknown":
    focus.insert(0, top_domain)

  top_candidates = [f"{domain}:{score:.1f}" for score, domain, _ in scored[:3]]
  return {
    "domain": top_domain,
    "confidence": confidence,
    "signals": [f"Matched signal: {signal}" for signal in top_signals[:6]] + [f"Top candidates: {', '.join(top_candidates)}"],
    "business_context": (
      "Domain inference is uncertain; mixed vocabulary detected."
      if top_domain == "unknown"
      else f"Codebase terminology most strongly matches a {top_domain} workflow."
    ),
    "suggested_rule_focus": focus,
  }


def normalize_domain_label(domain: str) -> str:
  domain = (domain or "").strip().lower()
  aliases = {
    "ecommerce": "e-commerce",
    "policy": "governance-policy",
    "governance": "governance-policy",
    "compliance": "governance-policy",
    "unknown": "unknown",
  }
  return aliases.get(domain, domain)


def merge_metadata_with_heuristic(heuristic: dict, llm_metadata: dict) -> dict:
  """Prefer deterministic metadata unless LLM signal is clearly stronger."""
  if not llm_metadata:
    return heuristic

  heur_domain = normalize_domain_label(str(heuristic.get("domain", "unknown")))
  llm_domain = normalize_domain_label(str(llm_metadata.get("domain", "unknown")))
  heur_conf = str(heuristic.get("confidence", "LOW")).upper()
  llm_conf = str(llm_metadata.get("confidence", "LOW")).upper()

  if llm_domain == "unknown":
    return heuristic
  if heur_domain == llm_domain:
    merged = dict(heuristic)
    merged.update(llm_metadata)
    merged["domain"] = llm_domain
    return merged

  conf_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
  heur_rank = conf_rank.get(heur_conf, 1)
  llm_rank = conf_rank.get(llm_conf, 1)

  # Keep heuristic when it is already strong and conflicts with LLM.
  if heur_rank >= 2 and llm_rank <= heur_rank:
    return heuristic

  # Accept LLM only if it is materially more confident.
  if llm_rank >= 3 and heur_rank <= 1:
    merged = dict(llm_metadata)
    merged["domain"] = llm_domain
    return merged

  return heuristic


def build_metadata_prompt(file_inventory: list[dict], doc_hints: list[str], samples: list[dict]) -> str:
  """Prompt for domain metadata extraction only (no vulnerability analysis)."""
  inventory_lines = []
  for item in file_inventory[:120]:
    inventory_lines.append(
      f"- {item['path']} (ext={item['ext']}, size={item['size']}, kind={item['kind']})"
    )

  docs = "\n".join(f"- {d}" for d in doc_hints[:25]) if doc_hints else "- none"
  inventory = "\n".join(inventory_lines) if inventory_lines else "- no files discovered"
  sample_text = "\n\n".join(
      f"File: {sample['path']}\n{sample['content']}"
      for sample in samples[:10]
  ) if samples else "No content samples available"

  return f"""You are a software architecture analyst.
Task: infer codebase domain metadata only.

Rules:
- Do NOT perform vulnerability detection.
- Do NOT mention static or dynamic scanning.
- Return strict JSON only.

Input: uploaded codebase inventory
{inventory}

Uploaded project docs hints:
{docs}

Sampled file contents:
{sample_text}

Return JSON object with this schema:
{{
  "domain": "one short label like banking|e-commerce|governance-policy|healthcare|saas|fintech|insurance|unknown",
  "confidence": "HIGH|MEDIUM|LOW",
  "signals": ["3-8 short bullet strings showing why"],
  "business_context": "1-2 sentence plain English context",
  "suggested_rule_focus": ["list of relevant categories for static rules prioritization"]
}}

Important:
- If the evidence is mixed or weak, return domain as "unknown" instead of guessing.
"""


def parse_metadata_json(text: str) -> dict:
  """Best-effort extraction of JSON from LLM output."""
  if not text:
    return {
      "domain": "unknown",
      "confidence": "LOW",
      "signals": ["No metadata output from model"],
      "business_context": "Domain inference unavailable.",
      "suggested_rule_focus": [],
    }

  raw = text.strip()
  try:
    return json.loads(raw)
  except Exception:
    pass

  start = raw.find("{")
  end = raw.rfind("}")
  if start != -1 and end != -1 and end > start:
    chunk = raw[start:end + 1]
    try:
      return json.loads(chunk)
    except Exception:
      pass

  return {
    "domain": "unknown",
    "confidence": "LOW",
    "signals": ["Model response was not valid JSON"],
    "business_context": "Domain inference unavailable.",
    "suggested_rule_focus": [],
  }


def build_llm_prompt(result: ScanResult, top_n: int = 25, metadata: dict | None = None, dynamic_scan_skipped: bool = True) -> str:
    """Construct the security-engineering prompt for the LLM."""

    # Category breakdown
    cats: dict = {}
    for f in result.findings:
        cats[f.category] = cats.get(f.category, 0) + 1
    cat_lines = "\n".join(
        f"  {cat}: {cnt}"
        for cat, cnt in sorted(cats.items(), key=lambda x: -x[1])
    )

    # Top N findings (already sorted by severity)
    finding_blocks = []
    for f in result.findings[:top_n]:
        finding_blocks.append(
            f"[{f.severity}] {f.rule_id} — {f.rule_name}\n"
            f"  File     : {f.file_path}:{f.line_number}\n"
            f"  Category : {f.category}\n"
            f"  OWASP    : {f.owasp}\n"
            f"  MITRE    : {f.mitre_attack}\n"
            f"  CWE      : {f.cwe}\n"
            f"  Snippet  : {f.line_content[:120]}\n"
        )

    omitted = max(0, result.total_findings - top_n)
    omitted_note = f"\n... and {omitted} additional lower-priority findings." if omitted else ""

    meta_block = ""
    if metadata:
      meta_block = (
        "\n═══════════════════════════════\n"
        "CODEBASE METADATA (LLM DOMAIN INFERENCE)\n"
        "═══════════════════════════════\n"
        f"Domain        : {metadata.get('domain', 'unknown')}\n"
        f"Confidence    : {metadata.get('confidence', 'LOW')}\n"
        f"Context       : {metadata.get('business_context', 'N/A')}\n"
        f"Signals       : {', '.join(metadata.get('signals', [])[:6])}\n"
        f"Rule Focus    : {', '.join(metadata.get('suggested_rule_focus', [])[:8])}\n"
      )

    dyn_text = "SKIPPED (placeholder stage)" if dynamic_scan_skipped else "NOT IMPLEMENTED"

    return f"""You are a senior application security engineer with expertise in web security,
cloud security, malware analysis, and penetration testing.

Analyze the automated vulnerability scan results below and write a comprehensive security
assessment report. Be specific, cite the actual files and rule IDs where relevant.

═══════════════════════════════
SCAN METADATA
═══════════════════════════════
Files Scanned  : {result.files_scanned}
Total Findings : {result.total_findings}
  CRITICAL     : {result.critical}
  HIGH         : {result.high}
  MEDIUM       : {result.medium}
  LOW          : {result.low}
Scan ID        : {result.scan_id}
Timestamp      : {result.timestamp}
Dynamic Scan   : {dyn_text}
{meta_block}

═══════════════════════════════
CATEGORY BREAKDOWN
═══════════════════════════════
{cat_lines}

═══════════════════════════════
TOP FINDINGS (up to {top_n})
═══════════════════════════════
{chr(10).join(finding_blocks)}{omitted_note}

═══════════════════════════════
REQUIRED REPORT STRUCTURE
═══════════════════════════════
Write the report using the following sections (use ## for each section heading):

## Executive Summary
3-4 paragraphs suitable for a non-technical executive audience.
Cover: what was found, overall risk posture, and business impact.

## Risk Assessment
Overall risk level (CRITICAL / HIGH / MEDIUM / LOW) with a risk score out of 100.
Explain risk to business operations, data confidentiality, regulatory compliance,
and reputation. Justify the score.

## Top 5 Priority Issues
Numbered list. For each: issue name, impacted file(s) / rule ID, business impact,
and one-sentence fix summary.

For each issue include exact line reference format as:
File: <path>:<line>

## Remediation Roadmap
### Immediate Actions (0–7 days)
Critical / blockers that must be fixed before next deployment.
### Short-Term Actions (1–4 weeks)
High-priority fixes that reduce attack surface significantly.
### Long-Term Actions (1–3 months)
Structural improvements: security testing in CI/CD, secrets management,
dependency scanning, developer security training.

## Compliance Implications
Map the most critical findings to relevant frameworks:
PCI-DSS, SOC 2, GDPR, HIPAA, ISO 27001, OWASP Top 10 (2021).
State which controls are at risk and why.

## Positive Observations
Note any categories with zero findings or evidence of good security practices.
If none, state that explicitly.

Keep the tone professional and actionable. Use bullet points for lists.
Avoid jargon. Explain each issue in plain language that a non-technical stakeholder can understand.
Do not repeat the raw scan data verbatim - synthesize and interpret it."""


def _post_json(url: str, payload: dict, headers: dict, timeout: int = 90) -> dict:
    """Generic HTTP POST with JSON, using only stdlib urllib."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {exc.code} from {url}: {body}")


def call_azure_openai(prompt: str, api_key: str, model: str = "gpt-4.1", endpoint: str = "") -> str:
    """
    Call Azure OpenAI via the AI Foundry endpoint.
    Endpoint : https://foundry-k-dev.openai.azure.com/openai/v1/
    Auth     : Authorization: Bearer <OPENAI_API_KEY>
    """
    payload: dict = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 4096,
        "temperature": 0.3,
    }
    # Reasoning models (o-series) don't support temperature
    if model.startswith("o"):
        payload.pop("temperature", None)
        payload["max_completion_tokens"] = payload.pop("max_tokens")

    base = _normalize_foundry_endpoint(endpoint)
    url = base + "chat/completions"

    data = _post_json(
      url,
        payload=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )
    return data["choices"][0]["message"]["content"]


def call_openai(prompt: str, api_key: str, model: str = "gpt-4o") -> str:
    data = _post_json(
        "https://api.openai.com/v1/chat/completions",
        payload={
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 4096,
            "temperature": 0.3,
        },
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
    )
    return data["choices"][0]["message"]["content"]


def call_anthropic(prompt: str, api_key: str, model: str = "claude-opus-4-5") -> str:
    data = _post_json(
        "https://api.anthropic.com/v1/messages",
        payload={
            "model": model,
            "max_tokens": 4096,
            "system": (
                "You are a senior application security engineer writing detailed, "
                "actionable security assessment reports."
            ),
            "messages": [{"role": "user", "content": prompt}],
        },
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
    )
    return data["content"][0]["text"]


def md_to_html(text: str) -> str:
    """
    Convert LLM Markdown output to safe HTML.
    Escapes all content BEFORE applying HTML tags, so injection is prevented.
    """
    lines = text.split("\n")
    out: list[str] = []
    in_list = False

    def close_list():
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    def inline(s: str) -> str:
        """Apply bold/italic/code/backtick to already-escaped text."""
        s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
        s = re.sub(r"\*(?!\*)(.+?)(?<!\*)\*", r"<em>\1</em>", s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        return s

    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()

        # H3 / H2 / H1
        for lvl, (pat, tag) in enumerate([
            (r"^### (.+)", "h4"),
            (r"^## (.+)",  "h3"),
            (r"^# (.+)",   "h2"),
        ]):
            m = re.match(pat, stripped)
            if m:
                close_list()
                content = inline(_html.escape(m.group(1)))
                out.append(f"<{tag}>{content}</{tag}>")
                break
        else:
            # List item (- or * or 1.)
            m = re.match(r"^[-*]\s+(.+)|^\d+\.\s+(.+)", stripped)
            if m:
                content = inline(_html.escape(m.group(1) or m.group(2)))
                if not in_list:
                    out.append("<ul>")
                    in_list = True
                out.append(f"<li>{content}</li>")
            elif stripped == "":
                close_list()
                out.append("")
            else:
                close_list()
                out.append(f"<p>{inline(_html.escape(stripped))}</p>")

        i += 1

    close_list()
    return "\n".join(out)


# =============================================================================
# REPORT HELPERS
# =============================================================================

def calc_risk_score(result: ScanResult) -> int:
  """Weighted risk score 0–100 with normalization to avoid saturation."""
  if result.total_findings <= 0:
    return 0

  files = max(1, int(result.files_scanned or 0))
  weighted_findings = (
    (result.critical * 14.0)
    + (result.high * 4.0)
    + (result.medium * 1.5)
    + (result.low * 0.5)
  )
  density = weighted_findings / max(25.0, float(files))
  base = 100.0 * (1.0 - math.exp(-density / 1.9))

  findings_per_file = result.total_findings / max(1.0, float(files))
  density_bonus = min(12.0, max(0.0, findings_per_file - 0.35) * 16.0)
  critical_bonus = min(10.0, result.critical * 3.0)
  high_bonus = min(8.0, max(0, result.high - 20) * 0.12)

  score = int(round(min(100.0, base + density_bonus + critical_bonus + high_bonus)))
  return max(1, score)


def get_risk_meta(score: int) -> tuple:
    """Return (label, css_color, css_class) for a risk score."""
    if score >= 75:
        return "CRITICAL RISK", "#f85149", "critical"
    if score >= 50:
        return "HIGH RISK", "#f0883e", "high"
    if score >= 25:
        return "MEDIUM RISK", "#d29922", "medium"
    return "LOW RISK", "#3fb950", "low"


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def infer_attack_types(finding: RuleMatch) -> str:
  """Infer likely attack types from category/rule labels for report readability."""
  text = f"{finding.category} {finding.rule_name} {finding.mitre_attack}".lower()
  attack_types = []

  patterns = [
    ("Injection", ["sql injection", "nosql", "ssti", "template injection", "command injection", "ldap", "xpath", "prompt injection"]),
    ("Cross-Site Scripting (XSS)", ["xss", "cross-site scripting", "dom xss"]),
    ("Server-Side Request Forgery (SSRF)", ["ssrf", "server-side request forgery"]),
    ("Path Traversal", ["path traversal", "directory traversal", "lfi", "rfi"]),
    ("Authentication Bypass", ["auth bypass", "broken authentication", "jwt", "oauth"]),
    ("Authorization Abuse", ["idor", "authorization", "rbac", "access control"]),
    ("Cross-Site Request Forgery (CSRF)", ["csrf"]),
    ("Secrets Exposure", ["secret", "token", "api key", "credential", "hardcoded"]),
    ("Cryptographic Weakness", ["crypto", "encryption", "hash", "weak cipher"]),
    ("Malware / Persistence", ["powershell", "beacon", "ransomware", "persistence", "c2"]),
    ("Cloud Misconfiguration", ["aws", "azure", "gcp", "iam", "s3", "terraform"]),
  ]

  for label, keys in patterns:
    if any(k in text for k in keys):
      attack_types.append(label)

  if not attack_types and finding.category:
    attack_types.append(finding.category)

  return ", ".join(dict.fromkeys(attack_types))


def get_language_and_color(file_path: str) -> tuple:
  """Detect programming language from file extension and return color."""
  ext = (file_path or "").lower().split('.')[-1]
  languages = {
    "py": ("Python", "#3776ab"),
    "js": ("JavaScript", "#f7df1e"),
    "ts": ("TypeScript", "#3178c6"),
    "jsx": ("JavaScript", "#f7df1e"),
    "tsx": ("TypeScript", "#3178c6"),
    "java": ("Java", "#007396"),
    "php": ("PHP", "#777bb4"),
    "go": ("Go", "#00add8"),
    "rb": ("Ruby", "#cc342d"),
    "cs": ("C#", "#239120"),
    "sh": ("Bash", "#4eaa25"),
    "html": ("HTML", "#e34c26"),
    "jinja2": ("Jinja2", "#b41717"),
    "j2": ("Jinja2", "#b41717"),
    "json": ("JSON", "#292929"),
    "yml": ("YAML", "#cb171e"),
    "yaml": ("YAML", "#cb171e"),
    "conf": ("Config", "#8b949e"),
    "env": ("Environment", "#8b949e"),
    "log": ("Log", "#6e7681"),
    "txt": ("Text", "#8b949e"),
  }
  return languages.get(ext, ("Unknown", "#6e7681"))

def infer_finding_source(finding: RuleMatch) -> str:
  """Classify finding source to style static and dynamic rows differently."""
  rule_id = (finding.rule_id or "").upper()
  category = (finding.category or "").lower()
  file_path = (finding.file_path or "").lower()
  if rule_id.startswith("DYNA-") or "dynamic" in category or "dynamic-analysis" in file_path:
    return "dynamic"
  return "static"


def findings_table_html(result: ScanResult) -> str:
    """Generate separate tables for static and dynamic findings."""
    if not result.findings:
        return (
            '<div style="text-align:center;padding:32px;color:#8b949e">'
            "No vulnerabilities detected.</div>"
        )

    # Separate findings by source
    static_findings = []
    dynamic_findings = []
    
    for f in result.findings:
        source = infer_finding_source(f)
        if source == "dynamic":
            dynamic_findings.append(f)
        else:
            static_findings.append(f)
    
    html_output = []
    
    # Static findings section
    if static_findings:
        html_output.append(
            '<div class="findings-section">'
            '<h3 class="section-header">🔍 Static Code Analysis Findings</h3>'
            '<p class="section-desc">Issues detected by scanning your source code</p>'
            '<div class="tbl-wrap">'
            '<table class="findings-table">'
            '<thead><tr>'
            '<th class="col-severity">Severity</th>'
            '<th class="col-issue">Issue</th>'
            '<th class="col-file">File</th>'
            '<th class="col-language">Language</th>'
            '<th class="col-line">Line</th>'
            '<th class="col-confidence">Confidence</th>'
            '<th class="col-impact">Business Impact</th>'
            '<th class="col-impact-text">What Could Happen</th>'
            '<th class="col-remediation">How to Fix</th>'
            '</tr></thead>'
            '<tbody>'
        )
        
        for f in static_findings:
            sev_class = f"sev-{f.severity}"
            file_display = f.file_path.replace("\\", "/")
            description = f.description[:200] + ("..." if len(f.description) > 200 else "")
            remediation = f.remediation[:200] + ("..." if len(f.remediation) > 200 else "")
            user_friendly = _compute_user_friendly_impact(f.rule_id, f.category, f.severity)
            lang_name, lang_color = get_language_and_color(f.file_path)
            
            issue_html = (
                f'<span class="finding-title">{_html.escape(f.rule_name)}</span>'
                f'<span class="finding-rule">{_html.escape(f.rule_id)} · {_html.escape(f.category)}</span>'
            )
            file_html = f'<code>{_html.escape(file_display)}</code>'
            lang_html = f'<span class="lang-badge" style="background-color:{lang_color}">{_html.escape(lang_name)}</span>'
            
            html_output.append(
                f'<tr data-severity="{_html.escape(f.severity)}" '
                f'data-category="{_html.escape(f.category)}" '
                f'data-source="static" class="source-static">'
                f'<td><span class="sev-badge {sev_class}">{_html.escape(f.severity)}</span></td>'
                f"<td>{issue_html}</td>"
                f"<td>{file_html}</td>"
                f"<td>{lang_html}</td>"
                f"<td>{f.line_number}</td>"
                f"<td>{_html.escape(f.confidence)}</td>"
                f'<td><div class="impact-cell"><strong>{_html.escape(f.category)}</strong></div></td>'
                f"<td><div class='impact-explanation'>{_html.escape(user_friendly)}</div></td>"
                f"<td>{_html.escape(remediation)}</td>"
                "</tr>"
            )
        
        html_output.append('</tbody></table></div></div>')
    
    # Dynamic findings section
    if dynamic_findings:
        html_output.append(
            '<div class="findings-section" style="margin-top:32px">'
            '<h3 class="section-header">🎯 Dynamic Analysis Findings</h3>'
            '<p class="section-desc">Security gaps found by comparing your architecture documentation with actual implementation</p>'
            '<div class="tbl-wrap">'
            '<table class="findings-table">'
            '<thead><tr>'
            '<th class="col-severity">Severity</th>'
            '<th class="col-issue">Security Gap</th>'
            '<th class="col-file">Location</th>'
            '<th class="col-language">Language</th>'
            '<th class="col-line">Line</th>'
            '<th class="col-confidence">Confidence</th>'
            '<th class="col-impact">Business Impact</th>'
            '<th class="col-attack">Attack Type</th>'
            '<th class="col-impact-text">Real-World Impact</th>'
            '<th class="col-remediation">Recommendation</th>'
            '</tr></thead>'
            '<tbody>'
        )
        
        for f in dynamic_findings:
            sev_class = f"sev-{f.severity}"
            file_display = f.file_path.replace("\\", "/")
            description = f.description[:200] + ("..." if len(f.description) > 200 else "")
            remediation = f.remediation[:200] + ("..." if len(f.remediation) > 200 else "")
            attack_types = infer_attack_types(f)
            user_friendly = _compute_user_friendly_impact(f.rule_id, f.category, f.severity)
            lang_name, lang_color = get_language_and_color(f.file_path)
            
            issue_html = (
                f'<span class="finding-title">{_html.escape(f.rule_name)}</span>'
                f'<span class="finding-rule">{_html.escape(f.rule_id)}</span>'
            )
            file_html = f'<code>{_html.escape(file_display)}</code>'
            lang_html = f'<span class="lang-badge" style="background-color:{lang_color}">{_html.escape(lang_name)}</span>'
            
            html_output.append(
                f'<tr data-severity="{_html.escape(f.severity)}" '
                f'data-category="{_html.escape(f.category)}" '
                f'data-source="dynamic" class="source-dynamic">'
                f'<td><span class="sev-badge {sev_class}">{_html.escape(f.severity)}</span></td>'
                f"<td>{issue_html}</td>"
                f"<td>{file_html}</td>"
                f"<td>{lang_html}</td>"
                f"<td>{f.line_number}</td>"
                f"<td>{_html.escape(f.confidence)}</td>"
                f'<td><div class="impact-cell"><strong>{_html.escape(f.category)}</strong></div></td>'
                f'<td><div class="attack-badge">{_html.escape(attack_types)}</div></td>'
                f"<td><div class='impact-explanation'>{_html.escape(user_friendly)}</div></td>"
                f"<td>{_html.escape(remediation)}</td>"
                "</tr>"
            )
        
        html_output.append('</tbody></table></div></div>')
    
    return "\n".join(html_output)


def category_chart_html(result: ScanResult) -> str:
    """Generate horizontal bar chart HTML for category breakdown."""
    if not result.findings:
        return ""

    cats: dict = {}
    for f in result.findings:
        cats[f.category] = cats.get(f.category, 0) + 1

    max_cnt = max(cats.values()) or 1
    rows = []
    for cat, cnt in sorted(cats.items(), key=lambda x: -x[1]):
        pct = int(cnt / max_cnt * 100)
        rows.append(
            f'<div class="bar-row">'
            f'<div class="bar-cat">{_html.escape(cat)}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'<div class="bar-count">{cnt}</div>'
            "</div>"
        )
    return "\n".join(rows)


def build_report_json(result: ScanResult, llm_text: str = "") -> dict:
    """Build a serializable dict for JSON download."""
    from dataclasses import asdict
    d = asdict(result)
    if llm_text:
        d["llm_report"] = llm_text
    return d


# =============================================================================
# ROUTES
# =============================================================================

@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


@app.route("/scan", methods=["POST"])
def scan():
    tmp_dir = None
    try:
        ensure_dynamic_scan_placeholder_structure()

        # ── 1. Ingestion ────────────────────────────────────────────────────
        upload = request.files.get("zipfile")
        if not upload or not upload.filename:
            return _error_page("No file uploaded. Please select a .zip file.")

        filename = upload.filename or ""
        if not filename.lower().endswith(".zip"):
            return _error_page("Only .zip files are accepted.")

        # Optional project docs ingestion (LLD/HLD/Architecture...)
        docs_ingested = []
        for doc in request.files.getlist("project_docs"):
            if not doc or not doc.filename:
                continue
            docs_ingested.append(Path(doc.filename).name)

        # Save uploaded code zip to temp location
        tmp_dir     = tempfile.mkdtemp(prefix="vuln_scan_")
        zip_path    = os.path.join(tmp_dir, "upload.zip")
        extract_dir = os.path.join(tmp_dir, "source")
        docs_dir    = os.path.join(tmp_dir, "docs")
        os.makedirs(extract_dir, exist_ok=True)
        os.makedirs(docs_dir, exist_ok=True)
        upload.save(zip_path)

        # Save optional docs for metadata extraction context
        for doc in request.files.getlist("project_docs"):
            if not doc or not doc.filename:
                continue
            safe_name = Path(doc.filename).name
            out = os.path.join(docs_dir, safe_name)
            try:
                doc.save(out)
            except Exception:
                # Non-fatal for pipeline
                pass

        # ── 1b. Safe extraction ────────────────────────────────────────────
        ok, msg = safe_extract_zip(zip_path, extract_dir)
        if not ok:
            return _error_page(f"ZIP extraction failed: {msg}")

        # ── 2. Metadata extraction settings ────────────────────────────────
        provider = os.environ.get("LLM_PROVIDER", "azure").strip().lower()
        model = os.environ.get("LLM_MODEL", "gpt-4.1").strip()
        azure_endpoint = _normalize_foundry_endpoint(
          os.environ.get("AZURE_FOUNDRY_ENDPOINT", AZURE_FOUNDRY_ENDPOINT_DEFAULT)
        )
        enable_metadata_llm = bool(request.form.get("enable_metadata_llm"))
        skip_dynamic_scan   = bool(request.form.get("skip_dynamic_scan"))

        # Internal API key resolution only (never from UI)
        if provider == "anthropic":
          api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        elif provider == "azure":
          api_key = os.environ.get("AZURE_FOUNDRY_API_KEY", "") or os.environ.get("OPENAI_API_KEY", "")
        else:
          api_key = os.environ.get("OPENAI_API_KEY", "")

        source_root = Path(extract_dir)
        docs_root = Path(docs_dir)

        # ── 2 + 3. Overlap metadata work with parallel static scanning ─────
        workers = WEB_SCAN_MAX_WORKERS or max(6, min(32, (os.cpu_count() or 4) * 2))
        max_file_size_bytes = max(128 * 1024, WEB_SCAN_MAX_FILE_KB * 1024)
        engine = VulnerabilityRulesEngine(
          rules=RULES,
          parallel=True,
          max_workers=workers,
          max_file_size_bytes=max_file_size_bytes,
        )

        with ThreadPoolExecutor(max_workers=2) as executor:
          scan_future = executor.submit(engine.scan_target, extract_dir)

          inventory = build_file_inventory_fast(source_root)
          samples = collect_metadata_samples(source_root, docs_root)

          metadata = heuristic_domain_inference(inventory, samples, docs_ingested)
          metadata_error = ""

          if enable_metadata_llm and api_key:
            try:
              prompt = build_metadata_prompt(inventory, docs_ingested, samples)
              if provider == "anthropic":
                meta_raw = call_anthropic(prompt, api_key, model)
              elif provider == "azure":
                meta_raw = call_azure_openai(prompt, api_key, model, endpoint=azure_endpoint)
              else:
                meta_raw = call_openai(prompt, api_key, model)
              llm_metadata = parse_metadata_json(meta_raw)
              metadata = merge_metadata_with_heuristic(metadata, llm_metadata)
            except Exception as exc:
              metadata_error = str(exc)[:300]
              metadata["signals"] = ["Metadata extraction failed; heuristic fallback used"] + metadata.get("signals", [])[:5]

          result = scan_future.result()

        # Fix file paths: strip temp dir prefix for the report
        prefix = extract_dir.replace("\\", "/").rstrip("/") + "/"
        for finding in result.findings:
            fp = finding.file_path.replace("\\", "/")
            if fp.startswith(prefix):
                finding.file_path = fp[len(prefix):]

        # ── 4. Dynamic scan (architecture-informed) ───────────────────────
        dynamic_scan_status = "SKIPPED_BY_USER" if skip_dynamic_scan else "RUN_NOT_AVAILABLE"
        dynamic_scan_note = "Dynamic scan intentionally skipped by user setting."
        dynamic_findings_count = 0
        dynamic_docs_analyzed = 0
        dynamic_error = ""

        if not skip_dynamic_scan:
          if DynamicAnalysisEngine is None:
            dynamic_scan_status = "ENGINE_IMPORT_FAILED"
            dynamic_scan_note = "dynamic_analysis_engine.py could not be imported."
          else:
            try:
              doc_files_for_dynamic = _collect_dynamic_doc_paths(docs_dir)
              dynamic_engine = DynamicAnalysisEngine()
              dyn_result = dynamic_engine.analyze(
                doc_files=doc_files_for_dynamic,
                code_dir=extract_dir,
              )
              dynamic_docs_analyzed = int(getattr(dyn_result, "docs_analyzed", 0) or 0)
              dynamic_findings = getattr(dyn_result, "findings", []) or []
              dynamic_findings_count = len(dynamic_findings)

              for df in dynamic_findings:
                result.findings.append(_convert_dynamic_finding_to_rule_match(df))

              _recompute_scan_counts(result)
              dynamic_scan_status = "COMPLETED"
              dynamic_scan_note = (
                f"Dynamic analysis completed using architecture-informed checks. "
                f"Docs analyzed: {dynamic_docs_analyzed}, findings: {dynamic_findings_count}."
              )
            except Exception as exc:
              dynamic_error = str(exc)[:300]
              dynamic_scan_status = "FAILED"
              dynamic_scan_note = "Dynamic analysis failed; static findings are still reported."

        # ── 5. Final report generation ─────────────────────────────────────
        llm_text = ""
        llm_html = ""
        llm_error = ""
        llm_available = False

        if api_key:
          try:
            prompt = build_llm_prompt(
              result,
              metadata=metadata,
              dynamic_scan_skipped=(dynamic_scan_status == "SKIPPED_BY_USER"),
            )
            if provider == "anthropic":
              llm_text = call_anthropic(prompt, api_key, model)
            elif provider == "azure":
              llm_text = call_azure_openai(prompt, api_key, model, endpoint=azure_endpoint)
            else:
              llm_text = call_openai(prompt, api_key, model)
            llm_html = md_to_html(llm_text)
            llm_available = True
          except Exception as exc:
            llm_error = str(exc)[:300]
            llm_available = False

        # ── 7. Build render context ────────────────────────────────────────
        risk        = calc_risk_score(result)
        risk_label, risk_color, risk_class = get_risk_meta(risk)

        categories  = sorted({f.category for f in result.findings})
        report_json = build_report_json(result, llm_text)
        report_json["pipeline"] = {
            "ingestion": {
                "zip": Path(filename).name,
                "project_docs_count": len(docs_ingested),
                "project_docs": docs_ingested,
            },
            "metadata_extraction": {
                "enabled": enable_metadata_llm,
                "metadata": metadata,
                "error": metadata_error,
            },
            "static_analysis": {
                "engine": "rules_engine",
                "rules_count": len(RULES),
            },
            "dynamic_scan": {
                "status": dynamic_scan_status,
                "note": dynamic_scan_note,
              "findings": dynamic_findings_count,
              "docs_analyzed": dynamic_docs_analyzed,
              "error": dynamic_error,
            },
            "report_generation": {
                "llm_enabled": bool(api_key),
                "provider": provider,
                "model": model,
            },
        }

        return render_template_string(
            REPORT_HTML,
            # Scan metadata
            scan_id       = result.scan_id,
            target        = _html.escape(Path(filename).name),
            timestamp     = result.timestamp[:19].replace("T", " ") + " UTC",
            files_scanned = result.files_scanned,
            total         = result.total_findings,
            critical      = result.critical,
            high          = result.high,
            medium        = result.medium,
            low           = result.low,
            # Risk
            risk_score    = risk,
            risk_label    = risk_label,
            risk_color    = risk_color,
            risk_class    = risk_class,
            # LLM
            provider      = _html.escape(provider),
            model         = _html.escape(model),
            llm_html      = llm_html,
            llm_error     = _html.escape(llm_error),
            llm_available = llm_available,
            # Metadata / pipeline
            metadata_domain = _html.escape(str(metadata.get("domain", "unknown"))),
            metadata_confidence = _html.escape(str(metadata.get("confidence", "LOW"))),
            metadata_context = _html.escape(str(metadata.get("business_context", ""))),
            metadata_signals = json.dumps(metadata.get("signals", [])),
            metadata_error = _html.escape(metadata_error),
            dynamic_scan_status = _html.escape(dynamic_scan_status),
            dynamic_scan_note = _html.escape(dynamic_scan_note),
            dynamic_findings_count = dynamic_findings_count,
            docs_count = len(docs_ingested),
            # Pre-rendered HTML
            findings_html = findings_table_html(result),
            chart_html    = category_chart_html(result),
            # JSON for JS download
            categories_json = json.dumps(categories),
            report_json     = json.dumps(report_json, default=str),
        )

    except Exception as exc:
        return _error_page(f"Unexpected error: {_html.escape(str(exc))}")

    finally:
        # Always clean up temp files, even on error
        if tmp_dir and os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)


def _error_page(message: str) -> tuple:
    """Return a minimal styled error page."""
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Error</title>
  <style>
    body{{font-family:'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;
         display:flex;flex-direction:column;align-items:center;justify-content:center;
         min-height:100vh;padding:40px 20px;gap:16px;}}
    .card{{background:#161b22;border:1px solid #da3633;border-radius:10px;
           padding:32px;max-width:560px;width:100%}}
    h2{{color:#f85149;margin-bottom:12px}}
    p{{color:#c9d1d9;font-size:14px;line-height:1.6}}
    a{{color:#58a6ff}}
  </style>
</head>
<body>
  <div class="card">
    <h2>Scan Error</h2>
    <p>{message}</p>
    <p style="margin-top:18px"><a href="/">Back to scanner</a></p>
  </div>
</body>
</html>"""
    return body, 400


# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("  Vulnerability Scanner Web App")
    print("  Rules engine: 63 rules, 31 attack categories")
    print("  Browse: http://localhost:5000")
    print("=" * 60)

    # Warn if no API key is set
    has_openai     = bool(os.environ.get("OPENAI_API_KEY"))
    has_anthropic  = bool(os.environ.get("ANTHROPIC_API_KEY"))
    if has_openai:
        print(f"  [OK]  OPENAI_API_KEY set — Azure OpenAI & OpenAI providers ready")
        print(f"        Azure endpoint: {_normalize_foundry_endpoint(os.environ.get('AZURE_FOUNDRY_ENDPOINT', AZURE_FOUNDRY_ENDPOINT_DEFAULT))}chat/completions")
    if has_anthropic:
        print("  [OK]  ANTHROPIC_API_KEY set — Anthropic (Claude) provider ready")
    if not has_openai and not has_anthropic:
        print("\n  [NOTE] No LLM API key found in environment.")
        print("         Set OPENAI_API_KEY (for Azure OpenAI / OpenAI)")
        print("         or ANTHROPIC_API_KEY to enable AI reports,")
        print("         or enter the key directly in the web UI.")

    print()
    app.run(debug=False, host="0.0.0.0", port=5000, use_reloader=False)
