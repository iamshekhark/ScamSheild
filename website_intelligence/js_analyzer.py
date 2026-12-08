"""
Static JavaScript & Suspicious Behavior Analyzer (Phase 7).
Performs safe static analysis of <script> tags and inline JS without executing
arbitrary code in the backend. Never treats minification or script count alone
as proof of maliciousness.
"""

import re
from typing import Dict, List, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from pydantic import BaseModel, ConfigDict, Field

from .destination_analyzer import get_registrable_domain

FORM_CREATION_RE = re.compile(
    r"document\.createElement\s*\(\s*['\"]form['\"]\s*\)|new\s+FormData\s*\(",
    re.IGNORECASE,
)
SUBMIT_HANDLER_RE = re.compile(
    r"(?:\.onsubmit\b|addEventListener\s*\(\s*['\"]submit['\"]|\.submit\s*\(\s*\))",
    re.IGNORECASE,
)
FETCH_XHR_URL_RE = re.compile(
    r"(?:fetch|axios\.(?:post|get|put)|navigator\.sendBeacon)\s*\(\s*['\"](https?://[^'\"\s]+)['\"]|"
    r"\.open\s*\(\s*['\"](?:POST|GET|PUT)['\"]\s*,\s*['\"](https?://[^'\"\s]+)['\"]",
    re.IGNORECASE,
)
LOCATION_REDIRECT_RE = re.compile(
    r"(?:window\.location(?:\.href)?\s*=|location\.replace\s*\()\s*['\"](https?://[^'\"\s]+)['\"]",
    re.IGNORECASE,
)
OBFUSCATION_RE = re.compile(
    r"\b(?:eval\s*\(\s*atob|Function\s*\(\s*atob|String\.fromCharCode\s*\(|_0x[0-9a-f]{4,})\b",
    re.IGNORECASE,
)
CREDENTIAL_KW_RE = re.compile(
    r"\b(?:password|passwd|otp|cvv|cardnumber|pin|credentials)\b",
    re.IGNORECASE,
)


class JavaScriptAnalysisSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    external_script_count: int = 0
    inline_script_count: int = 0
    external_script_hosts: List[str] = Field(default_factory=list)
    third_party_script_hosts: List[str] = Field(default_factory=list)
    observable_fetch_destinations: List[str] = Field(default_factory=list)
    observable_redirect_targets: List[str] = Field(default_factory=list)
    dynamic_form_creation_detected: bool = False
    submit_handler_detected: bool = False
    obfuscation_indicators_detected: bool = False
    credential_keywords_in_inline_js: bool = False
    findings: List[Dict[str, str]] = Field(default_factory=list)


def analyze_static_javascript(html: str, page_url: str) -> JavaScriptAnalysisSummary:
    """Statically inspect external script sources and inline JS behavior indicators."""
    if not html or not html.strip():
        return JavaScriptAnalysisSummary()

    soup = BeautifulSoup(html, "html.parser")
    page_host = (urlparse(page_url or "").hostname or "").lower()
    page_reg = get_registrable_domain(page_host)

    ext_hosts: Set[str] = set()
    third_party_hosts: Set[str] = set()
    fetch_dests: Set[str] = set()
    redirect_targets: Set[str] = set()

    ext_count = 0
    inline_count = 0
    form_creation = False
    submit_handler = False
    obfuscation = False
    cred_kw = False

    for script in soup.find_all("script"):
        src = script.get("src")
        if src and str(src).strip():
            ext_count += 1
            resolved = urljoin(page_url, str(src).strip())
            s_host = (urlparse(resolved).hostname or "").lower()
            if s_host:
                ext_hosts.add(s_host)
                if get_registrable_domain(s_host) != page_reg:
                    third_party_hosts.add(s_host)
            continue

        code = script.string or script.get_text() or ""
        if not code.strip():
            continue
        inline_count += 1
        snippet = code[:50000]

        if FORM_CREATION_RE.search(snippet):
            form_creation = True
        if SUBMIT_HANDLER_RE.search(snippet):
            submit_handler = True
        if OBFUSCATION_RE.search(snippet):
            obfuscation = True
        if CREDENTIAL_KW_RE.search(snippet):
            cred_kw = True

        for m in FETCH_XHR_URL_RE.finditer(snippet):
            url_hit = m.group(1) or m.group(2)
            if url_hit:
                d_host = (urlparse(url_hit).hostname or "").lower()
                if d_host:
                    fetch_dests.add(d_host)

        for m in LOCATION_REDIRECT_RE.finditer(snippet):
            url_hit = m.group(1)
            if url_hit:
                redirect_targets.add(url_hit[:200])

    findings: List[Dict[str, str]] = []
    external_fetch_hosts = [h for h in sorted(fetch_dests) if get_registrable_domain(h) != page_reg]
    if external_fetch_hosts:
        findings.append({
            "type": "EXTERNAL_JS_SUBMISSION_DESTINATION",
            "severity": "medium",
            "detail": f"Inline JS references external fetch/XHR endpoint(s): {', '.join(external_fetch_hosts[:5])}",
        })
    if form_creation and submit_handler:
        findings.append({
            "type": "DYNAMIC_JS_FORM_CREATION",
            "severity": "info",
            "detail": "Inline JS references dynamic form creation and submit handling.",
        })
    if obfuscation and (cred_kw or external_fetch_hosts):
        findings.append({
            "type": "OBFUSCATED_JS_WITH_SENSITIVE_CONTEXT",
            "severity": "medium",
            "detail": "Inline JS combines obfuscation patterns (eval/atob/hex) with credential keywords or external requests.",
        })

    return JavaScriptAnalysisSummary(
        external_script_count=ext_count,
        inline_script_count=inline_count,
        external_script_hosts=sorted(ext_hosts),
        third_party_script_hosts=sorted(third_party_hosts),
        observable_fetch_destinations=sorted(fetch_dests),
        observable_redirect_targets=sorted(redirect_targets),
        dynamic_form_creation_detected=form_creation,
        submit_handler_detected=submit_handler,
        obfuscation_indicators_detected=obfuscation,
        credential_keywords_in_inline_js=cred_kw,
        findings=findings,
    )
