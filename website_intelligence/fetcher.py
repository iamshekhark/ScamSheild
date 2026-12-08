"""
Controlled Static Website Fetcher (Phase 1.1 & 1.2).
Reuses ScamShield's SSRF, DNS rebinding, redirect, port, content-type, and
response-size protections from supabase/functions/inspect-website/index.ts.
"""

import ipaddress
import re
import socket
import time
from typing import Callable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from .models import (
    CompletenessInfo,
    FetchResult,
    InspectionCompletenessStatus,
    RedirectHop,
)

DEFAULT_ALLOWED_PORTS: Set[int] = {80, 443}
DEFAULT_MAX_REDIRECTS: int = 5
DEFAULT_MAX_BODY_BYTES: int = 512 * 1024  # 512 KB cap matching inspect-website
DEFAULT_CONNECT_TIMEOUT_S: float = 4.0
DEFAULT_READ_TIMEOUT_S: float = 8.0

EXECUTABLE_EXTENSIONS_RE = re.compile(r"\.(?:exe|apk|msi|bat|scr|dmg|pkg)(?:\?|$)", re.IGNORECASE)

BLOCKED_CONTENT_TYPES: Tuple[str, ...] = (
    "application/x-msdownload",
    "application/vnd.android.package-archive",
    "application/x-msi",
    "application/x-executable",
    "application/octet-stream",
)

ALLOWED_TEXT_CONTENT_TYPES: Tuple[str, ...] = (
    "text/html",
    "application/xhtml+xml",
    "text/plain",
)

BLOCKED_HOSTNAMES: Set[str] = {
    "localhost",
    "metadata",
    "metadata.google.internal",
    "169.254.169.254",
}

BLOCKED_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".test",
)

NONSTANDARD_IPV4_RE = re.compile(r"^[0-9a-fx.]+$", re.IGNORECASE)


class SSRFBlockedError(ValueError):
    """Raised when a target URL or resolved IP violates SSRF policy."""


class UnsupportedTargetError(ValueError):
    """Raised when a target URL uses an unsupported scheme, port, or content-type."""


class FetchUnreachableError(RuntimeError):
    """Raised when DNS resolution or network connection fails."""


def parse_nonstandard_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse decimal-integer, hex (0x...), or octal (0...) IPv4 notations."""
    if not host or not NONSTANDARD_IPV4_RE.match(host):
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4) or any(len(p) == 0 for p in parts):
        return None

    vals: List[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                val = int(part, 8)
            else:
                val = int(part, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        vals.append(val)

    if len(vals) == 1:
        ip_int = vals[0]
        if ip_int > 0xFFFFFFFF:
            return None
    elif len(vals) == 2:
        if vals[0] > 0xFF or vals[1] > 0xFFFFFF:
            return None
        ip_int = (vals[0] << 24) | vals[1]
    elif len(vals) == 3:
        if vals[0] > 0xFF or vals[1] > 0xFF or vals[2] > 0xFFFF:
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | vals[2]
    else:
        if any(v > 0xFF for v in vals):
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]

    return ipaddress.IPv4Address(ip_int)


def _is_blocked_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or int(ip) >> 24 == 0  # 0.0.0.0/8
        or (int(ip) >> 22) == (100 << 2 | 1)  # 100.64.0.0/10 CGNAT
    )


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return _is_blocked_ipv4(ip_obj)
    if ip_obj.ipv4_mapped is not None:
        return _is_blocked_ipv4(ip_obj.ipv4_mapped)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj.is_site_local
    )


def is_private_or_reserved_target(raw_host: str) -> bool:
    """Return True if host is localhost, internal suffix, metadata host, or private/reserved IP."""
    clean = (raw_host or "").strip().lower().strip("[]")
    if not clean:
        return True
    if clean in BLOCKED_HOSTNAMES or any(clean.endswith(s) for s in BLOCKED_SUFFIXES):
        return True

    # Standard IPv4/IPv6 literal check
    try:
        ip_obj = ipaddress.ip_address(clean.split("%", 1)[0])
        return _is_blocked_ip(ip_obj)
    except ValueError:
        pass

    # Non-standard IPv4 encodings (integer, hex, octal)
    nonstd = parse_nonstandard_ipv4(clean)
    if nonstd is not None:
        return _is_blocked_ipv4(nonstd)

    return False


def default_dns_resolver(host: str, port: int) -> List[str]:
    """Resolve host to a deduplicated list of IP strings via socket.getaddrinfo."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def resolve_and_validate_dns(
    host: str,
    port: int,
    resolver: Callable[[str, int], List[str]] = default_dns_resolver,
) -> List[str]:
    """Resolve DNS and fail closed if any returned address is private/reserved or empty."""
    clean = host.strip().lower().strip("[]")
    nonstd = parse_nonstandard_ipv4(clean)
    if nonstd is not None:
        if _is_blocked_ipv4(nonstd):
            raise SSRFBlockedError(f"Blocked private/reserved IPv4 target '{clean}'.")
        return [str(nonstd)]
    if ":" in clean:
        try:
            ip_obj = ipaddress.ip_address(clean.split("%", 1)[0])
            if _is_blocked_ip(ip_obj):
                raise SSRFBlockedError(f"Blocked private/reserved IPv6 target '{clean}'.")
            return [str(ip_obj)]
        except ValueError:
            pass

    try:
        ips = resolver(clean, port)
    except Exception as exc:
        raise FetchUnreachableError(
            f"DNS resolution failed for target host '{clean}'; inspection failed closed."
        ) from exc

    if not ips:
        raise FetchUnreachableError(f"DNS resolution returned no routable addresses for '{clean}'.")

    for ip_str in ips:
        if is_private_or_reserved_target(ip_str):
            raise SSRFBlockedError(
                f"Blocked DNS rebinding target: '{clean}' resolved to private/reserved IP '{ip_str}'."
            )
    return ips


def validate_target_url(
    raw_url: str,
    allowed_ports: Optional[Set[int]] = None,
    resolver: Callable[[str, int], List[str]] = default_dns_resolver,
) -> Tuple[str, str, int, List[str]]:
    """Validate URL scheme, credentials, port policy, host SSRF rules, and DNS records."""
    ports = allowed_ports if allowed_ports is not None else DEFAULT_ALLOWED_PORTS
    try:
        parsed = urlparse((raw_url or "").strip())
    except Exception as exc:
        raise UnsupportedTargetError("Invalid URL syntax.") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UnsupportedTargetError(f"Unsupported protocol '{scheme}'. Only HTTP and HTTPS are permitted.")

    if parsed.username or parsed.password:
        raise SSRFBlockedError("Blocked URL containing embedded credentials.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise UnsupportedTargetError("URL is missing a valid hostname.")

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise UnsupportedTargetError("URL contains an invalid port number.") from exc

    if port not in ports:
        raise UnsupportedTargetError(f"Port {port} is not permitted by inspection policy.")

    if is_private_or_reserved_target(host):
        raise SSRFBlockedError(f"Blocked SSRF target: private or reserved host '{host}'.")

    if EXECUTABLE_EXTENSIONS_RE.search(parsed.path or ""):
        raise UnsupportedTargetError("Blocked potentially dangerous executable download URL.")

    resolved_ips = resolve_and_validate_dns(host, port, resolver=resolver)
    return parsed.geturl(), host, port, resolved_ips


def _extract_title_and_text_preview(html: str) -> Tuple[str, str]:
    title_match = re.search(r"<title[^>]*>([\s\S]*?)</title>", html, re.IGNORECASE)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else ""
    stripped = re.sub(r"<script[\s\S]*?</script>", " ", html, flags=re.IGNORECASE)
    stripped = re.sub(r"<style[\s\S]*?</style>", " ", stripped, flags=re.IGNORECASE)
    stripped = re.sub(r"<[^>]+>", " ", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip()
    return title, stripped


def assess_static_completeness(
    *,
    http_status: Optional[int],
    content_type: str,
    html: str,
    truncated: bool,
    final_url: str,
    error: Optional[str] = None,
    error_status: Optional[InspectionCompletenessStatus] = None,
) -> CompletenessInfo:
    """Classify static fetch outcome into Phase 1.2 InspectionCompletenessStatus."""
    if error is not None:
        return CompletenessInfo(
            response_fetch_complete=False,
            response_truncated=False,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=error_status or InspectionCompletenessStatus.FAILED,
            static_html_status="FAILED",
            overall_inspection_status="FAILED",
            completeness_reason=error,
        )

    ct_lower = (content_type or "").lower()
    if ct_lower and not any(allowed in ct_lower for allowed in ALLOWED_TEXT_CONTENT_TYPES):
        return CompletenessInfo(
            response_fetch_complete=True,
            response_truncated=truncated,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.UNSUPPORTED_CONTENT,
            static_html_status="PARTIAL",
            overall_inspection_status="PARTIAL",
            completeness_reason=f"Unsupported content-type '{ct_lower}' for HTML form inspection.",
        )

    if http_status == 401:
        return CompletenessInfo(
            response_fetch_complete=True,
            response_truncated=truncated,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.AUTHENTICATION_REQUIRED,
            static_html_status="PARTIAL",
            overall_inspection_status="PARTIAL",
            completeness_reason="HTTP 401 Unauthorized; target page requires authentication.",
            challenge_detected=True,
            challenge_type="http_401",
        )

    if http_status in (403, 429):
        return CompletenessInfo(
            response_fetch_complete=True,
            response_truncated=truncated,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.BLOCKED,
            static_html_status="FAILED",
            overall_inspection_status="FAILED",
            completeness_reason=f"HTTP {http_status} prevented full content retrieval (access restricted or rate-limited).",
            challenge_detected=True,
            challenge_type="rate_limited_429" if http_status == 429 else "forbidden_403",
        )

    if http_status is not None and http_status >= 500:
        return CompletenessInfo(
            response_fetch_complete=True,
            response_truncated=truncated,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.FAILED,
            static_html_status="FAILED",
            overall_inspection_status="FAILED",
            completeness_reason=f"Target server returned HTTP {http_status}.",
        )

    title, body_text = _extract_title_and_text_preview(html)
    lower_html = html.lower()
    lower_body = body_text.lower()
    lower_title = title.lower()
    lower_final = (final_url or "").lower()

    if (
        "google.com/sorry" in lower_final
        or "unusual traffic from your computer network" in lower_body
        or "cf-challenge" in lower_html
        or "challenge-platform" in lower_html
        or "just a moment" in lower_title
        or "verify you are human" in lower_body
        or "g-recaptcha" in lower_html
        or "h-captcha" in lower_html
        or "turnstile" in lower_html
    ):
        return CompletenessInfo(
            response_fetch_complete=not truncated,
            response_truncated=truncated,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.CAPTCHA_PROTECTED,
            static_html_status="PARTIAL",
            overall_inspection_status="PARTIAL",
            completeness_reason="CAPTCHA or anti-bot challenge detected; page content could not be fully inspected.",
            challenge_detected=True,
            challenge_type="captcha_or_bot_challenge",
        )

    if truncated:
        return CompletenessInfo(
            response_fetch_complete=False,
            response_truncated=True,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.TRUNCATED,
            static_html_status="PARTIAL",
            overall_inspection_status="PARTIAL",
            completeness_reason="Response exceeded maximum byte limit and was truncated; elements beyond the cap were not inspected.",
        )

    is_spa = bool(
        re.search(r'id\s*=\s*["\'](?:root|app|react-root|__next)["\']', lower_html)
        or re.search(r"data-reactroot|__next_data__|ng-version", lower_html)
        or re.search(r"<script[^>]+src=", lower_html)
    )
    if len(body_text) < 40 and is_spa:
        return CompletenessInfo(
            response_fetch_complete=True,
            response_truncated=False,
            static_html_analysis_complete=False,
            dynamic_content_inspected=False,
            inspection_completeness=InspectionCompletenessStatus.PARTIAL,
            static_html_status="PARTIAL",
            overall_inspection_status="PARTIAL",
            completeness_reason="Client-side JavaScript SPA shell detected (<40 chars static text); dynamic content not yet inspected.",
        )

    return CompletenessInfo(
        response_fetch_complete=True,
        response_truncated=False,
        static_html_analysis_complete=True,
        dynamic_content_inspected=False,
        inspection_completeness=InspectionCompletenessStatus.COMPLETE_STATIC,
        static_html_status="COMPLETE",
        overall_inspection_status="PARTIAL",
        completeness_reason="Static HTML response fully fetched and parsed; dynamic browser-rendered JavaScript content was not inspected.",
    )


class SafeWebsiteFetcher:
    """Controlled, SSRF-hardened static HTTP/HTTPS website fetcher."""

    def __init__(
        self,
        *,
        allowed_ports: Optional[Set[int]] = None,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_S,
        read_timeout: float = DEFAULT_READ_TIMEOUT_S,
        dns_resolver: Callable[[str, int], List[str]] = default_dns_resolver,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.allowed_ports = allowed_ports if allowed_ports is not None else set(DEFAULT_ALLOWED_PORTS)
        self.max_redirects = max_redirects
        self.max_body_bytes = max_body_bytes
        self.timeout = httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=connect_timeout,
            pool=connect_timeout,
        )
        self.dns_resolver = dns_resolver
        self.transport = transport

    def fetch(self, raw_url: str) -> FetchResult:
        """Fetch raw_url safely with manual redirect validation and streaming size caps."""
        t0 = time.perf_counter()
        current_url = (raw_url or "").strip()
        visited: Set[str] = set()
        redirects: List[RedirectHop] = []

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.timeout,
                transport=self.transport,
                headers={
                    "User-Agent": "ScamShield-Website-Inspector/2.0 (ReadOnly; +https://scamshield.local)",
                    "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
                },
            ) as client:
                for _hop in range(self.max_redirects + 1):
                    if current_url in visited:
                        raise SSRFBlockedError("Blocked redirect loop detected.")
                    visited.add(current_url)

                    safe_url, host, port, resolved_ips = validate_target_url(
                        current_url,
                        allowed_ports=self.allowed_ports,
                        resolver=self.dns_resolver,
                    )

                    # For plain HTTP with a mockable/real network, validate resolved IP and pin when appropriate
                    request_url = safe_url
                    req_headers = {}
                    parsed_safe = urlparse(safe_url)
                    if parsed_safe.scheme == "http" and resolved_ips and self.transport is None:
                        pinned_ip = f"[{resolved_ips[0]}]" if ":" in resolved_ips[0] else resolved_ips[0]
                        netloc = f"{pinned_ip}:{port}" if parsed_safe.port else pinned_ip
                        request_url = parsed_safe._replace(netloc=netloc).geturl()
                        req_headers["Host"] = parsed_safe.netloc

                    with client.stream("GET", request_url, headers=req_headers) as res:
                        # Post-connect DNS stability check for HTTPS (DNS rebinding defense)
                        if parsed_safe.scheme == "https":
                            resolve_and_validate_dns(host, port, resolver=self.dns_resolver)

                        if 300 <= res.status_code < 400:
                            location = res.headers.get("location")
                            if not location:
                                raise UnsupportedTargetError("Redirect response missing Location header.")
                            next_url = urljoin(safe_url, location)
                            validate_target_url(
                                next_url,
                                allowed_ports=self.allowed_ports,
                                resolver=self.dns_resolver,
                            )
                            redirects.append(
                                RedirectHop(from_url=safe_url, to_url=next_url, status_code=res.status_code)
                            )
                            current_url = next_url
                            continue

                        content_type = (res.headers.get("content-type") or "").split(";")[0].strip().lower()
                        if any(b in content_type for b in BLOCKED_CONTENT_TYPES):
                            raise UnsupportedTargetError(f"Blocked binary/executable content-type '{content_type}'.")

                        chunks: List[bytes] = []
                        bytes_read = 0
                        truncated = False
                        for chunk in res.iter_bytes(chunk_size=16384):
                            if not chunk:
                                continue
                            remaining = self.max_body_bytes - bytes_read
                            if len(chunk) > remaining:
                                chunks.append(chunk[:remaining])
                                bytes_read += remaining
                                truncated = True
                                break
                            chunks.append(chunk)
                            bytes_read += len(chunk)
                            if bytes_read >= self.max_body_bytes:
                                # Peek one more byte/chunk only if iterator yields more
                                continue

                        html = b"".join(chunks).decode("utf-8", errors="replace")
                        completeness = assess_static_completeness(
                            http_status=res.status_code,
                            content_type=content_type,
                            html=html,
                            truncated=truncated,
                            final_url=safe_url,
                        )
                        orig_host = (urlparse(raw_url).hostname or "").lower()
                        cross_domain = bool(redirects and host != orig_host)
                        return FetchResult(
                            submitted_url=raw_url,
                            final_url=safe_url,
                            hostname=host,
                            http_status=res.status_code,
                            content_type=content_type,
                            html=html,
                            bytes_read=bytes_read,
                            truncated=truncated,
                            redirects=redirects,
                            cross_domain_redirect=cross_domain,
                            completeness=completeness,
                            fetch_latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        )

                raise UnsupportedTargetError(f"Exceeded maximum redirect limit ({self.max_redirects}).")

        except SSRFBlockedError as exc:
            return self._error_result(raw_url, str(exc), InspectionCompletenessStatus.BLOCKED, redirects, t0)
        except UnsupportedTargetError as exc:
            status = (
                InspectionCompletenessStatus.UNSUPPORTED_CONTENT
                if "content-type" in str(exc).lower()
                else InspectionCompletenessStatus.BLOCKED
            )
            return self._error_result(raw_url, str(exc), status, redirects, t0)
        except FetchUnreachableError as exc:
            return self._error_result(raw_url, str(exc), InspectionCompletenessStatus.UNREACHABLE, redirects, t0)
        except httpx.TimeoutException:
            return self._error_result(
                raw_url,
                "Target website timed out during inspection.",
                InspectionCompletenessStatus.UNREACHABLE,
                redirects,
                t0,
            )
        except httpx.HTTPError as exc:
            return self._error_result(
                raw_url,
                f"Network error while fetching website: {type(exc).__name__}",
                InspectionCompletenessStatus.UNREACHABLE,
                redirects,
                t0,
            )
        except Exception as exc:
            return self._error_result(
                raw_url,
                f"Unexpected inspection failure: {type(exc).__name__}",
                InspectionCompletenessStatus.FAILED,
                redirects,
                t0,
            )

    @staticmethod
    def _error_result(
        raw_url: str,
        message: str,
        status: InspectionCompletenessStatus,
        redirects: List[RedirectHop],
        t0: float,
    ) -> FetchResult:
        return FetchResult(
            submitted_url=raw_url,
            redirects=redirects,
            error=message,
            completeness=assess_static_completeness(
                http_status=None,
                content_type="",
                html="",
                truncated=False,
                final_url="",
                error=message,
                error_status=status,
            ),
            fetch_latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
