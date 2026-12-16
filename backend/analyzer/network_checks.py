"""Live DNS, HTTPS/TLS certificate, and redirect inspection with SSRF safeguards."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

from backend.analyzer.url_validator import ParsedURL


def _is_non_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _resolve_public_ips(hostname: str) -> tuple[list[str], str | None]:
    """Resolve hostname via DNS and verify no private/loopback IPs are targeted."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return [], f"DNS resolution failed ({exc})"
    except OSError as exc:
        return [], f"DNS lookup error ({exc})"

    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_val = sockaddr[0]
            if _is_non_public_ip(ip_val):
                return [], f"Resolved to non-public IP address ({ip_val}); probe blocked for safety."
            if ip_val not in ips:
                ips.append(ip_val)

    if not ips:
        return [], "DNS returned no IP addresses."
    return ips, None


def _inspect_tls(hostname: str, port: int, timeout: float) -> dict[str, Any]:
    """Attempt a TLS handshake to verify certificate validity without inventing results."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                cipher = tls_sock.cipher()
                protocol = tls_sock.version()
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "warning",
            "tls_valid": False,
            "reason": f"TLS certificate verification failed: {exc.verify_message}",
        }
    except ssl.SSLError as exc:
        return {
            "status": "warning",
            "tls_valid": False,
            "reason": f"TLS handshake error: {exc}",
        }
    except (TimeoutError, socket.timeout, ConnectionRefusedError, OSError) as exc:
        return {
            "status": "unavailable",
            "tls_valid": None,
            "reason": f"Could not complete TLS handshake on port {port} ({exc}).",
        }

    issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
    issuer_name = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown Issuer"
    not_after_raw = cert.get("notAfter")
    days_remaining = None
    if not_after_raw:
        try:
            expires_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_remaining = (expires_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_remaining = None

    return {
        "status": "verified",
        "tls_valid": True,
        "issuer": issuer_name,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "expires_at": not_after_raw,
        "days_remaining": days_remaining,
    }


def _inspect_http_redirect(url: str, timeout: float) -> dict[str, Any]:
    """Perform a single-hop HEAD/GET check to detect immediate HTTP redirects."""
    if requests is None:
        return {"status": "unavailable", "reason": "requests library not installed."}

    headers = {"User-Agent": "TRUSTLENS-Security-Analyzer/1.0"}
    try:
        resp = requests.head(url, timeout=timeout, allow_redirects=False, headers=headers)
        if resp.status_code in (405, 501):
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=False,
                headers=headers,
                stream=True,
            )
            resp.close()
    except requests.exceptions.SSLError as exc:
        return {"status": "warning", "reason": f"HTTP request TLS error: {exc}"}
    except requests.exceptions.RequestException as exc:
        return {"status": "unavailable", "reason": f"Live HTTP probe unreachable ({exc})."}

    location = resp.headers.get("Location")
    redirect_host = None
    if location:
        parsed_loc = urlparse(location)
        redirect_host = parsed_loc.hostname.lower() if parsed_loc.hostname else None

    return {
        "status": "verified",
        "http_status": resp.status_code,
        "redirects_to": location,
        "redirect_host": redirect_host,
    }


def run_network_checks(
    parsed: ParsedURL,
    *,
    enable_live: bool = True,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Inspect HTTPS scheme, DNS resolution, TLS certificate, and single-hop redirects."""
    findings: list[dict[str, Any]] = []

    scheme_is_https = parsed.scheme == "https"
    if parsed.explicit_scheme and not scheme_is_https:
        findings.append(
            {
                "id": "no_https_scheme",
                "title": "Unencrypted HTTP Protocol Used",
                "severity": "medium",
                "points": 18,
                "category": "https",
                "detail": (
                    "The submitted URL explicitly uses 'http://' rather than 'https://'. "
                    "Data transmitted over HTTP is not encrypted."
                ),
            }
        )

    if parsed.is_private_or_local:
        return {
            "dns": {"status": "unavailable", "ips": [], "reason": "Private or local host skipped."},
            "https": {
                "status": "unavailable" if scheme_is_https else "warning",
                "scheme": parsed.scheme,
                "explicit_scheme": parsed.explicit_scheme,
                "tls_valid": None,
                "note": "Live TLS check skipped for private/local network addresses.",
            },
            "http_probe": {"status": "unavailable", "reason": "Skipped for private/local address."},
            "findings": findings,
        }

    if not enable_live:
        return {
            "dns": {"status": "unavailable", "ips": [], "reason": "Live network checks are disabled."},
            "https": {
                "status": "unavailable",
                "scheme": parsed.scheme,
                "explicit_scheme": parsed.explicit_scheme,
                "tls_valid": None,
                "note": (
                    "HTTPS scheme present in URL, but live TLS verification is disabled. "
                    "HTTPS alone does not verify website legitimacy."
                )
                if scheme_is_https
                else "URL uses unencrypted HTTP; live network checks are disabled.",
            },
            "http_probe": {"status": "unavailable", "reason": "Live network checks are disabled."},
            "findings": findings,
        }

    resolved_ips, dns_error = _resolve_public_ips(parsed.hostname)
    if dns_error:
        dns_info = {"status": "unavailable", "ips": [], "reason": dns_error}
        return {
            "dns": dns_info,
            "https": {
                "status": "unavailable",
                "scheme": parsed.scheme,
                "explicit_scheme": parsed.explicit_scheme,
                "tls_valid": None,
                "note": f"Cannot verify TLS certificate because {dns_error}.",
            },
            "http_probe": {"status": "unavailable", "reason": dns_error},
            "findings": findings,
        }

    dns_info = {"status": "verified", "ips": resolved_ips, "reason": "Resolved to public IP."}

    tls_port = parsed.port if parsed.port and scheme_is_https else 443
    tls_info = _inspect_tls(parsed.hostname, tls_port, timeout)

    if tls_info["status"] == "warning":
        findings.append(
            {
                "id": "invalid_tls_certificate",
                "title": "TLS / SSL Certificate Validation Failed",
                "severity": "high",
                "points": 24,
                "category": "https",
                "detail": tls_info["reason"],
            }
        )

    http_probe = _inspect_http_redirect(parsed.normalized_url, timeout)
    if http_probe.get("redirect_host") and http_probe["redirect_host"] != parsed.hostname:
        findings.append(
            {
                "id": "cross_domain_redirect",
                "title": "Immediate Redirect to Different Domain",
                "severity": "medium",
                "points": 14,
                "category": "redirect",
                "detail": (
                    f"URL immediately redirects from '{parsed.hostname}' to "
                    f"'{http_probe['redirect_host']}'."
                ),
            }
        )

    https_summary: dict[str, Any] = {
        "status": tls_info["status"] if scheme_is_https else "warning",
        "scheme": parsed.scheme,
        "explicit_scheme": parsed.explicit_scheme,
        "tls_valid": tls_info.get("tls_valid"),
        "issuer": tls_info.get("issuer"),
        "protocol": tls_info.get("protocol"),
        "days_remaining": tls_info.get("days_remaining"),
        "note": (
            "Valid TLS certificate verified, but HTTPS only encrypts traffic — malicious sites can also obtain HTTPS certificates."
            if tls_info.get("tls_valid") and scheme_is_https
            else tls_info.get("reason")
            or "URL uses unencrypted HTTP scheme."
        ),
    }

    return {
        "dns": dns_info,
        "https": https_summary,
        "http_probe": http_probe,
        "findings": findings,
    }
