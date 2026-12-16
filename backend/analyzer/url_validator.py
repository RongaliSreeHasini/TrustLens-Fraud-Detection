"""Strict URL validation, normalization, and SSRF-safe host parsing."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

try:
    import tldextract
except ImportError:  # pragma: no cover - fallback when tldextract is not installed
    tldextract = None


MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
DISALLOWED_SCHEMES = {"javascript", "data", "vbscript", "file", "ftp", "mailto", "tel"}

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")


class URLValidationError(ValueError):
    """Raised when a user-supplied URL is invalid or unsafe to parse."""


@dataclass(frozen=True)
class ParsedURL:
    """Normalized representation of a validated URL."""

    submitted_url: str
    normalized_url: str
    explicit_scheme: bool
    scheme: str
    netloc: str
    hostname: str
    registered_domain: str
    subdomain: str
    domain_label: str
    suffix: str
    port: int | None
    path: str
    query: str
    fragment: str
    is_ip: bool
    is_private_or_local: bool


def _is_valid_hostname(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
        return False
    labels = hostname.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    return all(bool(_DOMAIN_LABEL_RE.match(label)) for label in labels)


def _extract_domain_parts(hostname: str, is_ip: bool) -> tuple[str, str, str, str]:
    """Return (subdomain, domain_label, suffix, registered_domain)."""
    if is_ip:
        return "", hostname, "", hostname

    if tldextract is not None:
        extractor = tldextract.TLDExtract(suffix_list_urls=None)
        ext = extractor(hostname)
        registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else hostname
        return ext.subdomain, ext.domain, ext.suffix, registered

    parts = hostname.split(".")
    if len(parts) >= 2:
        suffix = parts[-1]
        domain_label = parts[-2]
        subdomain = ".".join(parts[:-2])
        registered = f"{domain_label}.{suffix}"
        return subdomain, domain_label, suffix, registered
    return "", hostname, "", hostname


def validate_and_parse_url(raw_url: str) -> ParsedURL:
    """Validate user input and return a normalized ParsedURL.

    Raises:
        URLValidationError: If the URL is empty, malformed, uses a disallowed
            scheme, or lacks a valid hostname/IP.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a text string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("Please enter a website URL to analyze.")

    if len(cleaned) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.")

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise URLValidationError("URL contains invalid whitespace or control characters.")

    scheme_match = _SCHEME_PREFIX_RE.match(cleaned)
    explicit_scheme = False
    candidate = cleaned

    if scheme_match:
        prefix = scheme_match.group(1).lower()
        has_authority_slashes = cleaned[scheme_match.end() :].startswith("//")

        if has_authority_slashes:
            if prefix not in ALLOWED_SCHEMES:
                raise URLValidationError(
                    f"Unsupported URI scheme '{prefix}://'. Only HTTP and HTTPS web URLs can be analyzed."
                )
            explicit_scheme = True
        elif prefix in DISALLOWED_SCHEMES:
            raise URLValidationError(
                f"Unsupported URI scheme '{prefix}:'. Only HTTP and HTTPS web URLs can be analyzed."
            )
        elif prefix in ALLOWED_SCHEMES:
            raise URLValidationError("Malformed URL scheme. Expected 'http://' or 'https://'.")
        else:
            # Handles host:port inputs without a scheme (e.g., "example.com:8080/login")
            candidate = f"https://{cleaned}"
    elif cleaned.startswith("//"):
        candidate = f"https:{cleaned}"
    else:
        # User entered e.g. "example.com/path" without a scheme.
        candidate = f"https://{cleaned}"

    try:
        parsed = urlparse(candidate)
    except ValueError as exc:
        raise URLValidationError("Malformed URL could not be parsed.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(
            f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS URLs are supported."
        )

    if not parsed.netloc:
        raise URLValidationError("URL must include a valid domain name or public IP address.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise URLValidationError("URL is missing a valid hostname.")

    is_ip = False
    is_private_or_local = False

    try:
        ip_obj = ipaddress.ip_address(hostname)
        is_ip = True
        is_private_or_local = bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        is_ip = False
        if hostname == "localhost" or hostname.endswith(".local") or hostname.endswith(".internal"):
            is_private_or_local = True
        elif not _is_valid_hostname(hostname):
            raise URLValidationError(
                "Please enter a valid domain name (for example, https://example.com)."
            )

    subdomain, domain_label, suffix, registered_domain = _extract_domain_parts(hostname, is_ip)

    normalized_path = parsed.path or "/"
    normalized_url = parsed._replace(
        scheme=scheme,
        netloc=parsed.netloc.lower(),
        path=normalized_path,
    ).geturl()

    return ParsedURL(
        submitted_url=cleaned,
        normalized_url=normalized_url,
        explicit_scheme=explicit_scheme,
        scheme=scheme,
        netloc=parsed.netloc.lower(),
        hostname=hostname,
        registered_domain=registered_domain,
        subdomain=subdomain,
        domain_label=domain_label,
        suffix=suffix,
        port=port,
        path=normalized_path,
        query=parsed.query or "",
        fragment=parsed.fragment or "",
        is_ip=is_ip,
        is_private_or_local=is_private_or_local,
    )
