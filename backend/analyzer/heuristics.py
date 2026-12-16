"""Rule-based lexical, structural, keyword, shortener, and brand-impersonation analysis."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from backend.analyzer.url_validator import ParsedURL


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "bl.ink",
    "soo.gd",
    "lnkd.in",
    "s.id",
    "v.gd",
    "clck.ru",
    "short.io",
    "adf.ly",
    "bit.do",
    "x.co",
    "t2m.io",
    "qr.ae",
    "tiny.one",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "loan",
    "work",
    "zip",
    "mov",
    "cam",
    "icu",
    "buzz",
    "rest",
    "fit",
    "support",
    "quest",
    "cfd",
    "sbs",
}

HIGH_RISK_FILE_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".msi",
    ".apk",
    ".dmg",
    ".iso",
    ".hta",
    ".jar",
    ".dll",
)

PHISHING_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "wallet",
    "password",
    "credential",
    "suspended",
    "locked",
    "unlock",
    "recover",
    "billing",
    "invoice",
    "payment",
    "claim",
    "prize",
    "gift",
    "bonus",
    "airdrop",
    "giveaway",
    "support",
    "helpdesk",
    "webmail",
    "kyc",
    "otp",
    "2fa",
    "urgent",
    "authenticate",
}

# Brand keywords paired with their legitimate official registered domains.
OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.uk", "google.co.in", "googleapis.com", "gstatic.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citibank.com", "citi.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "dropbox": {"dropbox.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "githubusercontent.com", "github.io"},
    "adobe": {"adobe.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
}

BRAND_DISPLAY_NAMES: dict[str, str] = {
    "paypal": "PayPal",
    "whatsapp": "WhatsApp",
    "bankofamerica": "Bank of America",
    "wellsfargo": "Wells Fargo",
    "citibank": "Citibank",
    "metamask": "MetaMask",
    "linkedin": "LinkedIn",
    "github": "GitHub",
    "dhl": "DHL",
    "fedex": "FedEx",
    "ups": "UPS",
    "usps": "USPS",
    "hdfc": "HDFC",
    "icici": "ICICI",
    "sbi": "SBI",
}

_REDIRECT_PARAM_RE = re.compile(
    r"(?:^|&)(?:url|redirect|redirect_uri|next|continue|dest|destination|return|target)=(?:https?%3a|https?://)",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(label: str) -> str:
    """Normalize common leetspeak/character substitutions for typosquatting checks."""
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("4", "a")
        .replace("$", "s")
        .replace("@", "a")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _detect_brand_impersonation(parsed: ParsedURL) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if parsed.is_ip:
        return findings

    reg_domain = parsed.registered_domain.lower()
    domain_label = parsed.domain_label.lower()
    subdomain = parsed.subdomain.lower()
    normalized_label = _normalize_homoglyphs(domain_label)
    combined_host = f"{subdomain}.{domain_label}" if subdomain else domain_label

    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if reg_domain in official_domains:
            continue
        display_brand = BRAND_DISPLAY_NAMES.get(brand, brand.title())

        # 1. Exact brand token inside subdomain or hyphenated domain (e.g. paypal-verify.xyz)
        host_tokens = set(re.split(r"[^a-z0-9]+", combined_host))
        if brand in host_tokens or (len(brand) >= 5 and brand in combined_host):
            findings.append(
                {
                    "id": f"brand_impersonation_{brand}",
                    "title": f"Potential '{display_brand}' Brand Impersonation",
                    "severity": "high",
                    "points": 28,
                    "category": "phishing",
                    "detail": (
                        f"The hostname '{parsed.hostname}' references '{brand}', "
                        f"but its registered domain '{reg_domain}' is not an official {display_brand} domain."
                    ),
                }
            )
            continue

        # 2. Lookalike / typosquatting on main domain label
        if len(brand) >= 5:
            dist_raw = _levenshtein(domain_label, brand)
            dist_norm = _levenshtein(normalized_label, brand)
            if dist_raw == 1 or (dist_norm <= 1 and normalized_label != domain_label):
                findings.append(
                    {
                        "id": f"typosquat_{brand}",
                        "title": f"Possible Lookalike / Typosquatting Domain ({display_brand})",
                        "severity": "high",
                        "points": 25,
                        "category": "phishing",
                        "detail": (
                            f"Domain label '{domain_label}' closely resembles '{brand}' "
                            "using character substitution or single-character misspelling."
                        ),
                    }
                )

    return findings


def run_heuristic_analysis(parsed: ParsedURL) -> dict[str, Any]:
    """Run all lexical, structural, keyword, shortener, and phishing rule checks."""
    findings: list[dict[str, Any]] = []
    url = parsed.normalized_url
    host = parsed.hostname

    # 1. URL Shortener Check
    is_shortener = parsed.registered_domain in URL_SHORTENERS or host in URL_SHORTENERS
    if is_shortener:
        findings.append(
            {
                "id": "url_shortener",
                "title": "URL Shortening Service Detected",
                "severity": "medium",
                "points": 26,
                "category": "shortener",
                "detail": (
                    f"'{parsed.registered_domain}' is a URL shortener. Shortened links obscure "
                    "the true destination domain until resolved."
                ),
            }
        )

    # 2. IP Address as Hostname
    if parsed.is_ip:
        findings.append(
            {
                "id": "ip_hostname",
                "title": "Raw IP Address Used Instead of Domain Name",
                "severity": "high",
                "points": 26,
                "category": "structure",
                "detail": (
                    f"The URL points directly to IP address '{host}'. Legitimate public websites "
                    "rarely ask users to visit raw IP addresses."
                ),
            }
        )

    # 3. Private/Local Host Warning
    if parsed.is_private_or_local:
        findings.append(
            {
                "id": "private_local_host",
                "title": "Private or Local Network Address",
                "severity": "medium",
                "points": 15,
                "category": "structure",
                "detail": (
                    f"'{host}' resolves to a local or private network identifier. "
                    "External reputation and network checks are restricted for safety."
                ),
            }
        )

    # 4. Credential / Authority '@' Trick
    if "@" in parsed.netloc or "@" in parsed.path:
        findings.append(
            {
                "id": "at_symbol",
                "title": "Suspicious '@' Symbol in URL",
                "severity": "high",
                "points": 24,
                "category": "structure",
                "detail": (
                    "The '@' character in a URL can be used to mask the actual destination host "
                    "behind misleading userinfo text."
                ),
            }
        )

    # 5. Punycode / IDN Homograph Indicator
    if "xn--" in host:
        findings.append(
            {
                "id": "punycode_idn",
                "title": "Internationalized Punycode Domain (xn--)",
                "severity": "medium",
                "points": 16,
                "category": "structure",
                "detail": (
                    "The domain uses Punycode encoding ('xn--'), which can be used legitimately "
                    "for non-ASCII scripts or abused in homograph lookalike attacks."
                ),
            }
        )

    # 6. Excessive URL Length
    url_len = len(url)
    if url_len > 120:
        findings.append(
            {
                "id": "very_long_url",
                "title": "Unusually Long URL",
                "severity": "medium",
                "points": 12,
                "category": "structure",
                "detail": f"URL length is {url_len} characters; long URLs often hide tracking or obfuscated phishing parameters.",
            }
        )
    elif url_len > 75:
        findings.append(
            {
                "id": "long_url",
                "title": "Moderately Long URL",
                "severity": "low",
                "points": 5,
                "category": "structure",
                "detail": f"URL length is {url_len} characters (longer than typical landing page URLs).",
            }
        )

    # 7. Excessive Subdomains
    subdomain_labels = [lbl for lbl in parsed.subdomain.split(".") if lbl]
    if len(subdomain_labels) >= 3:
        findings.append(
            {
                "id": "excessive_subdomains",
                "title": "Deeply Nested Subdomains",
                "severity": "medium",
                "points": 15,
                "category": "structure",
                "detail": (
                    f"Hostname contains {len(subdomain_labels)} subdomain levels ('{parsed.subdomain}'). "
                    "Attackers often nest familiar brand names in subdomains."
                ),
            }
        )

    # 8. Non-Standard Port
    if parsed.port is not None and parsed.port not in (80, 443):
        findings.append(
            {
                "id": "non_standard_port",
                "title": f"Non-Standard Web Port ({parsed.port})",
                "severity": "medium",
                "points": 12,
                "category": "structure",
                "detail": f"URL explicitly connects to port {parsed.port} rather than standard HTTP/HTTPS ports (80/443).",
            }
        )

    # 9. Excessive Hyphens in Hostname
    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        findings.append(
            {
                "id": "excessive_hyphens",
                "title": "Multiple Hyphens in Hostname",
                "severity": "medium",
                "points": 12,
                "category": "structure",
                "detail": f"Hostname contains {hyphen_count} hyphens, a frequent pattern in spoofed domains.",
            }
        )

    # 10. Double-slash redirection trick in path
    if "//" in parsed.path.lstrip("/"):
        findings.append(
            {
                "id": "double_slash_path",
                "title": "Unexpected Double-Slash Sequence in Path",
                "severity": "low",
                "points": 7,
                "category": "structure",
                "detail": "Path contains '//' after the host, sometimes used in URL redirection obfuscation.",
            }
        )

    # 11. High Hostname Entropy (random/DGA-like)
    entropy = shannon_entropy(parsed.domain_label)
    if not parsed.is_ip and len(parsed.domain_label) >= 12 and entropy >= 3.7:
        findings.append(
            {
                "id": "high_domain_entropy",
                "title": "High Randomness in Domain Name",
                "severity": "low",
                "points": 8,
                "category": "structure",
                "detail": (
                    f"Domain label '{parsed.domain_label}' has elevated character entropy ({entropy:.2f}), "
                    "which can indicate algorithmically generated domains."
                ),
            }
        )

    # 12. Suspicious / Frequently Abused TLD
    if parsed.suffix.lower() in SUSPICIOUS_TLDS:
        findings.append(
            {
                "id": "suspicious_tld",
                "title": f"Higher-Risk Top-Level Domain (.{parsed.suffix})",
                "severity": "low",
                "points": 9,
                "category": "structure",
                "detail": (
                    f"The '.{parsed.suffix}' TLD experiences elevated abuse rates in phishing campaigns, "
                    "though legitimate sites also use it."
                ),
            }
        )

    # 13. Executable / Dangerous Payload Extension
    lower_path = parsed.path.lower()
    matched_ext = next((ext for ext in HIGH_RISK_FILE_EXTENSIONS if lower_path.endswith(ext)), None)
    if matched_ext:
        findings.append(
            {
                "id": "dangerous_extension",
                "title": f"Direct Executable or Archive Download ({matched_ext})",
                "severity": "high",
                "points": 24,
                "category": "malware",
                "detail": (
                    f"URL path ends with '{matched_ext}'. Direct links to executables or archives "
                    "carry elevated malware delivery risk."
                ),
            }
        )

    # 14. Open Redirect Query Pattern
    if parsed.query and _REDIRECT_PARAM_RE.search(parsed.query):
        findings.append(
            {
                "id": "open_redirect_param",
                "title": "Embedded Redirect URL in Query Parameters",
                "severity": "medium",
                "points": 12,
                "category": "phishing",
                "detail": "Query string contains an embedded external URL parameter that may redirect users elsewhere.",
            }
        )

    # 15. Suspicious Phishing Keywords
    host_tokens = set(re.split(r"[^a-z0-9-]+", f"{parsed.subdomain}.{parsed.domain_label}".lower()))
    path_query_tokens = set(re.split(r"[^a-z0-9-]+", f"{parsed.path} {parsed.query}".lower()))

    host_kw_hits = sorted(kw for kw in PHISHING_KEYWORDS if kw in host_tokens or (len(kw) >= 5 and kw in parsed.hostname))
    path_kw_hits = sorted(kw for kw in PHISHING_KEYWORDS if kw in path_query_tokens and kw not in host_kw_hits)

    if len(host_kw_hits) >= 2:
        findings.append(
            {
                "id": "host_keywords_multiple",
                "title": "Multiple Sensitive Keywords in Domain/Subdomain",
                "severity": "high",
                "points": 22,
                "category": "keywords",
                "detail": f"Hostname contains multiple high-risk phishing terms: {', '.join(host_kw_hits[:5])}.",
            }
        )
    elif len(host_kw_hits) == 1:
        findings.append(
            {
                "id": "host_keyword_single",
                "title": "Sensitive Action Keyword in Domain/Subdomain",
                "severity": "medium",
                "points": 12,
                "category": "keywords",
                "detail": f"Hostname includes '{host_kw_hits[0]}', commonly used in deceptive login or verification domains.",
            }
        )

    if len(path_kw_hits) >= 3:
        findings.append(
            {
                "id": "path_keywords_multiple",
                "title": "Multiple Account/Urgency Keywords in URL Path",
                "severity": "medium",
                "points": 10,
                "category": "keywords",
                "detail": f"URL path/query contains multiple sensitive keywords: {', '.join(path_kw_hits[:5])}.",
            }
        )

    # 16. Brand Impersonation / Typosquatting
    brand_findings = _detect_brand_impersonation(parsed)
    findings.extend(brand_findings)

    raw_points = sum(item["points"] for item in findings)
    heuristic_score = min(85, raw_points)

    return {
        "findings": findings,
        "heuristic_score": heuristic_score,
        "is_shortener": is_shortener,
        "host_keyword_hits": host_kw_hits,
        "path_keyword_hits": path_kw_hits,
        "brand_impersonation_detected": len(brand_findings) > 0,
        "hostname_entropy": round(entropy, 2),
        "url_length": url_len,
        "subdomain_count": len(subdomain_labels),
    }
