"""Real domain registration age lookup via RDAP and optional WHOIS fallback."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

try:
    import whois as python_whois
except ImportError:  # pragma: no cover
    python_whois = None

from backend.analyzer.url_validator import ParsedURL


def _parse_iso_datetime(value: str) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _lookup_rdap(domain: str, timeout: float) -> tuple[datetime | None, str | None]:
    if requests is None:
        return None, "requests library unavailable"
    url = f"https://rdap.org/domain/{domain}"
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "TRUSTLENS/1.0"},
        )
    except requests.exceptions.RequestException as exc:
        return None, f"RDAP network request failed ({exc})"

    if resp.status_code == 404:
        return None, "Domain not found in public RDAP registry"
    if resp.status_code != 200:
        return None, f"RDAP returned HTTP {resp.status_code}"

    try:
        data = resp.json()
    except ValueError:
        return None, "RDAP returned non-JSON response"

    for event in data.get("events", []):
        if isinstance(event, dict) and event.get("eventAction") in ("registration", "registered"):
            dt = _parse_iso_datetime(str(event.get("eventDate", "")))
            if dt is not None:
                return dt, None

    return None, "RDAP record omitted registration date"


def _lookup_whois(domain: str) -> tuple[datetime | None, str | None]:
    if python_whois is None:
        return None, "python-whois package unavailable"
    try:
        record = python_whois.whois(domain)
    except Exception as exc:  # pragma: no cover - depends on external WHOIS servers
        return None, f"WHOIS lookup failed ({exc})"

    created = getattr(record, "creation_date", None)
    if isinstance(created, list):
        created = next((item for item in created if isinstance(item, datetime)), None)
    if isinstance(created, datetime):
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return created.astimezone(timezone.utc), None
    return None, "WHOIS record did not include creation_date"


def check_domain_age(
    parsed: ParsedURL,
    *,
    enable_live: bool = True,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Fetch real domain age when reliably available; never invent dates."""
    if parsed.is_ip or parsed.is_private_or_local:
        return {
            "status": "unavailable",
            "domain": parsed.registered_domain,
            "created_at": None,
            "age_days": None,
            "source": None,
            "message": "Domain age is not applicable to IP addresses or local hostnames.",
            "findings": [],
        }

    if not enable_live:
        return {
            "status": "unavailable",
            "domain": parsed.registered_domain,
            "created_at": None,
            "age_days": None,
            "source": None,
            "message": "Domain age lookup unavailable (live network checks disabled).",
            "findings": [],
        }

    created_dt, rdap_err = _lookup_rdap(parsed.registered_domain, timeout)
    source = "RDAP" if created_dt is not None else None

    if created_dt is None:
        whois_dt, whois_err = _lookup_whois(parsed.registered_domain)
        if whois_dt is not None:
            created_dt = whois_dt
            source = "WHOIS"
        else:
            reason = rdap_err or whois_err or "Registration data unavailable"
            return {
                "status": "unavailable",
                "domain": parsed.registered_domain,
                "created_at": None,
                "age_days": None,
                "source": None,
                "message": f"Domain age unavailable ({reason}).",
                "findings": [],
            }

    age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
    created_iso = created_dt.strftime("%Y-%m-%d")
    findings: list[dict[str, Any]] = []

    if age_days < 30:
        status = "danger"
        findings.append(
            {
                "id": "newly_registered_domain",
                "title": f"Very Newly Registered Domain ({age_days} days old)",
                "severity": "high",
                "points": 25,
                "category": "domain_age",
                "detail": (
                    f"Domain '{parsed.registered_domain}' was registered on {created_iso} "
                    f"({age_days} days ago). Newly created domains are heavily abused in phishing campaigns."
                ),
            }
        )
    elif age_days < 180:
        status = "warning"
        findings.append(
            {
                "id": "young_domain",
                "title": f"Relatively Young Domain ({age_days} days old)",
                "severity": "medium",
                "points": 12,
                "category": "domain_age",
                "detail": (
                    f"Domain '{parsed.registered_domain}' was registered on {created_iso} "
                    f"({age_days} days ago). Exercise extra caution for financial or login requests."
                ),
            }
        )
    else:
        status = "verified"

    return {
        "status": status,
        "domain": parsed.registered_domain,
        "created_at": created_iso,
        "age_days": age_days,
        "source": source,
        "message": f"Registered on {created_iso} ({age_days} days ago via {source}).",
        "findings": findings,
    }
