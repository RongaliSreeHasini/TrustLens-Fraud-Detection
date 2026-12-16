"""Optional Threat Intelligence API integrations (Google Safe Browsing & VirusTotal)."""

from __future__ import annotations

import base64
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

from backend.analyzer.url_validator import ParsedURL


def _check_google_safe_browsing(
    url: str,
    api_key: str,
    timeout: float,
) -> dict[str, Any]:
    if not api_key:
        return {
            "provider": "Google Safe Browsing",
            "configured": False,
            "status": "unavailable",
            "flagged": False,
            "message": "Not configured (set GOOGLE_SAFE_BROWSING_API_KEY to enable live lookup).",
        }
    if requests is None:
        return {
            "provider": "Google Safe Browsing",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": "Unavailable (requests package missing).",
        }

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "trustlens", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        resp = requests.post(endpoint, json=payload, timeout=timeout)
    except requests.exceptions.RequestException as exc:
        return {
            "provider": "Google Safe Browsing",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": f"API request unavailable ({exc}).",
        }

    if resp.status_code != 200:
        return {
            "provider": "Google Safe Browsing",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": f"API returned HTTP {resp.status_code}.",
        }

    data = resp.json()
    matches = data.get("matches", [])
    if matches:
        threat_types = sorted({m.get("threatType", "THREAT") for m in matches})
        return {
            "provider": "Google Safe Browsing",
            "configured": True,
            "status": "danger",
            "flagged": True,
            "threat_types": threat_types,
            "message": f"Flagged for {', '.join(threat_types)}.",
        }

    return {
        "provider": "Google Safe Browsing",
        "configured": True,
        "status": "verified",
        "flagged": False,
        "message": "No active threat match found in Google Safe Browsing.",
    }


def _check_virustotal(
    url: str,
    api_key: str,
    timeout: float,
) -> dict[str, Any]:
    if not api_key:
        return {
            "provider": "VirusTotal",
            "configured": False,
            "status": "unavailable",
            "flagged": False,
            "message": "Not configured (set VIRUSTOTAL_API_KEY to enable multi-engine lookup).",
        }
    if requests is None:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": "Unavailable (requests package missing).",
        }

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        resp = requests.get(
            endpoint,
            headers={"x-apikey": api_key, "Accept": "application/json"},
            timeout=timeout,
        )
    except requests.exceptions.RequestException as exc:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": f"API request unavailable ({exc}).",
        }

    if resp.status_code == 404:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": "URL has no prior cached report in VirusTotal.",
        }
    if resp.status_code != 200:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "unavailable",
            "flagged": False,
            "message": f"API returned HTTP {resp.status_code}.",
        }

    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))

    if malicious >= 2:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "danger",
            "flagged": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "message": f"Flagged malicious by {malicious} security vendors ({suspicious} suspicious).",
        }
    if malicious == 1 or suspicious >= 2:
        return {
            "provider": "VirusTotal",
            "configured": True,
            "status": "warning",
            "flagged": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "message": f"Flagged by {malicious} malicious and {suspicious} suspicious vendor engines.",
        }

    return {
        "provider": "VirusTotal",
        "configured": True,
        "status": "verified",
        "flagged": False,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "message": f"0 malicious detections reported ({harmless} harmless engines).",
    }


def run_threat_intelligence(
    parsed: ParsedURL,
    *,
    virustotal_api_key: str = "",
    google_safe_browsing_api_key: str = "",
    enable_live: bool = True,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Query configured threat intelligence feeds without fabricating missing results."""
    if not enable_live or parsed.is_private_or_local:
        reason = (
            "Threat intelligence lookup skipped for private/local host."
            if parsed.is_private_or_local
            else "Threat intelligence lookup unavailable (live network checks disabled)."
        )
        return {
            "overall_status": "unavailable",
            "providers": [
                {
                    "provider": "Google Safe Browsing",
                    "configured": bool(google_safe_browsing_api_key),
                    "status": "unavailable",
                    "flagged": False,
                    "message": reason,
                },
                {
                    "provider": "VirusTotal",
                    "configured": bool(virustotal_api_key),
                    "status": "unavailable",
                    "flagged": False,
                    "message": reason,
                },
            ],
            "findings": [],
        }

    gsb = _check_google_safe_browsing(
        parsed.normalized_url, google_safe_browsing_api_key, timeout
    )
    vt = _check_virustotal(parsed.normalized_url, virustotal_api_key, timeout)
    providers = [gsb, vt]

    findings: list[dict[str, Any]] = []
    if gsb["status"] == "danger":
        findings.append(
            {
                "id": "gsb_threat_match",
                "title": "Google Safe Browsing Threat Match",
                "severity": "high",
                "points": 45,
                "category": "threat_intel",
                "detail": gsb["message"],
            }
        )
    if vt["status"] == "danger":
        findings.append(
            {
                "id": "virustotal_malicious",
                "title": "VirusTotal Multi-Vendor Malware/Phishing Flag",
                "severity": "high",
                "points": 45,
                "category": "threat_intel",
                "detail": vt["message"],
            }
        )
    elif vt["status"] == "warning":
        findings.append(
            {
                "id": "virustotal_suspicious",
                "title": "VirusTotal Suspicious Vendor Alert",
                "severity": "medium",
                "points": 22,
                "category": "threat_intel",
                "detail": vt["message"],
            }
        )

    statuses = [p["status"] for p in providers]
    if "danger" in statuses:
        overall = "danger"
    elif "warning" in statuses:
        overall = "warning"
    elif "verified" in statuses:
        overall = "verified"
    else:
        overall = "unavailable"

    return {
        "overall_status": overall,
        "providers": providers,
        "findings": findings,
    }
